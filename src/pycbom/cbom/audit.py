"""Audit rule engine (PQC migration / security) and compliance policy checks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

_ASYM_PRIMITIVES = {"signature", "key-agree", "kem", "pke", "unknown", "other"}
_QS_OIDS = {
    "1.3.6.1.4.1.2.267.12.4.4", "1.3.6.1.4.1.2.267.12.6.5", "1.3.6.1.4.1.2.267.12.8.7",
    "1.3.9999.6.4.16", "1.3.9999.6.7.16", "1.3.9999.6.4.13", "1.3.9999.6.7.13",
    "1.3.9999.6.5.12", "1.3.9999.6.8.12", "1.3.9999.6.5.10", "1.3.9999.6.8.10",
    "1.3.9999.6.6.12", "1.3.9999.6.9.12", "1.3.9999.6.6.10", "1.3.9999.6.9.10",
    "1.3.6.1.4.1.22554.5.6.1", "1.3.6.1.4.1.22554.5.6.2", "1.3.6.1.4.1.22554.5.6.3",
}
_QS_NAMES = [
    "ml-kem", "ml-dsa", "slh-dsa", "pqxdh", "bike", "mceliece", "frodokem", "hqc",
    "kyber", "ntru", "crystals", "falcon", "mayo", "sphincs", "xmss", "lms",
]


def _bom_from(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_cbom"):
        return obj.to_cbom()
    raise TypeError("expected a CBOM dict or ScanResult")


def _props(comp: dict[str, Any]) -> dict[str, str]:
    out = {}
    for p in comp.get("properties", []) or []:
        if isinstance(p, dict) and p.get("name") is not None:
            out[str(p["name"])] = str(p.get("value", ""))
    return out


def _components(bom: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in bom.get("components", []) or [] if isinstance(c, dict)]


def _alg_props(comp: dict[str, Any]) -> dict[str, Any]:
    cp = comp.get("cryptoProperties") or {}
    return cp.get("algorithmProperties") or {}


def audit(obj: Any, *, policy: str = "nist-ir-8547", rules: list[str] | None = None) -> list[dict[str, Any]]:
    """Run built-in PQC/security audit rules over a CBOM or ScanResult."""
    bom = _bom_from(obj)
    out: list[dict[str, Any]] = []
    comps = _components(bom)
    have_tls = any((c.get("cryptoProperties") or {}).get("assetType") == "protocol" and
                   ((c.get("cryptoProperties") or {}).get("protocolProperties") or {}).get("type") == "tls" for c in comps)
    comps_by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    active = set(rules) if rules else None

    def emit(rule_id: str, severity: str, message: str, bom_refs: list[str], mitigation: str,
             standards: dict[str, Any] | None = None) -> None:
        if active is not None and rule_id not in active:
            return
        out.append({
            "ruleId": rule_id, "severity": severity, "message": message,
            "bomRefs": sorted(set(bom_refs)), "mitigation": mitigation,
            "standards": standards or {},
        })

    for comp in comps:
        cp = comp.get("cryptoProperties") or {}
        atype = cp.get("assetType")
        props = _props(comp)
        ref = comp.get("bom-ref") or ""
        name = comp.get("name") or ""
        if atype == "algorithm":
            ap = _alg_props(comp)
            pqc_class = props.get("cdx:crypto:pqc:class")
            cnsa = props.get("cdx:crypto:cnsa:status")
            replacement = props.get("cdx:crypto:pqc:replacement") or (
                "ML-KEM-768" if pqc_class == "quantum-vulnerable-key-establishment" else
                "ML-DSA-65" if pqc_class == "quantum-vulnerable-signature" else
                "ML-KEM-768 / ML-DSA-65" if pqc_class == "quantum-vulnerable-public-key" else None
            )
            if policy == "cnsa-2.0":
                if cnsa == "outside-cnsa":
                    emit("PQC-CNSA-OUTSIDE", "medium",
                         f"{name} is outside the CNSA 2.0 / CNSA 1.0 suites",
                         [ref], "Migrate to a CNSA 2.0 algorithm (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS).",
                         {"cnsa-2.0": "CNSA 2.0 FAQ"})
            else:
                if have_tls and pqc_class == "quantum-vulnerable-key-establishment":
                    emit("PQC-001", "medium",
                         f"{name} establishes keys with a quantum-vulnerable algorithm in a project that uses TLS",
                         [ref], f"Replace key establishment with {replacement} and move TLS to a stack that defaults to X25519MLKEM768.",
                         {"nist-ir-8547": "Table 4"})
                if pqc_class in ("quantum-vulnerable-signature", "quantum-vulnerable-public-key"):
                    emit("PQC-006", "medium",
                         f"{name} is a quantum-vulnerable {'signature' if pqc_class.endswith('signature') else 'public-key'} algorithm",
                         [ref], f"Plan migration to {replacement}.",
                         {"nist-ir-8547": "Table 2"})
                if pqc_class == "below-minimum-strength":
                    emit("PQC-007", "medium",
                         f"{name} is below the minimum NIST IR 8547 strength",
                         [ref], "Move to a parameter set with at least 112 bits of classical security strength.",
                         {"nist-ir-8547": "Tables 2 and 4"})
                if pqc_class == "hash-sha1":
                    emit("CBS-001", "high", f"{name} is deprecated/weak (SHA-1)",
                         [ref], "Use SHA-256 or SHA-3.", {"nist-800-53": "SC-13"})
                if (ap.get("primitive") in ("hash",) and name.upper() in ("MD5", "MD4", "MD2")) or \
                        (ap.get("primitive") in ("block-cipher", "stream-cipher") and any(w in name.upper() for w in ("DES", "RC4", "BLOWFISH", "RC2"))):
                    emit("CBS-001", "high", f"{name} is a weak/deprecated cryptographic algorithm",
                         [ref], "Replace with a modern approved algorithm.", {"nist-800-53": "SC-13"})
                if ap.get("mode") == "ecb":
                    emit("CBS-002", "medium", f"{name} uses ECB mode", [ref],
                         "Use an authenticated mode such as AES-GCM.", {"nist-800-53": "SC-13"})
                if props.get("cdx:crypto:pqc:libraryHasPqApi") == "false":
                    ready = props.get("cdx:crypto:pqc:libraryReadyFrom")
                    emit("PQC-009", "medium", f"{name} is below the first version with a post-quantum API",
                         [ref], f"Upgrade to version {ready} or later.", {"nist-ir-8547": "Section 4"})
        elif atype == "certificate":
            cp2 = cp.get("certificateProperties") or {}
            not_after = cp2.get("notValidAfter")
            # certificate valid past 2030 with quantum-vulnerable signature algorithm
            if not_after and str(not_after) >= "2030-01-01":
                sig_refs = [r.get("ref") for r in cp2.get("relatedCryptographicAssets", []) if r.get("type") == "algorithm"]
                sig_pqc = None
                for sr in sig_refs:
                    sc = comps_by_ref.get(sr)
                    if sc:
                        sig_pqc = _props(sc).get("cdx:crypto:pqc:class")
                if sig_pqc in ("quantum-vulnerable-signature", "quantum-vulnerable-public-key"):
                    emit("PQC-007", "medium",
                         f"Certificate {name} is valid past 2030 with a quantum-vulnerable signature",
                         [ref], "Re-issue the certificate with ML-DSA-65 or SLH-DSA before 2030.",
                         {"nist-ir-8547": "Tables 2"})
        elif atype == "protocol":
            pp = cp.get("protocolProperties") or {}
            if pp.get("type") == "tls" and str(pp.get("version", "")) in ("1.0", "1.1"):
                emit("CBS-003", "medium", f"Protocol TLS {pp.get('version')} is deprecated",
                     [ref], "Disable TLS 1.0/1.1 and enable TLS 1.2+ (prefer 1.3).", {"nist-800-52": "Section 3"})
    return out


def check_compliance(bom_or_result: Any, policy: str = "quantum_safe") -> dict[str, Any]:
    """cbomkit-compatible quantum_safe policy evaluation."""
    bom = _bom_from(bom_or_result)
    findings: list[dict[str, Any]] = []
    for comp in _components(bom):
        if comp.get("type") != "cryptographic-asset":
            continue
        ref = comp.get("bom-ref")
        cp = comp.get("cryptoProperties")
        if not cp:
            findings.append({"bom-ref": ref, "result": "unknown", "rule": "missing_crypto_properties",
                             "property": "cryptoProperties"})
            continue
        if cp.get("assetType") != "algorithm":
            continue
        ap = cp.get("algorithmProperties") or {}
        name = comp.get("name") or ""
        oid = cp.get("oid")
        primitive = ap.get("primitive")
        level = ap.get("nistQuantumSecurityLevel")
        if isinstance(level, (int, float)) and level > 0:
            findings.append({"bom-ref": ref, "result": "quantum-safe", "rule": "nist_qs_level",
                             "value": level, "referenceValue": 1, "property": "nistQuantumSecurityLevel"})
            continue
        if primitive is None:
            findings.append({"bom-ref": ref, "result": "unknown", "rule": "missing_primitive",
                             "property": "cryptoProperties.algorithmProperties.primitive"})
            continue
        if primitive in _ASYM_PRIMITIVES:
            if oid and oid in _QS_OIDS:
                findings.append({"bom-ref": ref, "result": "quantum-safe", "rule": "asymmetric_quantum_safe",
                                 "value": oid, "referenceList": sorted(_QS_OIDS),
                                 "property": "cryptoProperties.oid"})
                continue
            lname = name.lower()
            hit = next((n for n in _QS_NAMES if n in lname), None)
            if hit:
                findings.append({"bom-ref": ref, "result": "quantum-safe", "rule": "asymmetric_quantum_safe",
                                 "value": name, "referenceList": _QS_NAMES, "property": "name"})
                continue
            if primitive in ("unknown", "other"):
                findings.append({"bom-ref": ref, "result": "unknown", "rule": "asymmetric_quantum_safe",
                                 "value": name, "referenceList": _QS_NAMES, "property": "name"})
            else:
                findings.append({"bom-ref": ref, "result": "quantum-vulnerable", "rule": "asymmetric_quantum_safe",
                                 "value": name, "referenceList": _QS_NAMES, "property": "name"})
        else:
            findings.append({"bom-ref": ref, "result": "na", "rule": "symmetric_na",
                             "value": primitive, "property": "algorithmProperties.primitive"})
    global_ok = not any(f.get("result") in ("quantum-vulnerable", "unknown") for f in findings)
    return {"globalComplianceStatus": global_ok, "findings": findings,
            "serviceName": "pycbom quantum_safe policy", "policy": policy}
