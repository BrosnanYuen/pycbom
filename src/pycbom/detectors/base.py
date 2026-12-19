"""Detection context and helpers shared by all detectors."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..crypto import registry
from ..engine.lang import SourceText
from ..models import (
    Asset,
    Diagnostic,
    Finding,
    Location as ModelLocation,
    ScanConfig,
    confidence_rank,
    severity_rank,
)


def make_location(src: SourceText, pos: int, *, symbol: str | None = None, length: int = 60) -> ModelLocation:
    line, col = src.line_col(pos)
    sym = symbol
    if sym is None:
        sym = src.text[pos:pos + length].splitlines()[0] if pos < len(src.text) else ""
    return ModelLocation(
        path=src.path,
        line=line,
        column=col,
        offset=max(0, col - 1),
        symbol=(sym or "").strip()[:250],
        context=src.snippet(pos, 160) or None,
    )


def find_literal_value(src: SourceText, pos: int, *, max_gap: int = 300) -> str | None:
    lit = src.literal_near(pos, max_gap=max_gap)
    return lit.value if lit is not None else None


_NON_ALGORITHM_WORDS = {
    "unknown", "none", "null", "undefined", "true", "false", "default",
    "encrypt", "decrypt", "sign", "verify", "digest", "tag", "keygen",
    "keyderive", "keyagreement", "key-exchange", "key-agree", "derivebits",
    "derivekey", "generatekey", "importkey", "exportkey", "wrapkey",
    "unwrapkey", "encapsulate", "decapsulate", "ciphertext", "plaintext",
    "raw", "raw-public", "raw-seed", "jwk", "pkcs8", "spki", "der", "pem",
    "dir", "unsupported", "notsupportederror", "format", "key", "secret",
}


def _plausible_algorithm(meta: dict[str, Any], raw: str | None) -> bool:
    """Reject malformed/dynamic strings that leaked out of a source expression."""
    name = str(meta.get("name") or "").strip()
    if not name or name.lower() in _NON_ALGORITHM_WORDS:
        return False
    if len(name) > 80:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        return False
    if any(tok in name for tok in ("${", "#{", "{{", "}}", "\n", "\r")):
        return False
    if any(q in name for q in ("'", '"', "`")):
        return False
    # Unknown fallback names (no OID/family/primitive) should look like a
    # technical algorithm token, not an error message or free-form text.
    if not meta.get("oid") and not meta.get("family") and not meta.get("primitive"):
        if len(name) < 2 or any(ch.isspace() for ch in name):
            return False
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+/()\-]*$", name):
            return False
        if raw and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+/()\-]*$", str(raw).strip().strip("'\"")):
            return False
    return True


@dataclass
class DetectionContext:
    config: ScanConfig
    assets: dict[str, Asset] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    dependencies: dict[str, set[str]] = field(default_factory=dict)  # ref -> dependsOn asset keys
    provides: dict[str, set[str]] = field(default_factory=dict)      # library key -> provided alg keys
    withheld_narrative: int = 0
    _seen_findings: set[tuple] = field(default_factory=set)

    # ------------------------------------------------------------------ assets
    def _asset(self, key: str, kind: str, name: str) -> Asset:
        asset = self.assets.get(key)
        if asset is None:
            asset = Asset(kind=kind, name=name, key=key)
            self.assets[key] = asset
        return asset

    def _merge_props(self, asset: Asset, props: dict[str, str] | None) -> None:
        if not props:
            return
        for k, v in props.items():
            if v is None:
                continue
            sv = str(v)
            if k in asset.properties and asset.properties[k] and sv not in asset.properties[k].split(","):
                existing = asset.properties[k].split(",")
                if sv not in existing:
                    asset.properties[k] = existing and asset.properties[k] + "," + sv or sv
            else:
                asset.properties[k] = sv

    def _enrich_algorithm(self, meta: dict[str, Any]) -> dict[str, Any]:
        out = dict(meta)
        name = out.get("name") or "unknown"
        key_size = out.get("key_size")
        family = out.get("family")
        curve = out.get("ellipticCurve")
        if not out.get("parameterSetIdentifier") and key_size:
            fam = out.get("family")
            nm = registry.compact(name)
            if fam in ("RSASSA-PKCS1", "RSASSA-PSS", "RSAES-OAEP", "FFDH", "DH") or nm.startswith(("rsa", "dsa", "dh", "ffdh")):
                out["parameterSetIdentifier"] = str(key_size)
        if out.get("classicalSecurityLevel") is None:
            out["classicalSecurityLevel"] = registry.classical_security(name, key_size, curve)
        if out.get("nistQuantumSecurityLevel") is None:
            out["nistQuantumSecurityLevel"] = registry._nist_level_for_classical(name, key_size, family)
        pqc = registry.classify_pqc(out)
        if pqc:
            out["pqc"] = pqc
        cnsa = registry.classify_cnsa(out)
        if cnsa:
            out["cnsa"] = cnsa
        return out

    def _pqc_props(self, meta: dict[str, Any]) -> dict[str, str]:
        props: dict[str, str] = {}
        pqc = meta.get("pqc")
        if pqc:
            props["cdx:crypto:pqc:class"] = pqc.get("class")
            if pqc.get("deprecatedAfter"):
                props["cdx:crypto:pqc:deprecatedAfter"] = pqc["deprecatedAfter"]
            if pqc.get("disallowedAfter"):
                props["cdx:crypto:pqc:disallowedAfter"] = pqc["disallowedAfter"]
            if pqc.get("disallowedIn"):
                props["cdx:crypto:pqc:disallowedIn"] = pqc["disallowedIn"]
            if pqc.get("transition"):
                props["cdx:crypto:pqc:transition"] = pqc["transition"]
            if pqc.get("replacement"):
                props["cdx:crypto:pqc:replacement"] = pqc["replacement"]
            if pqc.get("source"):
                props["cdx:crypto:pqc:source"] = str(pqc["source"])[:500]
        cnsa = meta.get("cnsa")
        if cnsa:
            props["cdx:crypto:cnsa:status"] = cnsa
        return props

    def _make_asset_ref(self, meta: dict[str, Any]) -> str:
        oid = meta.get("oid")
        base = registry.slug(meta.get("name") or "unknown")
        key = "|".join(str(x or "") for x in (
            oid or base, meta.get("parameterSetIdentifier"), meta.get("mode"), meta.get("padding"),
            meta.get("digest"), meta.get("ellipticCurve"),
        ))
        return "algorithm:" + key

    def add_algorithm(
        self,
        raw_name: str | None,
        location: ModelLocation | None,
        *,
        rule_id: str | None = None,
        message: str | None = None,
        title: str | None = None,
        category: str = "Cryptography",
        severity: str = "info",
        confidence: str = "high",
        quantum_risk: str | None = None,
        migration_status: str | None = None,
        evidence_kind: str = "call",
        key_size: int | None = None,
        mode: str | None = None,
        padding: str | None = None,
        digest: str | None = None,
        curve: str | None = None,
        functions: Any = None,
        remediation: str | None = None,
        references: Iterable[str] = (),
        tags: Iterable[str] = (),
        properties: dict[str, str] | None = None,
        meta: dict[str, Any] | None = None,
        merge_meta: dict[str, Any] | None = None,
    ) -> str:
        """Register an algorithm asset (and optional finding). Returns asset key."""
        if meta is None:
            meta = registry.canonicalize_algorithm(
                raw_name, key_size=key_size, mode=mode, padding=padding,
                digest=digest, curve=curve, functions=functions,
            )
        if merge_meta:
            for k, v in merge_meta.items():
                if v not in (None, "", []) and meta.get(k) in (None, "", []):
                    meta[k] = v
        # fill name with key size for RSA keys when appropriate
        if meta.get("name") == "RSA" and meta.get("key_size"):
            if not re.search(r"\d", meta["name"] or ""):
                meta["name"] = f"RSA-{meta['key_size']}"
        meta = self._enrich_algorithm(meta)
        if not _plausible_algorithm(meta, raw_name):
            return ""
        asset_key = self._make_asset_ref(meta)
        display = meta.get("name") or raw_name or "unknown"
        asset = self._asset(asset_key, "algorithm", display)
        profile = asset.profile
        for k in (
            "oid", "family", "primitive", "parameterSetIdentifier", "mode", "padding",
            "ellipticCurve", "cryptoFunctions", "classicalSecurityLevel",
            "nistQuantumSecurityLevel", "digest", "key_size", "pqc", "cnsa",
        ):
            v = meta.get(k)
            if v not in (None, "", []):
                if k == "family":
                    profile["algorithmFamily"] = v
                else:
                    profile[k] = v
        # merge functions union
        if meta.get("cryptoFunctions"):
            existing = set(profile.get("cryptoFunctions") or [])
            merged = sorted(existing | set(meta["cryptoFunctions"]))
            profile["cryptoFunctions"] = merged
        if location is not None:
            asset.add_occurrence(location)
        self._merge_props(asset, self._pqc_props(meta))
        self._merge_props(asset, properties)
        if rule_id:
            rid_props = {"pycbom:ruleId": rule_id, "pycbom:ruleIds": rule_id}
            if severity:
                rid_props["pycbom:severity"] = str(severity)
            if category:
                rid_props["pycbom:category"] = category
            if quantum_risk:
                rid_props["pycbom:quantumRisk"] = quantum_risk
            if migration_status:
                rid_props["pycbom:migrationStatus"] = migration_status
            self._merge_props(asset, rid_props)
            self.add_finding(
                rule_id=rule_id, message=message or f"{display} detected",
                title=title, category=category, severity=severity, confidence=confidence,
                evidence_kind=evidence_kind, location=location, asset_ref=asset_key,
                quantum_risk=quantum_risk, migration_status=migration_status,
                tags=tuple(tags), remediation=remediation, references=tuple(references),
                properties=dict(properties or {}),
            )
        return asset_key

    def add_related_material(
        self,
        *,
        material_type: str,
        format: str,
        location: ModelLocation | None = None,
        name: str | None = None,
        size: int | None = None,
        algorithm_key: str | None = None,
        properties: dict[str, str] | None = None,
        rule_id: str | None = None,
        message: str | None = None,
        category: str = "Key material",
        severity: str = "info",
        confidence: str = "high",
        evidence_kind: str = "certificate-field",
        remediation: str | None = None,
        references: Iterable[str] = (),
        tags: Iterable[str] = (),
        identity: str | None = None,
        profile_extra: dict[str, Any] | None = None,
    ) -> str:
        fmt = format or "unknown"
        id_part = identity or (
            f"{location.path}:{location.line}" if location is not None else f"{name or material_type}"
        )
        key = f"material:{material_type}:{fmt}:{hashlib.sha256(str(id_part).encode()).hexdigest()[:16]}"
        display = name or f"{material_type} ({fmt})"
        asset = self._asset(key, "related-crypto-material", display)
        asset.profile.setdefault("materialType", material_type)
        asset.profile.setdefault("format", fmt)
        if size:
            asset.profile.setdefault("size", size)
        if profile_extra:
            for k, v in profile_extra.items():
                if v not in (None, "", []):
                    asset.profile[k] = v
        if location is not None:
            asset.add_occurrence(location)
        self._merge_props(asset, properties)
        if algorithm_key:
            self.provides.setdefault(algorithm_key, set())
            self.dependencies.setdefault(key, set()).add(algorithm_key)
        if rule_id:
            self.add_finding(
                rule_id=rule_id, message=message or f"{display} detected", category=category,
                severity=severity, confidence=confidence, evidence_kind=evidence_kind,
                location=location, asset_ref=key, remediation=remediation,
                references=tuple(references), tags=tuple(tags), properties=dict(properties or {}),
            )
            self._merge_props(asset, {"pycbom:ruleId": rule_id, "pycbom:ruleIds": rule_id})
        return key

    def add_certificate(
        self,
        record: dict[str, Any],
        location: ModelLocation,
        *,
        rule_id: str | None = "pycbom.cert.x509",
        include_finding: bool = False,
    ) -> str:
        """Register a parsed certificate record plus its key/signature algorithm assets."""
        der_sha = record.get("derSha256") or hashlib.sha256(location.path.encode()).hexdigest()
        name = record.get("subjectName") or location.path
        # short display name: CN if present else subject/file
        cn = _common_name(record.get("subjectName") or "")
        display_name = cn or record.get("subjectName") or location.path
        key = f"cert:{der_sha}"
        asset = self._asset(key, "certificate", display_name)
        profile = asset.profile
        profile["derSha256"] = der_sha
        profile["subjectName"] = record.get("subjectName") or ""
        profile["issuerName"] = record.get("issuerName") or ""
        profile["serialNumber"] = record.get("serialNumber")
        profile["notValidBefore"] = record.get("notValidBefore")
        profile["notValidAfter"] = record.get("notValidAfter")
        profile["certificateFormat"] = record.get("certificateFormat") or "X.509"
        if record.get("fileExtension"):
            profile["fileExtension"] = str(record["fileExtension"]).lstrip(".")
        tbs_sha = record.get("tbsSha256") or der_sha
        profile["fingerprint"] = {"alg": "SHA-256", "content": tbs_sha}
        profile["parseIssues"] = record.get("parseIssues") or []
        profile["readable"] = bool(record.get("readable", True))
        profile["isCA"] = bool(record.get("isCA"))
        profile["role"] = record.get("role", "leaf")
        profile["selfIssued"] = bool(record.get("selfIssued"))
        profile["extensions"] = record.get("extensions") or []
        for k in ("pathLen", "subjectKeyId", "authorityKeyId"):
            if record.get(k) is not None:
                profile[k] = record[k]
        asset.add_occurrence(location)

        props: dict[str, str] = {}
        if record.get("parseIssues"):
            props["cdx:crypto:parseIssues"] = ",".join(record["parseIssues"])
        if not record.get("readable", True):
            props["cdx:crypto:certificateReadable"] = "false"
        if record.get("authorityKeyId"):
            props["cdx:crypto:authorityKeyId"] = record["authorityKeyId"]
        if record.get("role"):
            props["cdx:crypto:certRole"] = record["role"]
        keyinfo: dict[str, Any] = record.get("key") or {}
        if keyinfo.get("rsaExponent") is not None:
            props["cdx:crypto:rsaPublicExponent"] = str(keyinfo["rsaExponent"])

        sig_key = None
        sig_meta = record.get("signatureAlgorithm")
        sig_name = record.get("signatureAlgorithmName")
        if sig_name:
            sig_meta = dict(sig_meta or registry.canonicalize_algorithm(sig_name))
            if record.get("signatureAlgorithmOid"):
                sig_meta["oid"] = record["signatureAlgorithmOid"]
            sig_meta = self._enrich_algorithm(sig_meta)
            sig_key = self._make_asset_ref(sig_meta)
            self.add_algorithm(
                None, location, meta=sig_meta, rule_id=None,
                properties={"pycbom:origin": "certificate-signature"},
            )
            # Certificates also reference their signature digest as a distinct
            # hash algorithm asset (matches reference CBOMs that emit SHA-256 /
            # SHA-384 alongside RSA/ECDSA/DSA signature algorithms).
            sig_digest = sig_meta.get("digest")
            if sig_digest:
                dig_meta = registry.canonicalize_algorithm(sig_digest)
                if dig_meta.get("name") and dig_meta.get("name") != "unknown":
                    dig_key = self.add_algorithm(
                        None, location, meta=dig_meta, rule_id=None,
                        properties={"pycbom:origin": "certificate-signature-digest"},
                    )
                    if dig_key:
                        self.dependencies.setdefault(sig_key, set()).add(dig_key)

        pub_key = None
        key_meta = record.get("keyAlgorithm")
        if keyinfo:
            if key_meta is None:
                key_meta = registry.canonicalize_algorithm(keyinfo.get("keyName"), key_size=keyinfo.get("keySize"))
            key_meta = dict(key_meta)
            key_meta["ellipticCurve"] = keyinfo.get("curveRegistry") or key_meta.get("ellipticCurve")
            if keyinfo.get("keySize"):
                key_meta["key_size"] = keyinfo["keySize"]
            if keyinfo.get("algorithmOid"):
                key_meta["oid"] = keyinfo["algorithmOid"]
            key_meta = self._enrich_algorithm(key_meta)
            key_name = keyinfo.get("keyName") or key_meta.get("name") or "key"
            key_meta["name"] = key_name if key_meta.get("name") in ("RSA", "ECDSA", "DSA") else key_meta.get("name") or key_name
            alg_key = self._make_asset_ref(key_meta)
            self.add_algorithm(None, location, meta=key_meta, rule_id=None,
                               properties={"pycbom:origin": "certificate-key"})
            spki_sha = keyinfo.get("spkiSha256") or der_sha
            pub_key = f"public-key:{spki_sha}"
            pk_asset = self._asset(pub_key, "related-crypto-material", key_name)
            pk_asset.profile["materialType"] = "public-key"
            pk_asset.profile["format"] = "DER"
            pk_asset.profile["spkiSha256"] = spki_sha
            if keyinfo.get("keySize"):
                pk_asset.profile["size"] = keyinfo["keySize"]
            if keyinfo.get("keyDerB64"):
                pk_asset.profile["value"] = keyinfo["keyDerB64"]
            pk_asset.add_occurrence(location)
            self.dependencies.setdefault(pub_key, set()).add(alg_key)
            profile["keyRef"] = pub_key
        if sig_key:
            profile["signatureAlgorithmRef"] = sig_key
        if pub_key:
            profile["publicKeyRef"] = pub_key

        self._merge_props(asset, props)
        if rule_id:
            self._merge_props(asset, {"pycbom:ruleId": rule_id, "pycbom:ruleIds": rule_id})
            if include_finding:
                self.add_finding(
                    rule_id=rule_id, message=f"X.509 certificate {display_name}",
                    category="Certificate", severity="info", confidence="high",
                    evidence_kind="certificate-field", location=location,
                    asset_ref=key, properties=props,
                )
        return key

    def add_protocol(
        self,
        protocol_type: str,
        *,
        version: str | None = None,
        location: ModelLocation | None = None,
        cipher_suites: list[dict[str, Any]] | None = None,
        related_keys: Iterable[str] = (),
        rule_id: str | None = None,
        message: str | None = None,
        category: str = "Protocol",
        severity: str = "info",
        confidence: str = "high",
        evidence_kind: str = "config-directive",
        remediation: str | None = None,
        references: Iterable[str] = (),
        tags: Iterable[str] = (),
        properties: dict[str, str] | None = None,
        identity: str | None = None,
    ) -> str:
        # Aggregate occurrences per configuration file: one protocol asset per
        # (type, version, file) with all occurrences attached (PLAN §6.4).
        loc_part = identity or (location.path if location is not None else protocol_type)
        key = f"protocol:{protocol_type}:{version or ''}:{loc_part}"
        name = protocol_type.upper() + (f" {version}" if version else "")
        asset = self._asset(key, "protocol", name)
        asset.profile["protocolType"] = protocol_type
        if location is not None:
            asset.profile.setdefault("scopePath", location.path)
        if version:
            asset.profile["version"] = str(version)
        if cipher_suites:
            asset.profile.setdefault("cipherSuites", [])
            existing_names = {c.get("name") for c in asset.profile["cipherSuites"]}
            for cs in cipher_suites:
                if cs.get("name") and cs["name"] not in existing_names:
                    asset.profile["cipherSuites"].append(cs)
                    existing_names.add(cs["name"])
        for rk in related_keys:
            self.dependencies.setdefault(key, set()).add(rk)
        if location is not None:
            asset.add_occurrence(location)
        self._merge_props(asset, properties)
        if rule_id:
            self._merge_props(asset, {"pycbom:ruleId": rule_id, "pycbom:ruleIds": rule_id})
            self.add_finding(
                rule_id=rule_id, message=message or f"{name} protocol configuration detected",
                category=category, severity=severity, confidence=confidence,
                evidence_kind=evidence_kind, location=location, asset_ref=key,
                remediation=remediation, references=tuple(references), tags=tuple(tags),
                properties=dict(properties or {}),
            )
        return key

    def add_library(
        self,
        name: str,
        version: str | None,
        *,
        purl: str | None = None,
        location: ModelLocation | None = None,
        rule_id: str | None = "pycbom.dep.crypto-library",
        provider_algorithms: Iterable[str] = (),
        properties: dict[str, str] | None = None,
        message: str | None = None,
        confidence: str = "medium",
        evidence_kind: str = "manifest-dependency",
        tags: Iterable[str] = (),
        category: str = "Dependency",
        severity: str = "info",
    ) -> str:
        p = purl or f"pkg:generic/{registry.slug(name)}@{version or 'unknown'}"
        key = f"library:{p}"
        asset = self._asset(key, "library", name)
        asset.profile["purl"] = p
        asset.profile["version"] = version or ""
        if location is not None:
            asset.add_occurrence(location)
        self._merge_props(asset, properties)
        for rid in provider_algorithms:
            self.provides.setdefault(key, set()).add(rid)
        if rule_id:
            self._merge_props(asset, {"pycbom:ruleId": rule_id, "pycbom:ruleIds": rule_id})
            self.add_finding(
                rule_id=rule_id, message=message or f"Crypto library dependency {name}{('@' + version) if version else ''}",
                category=category, severity=severity, confidence=confidence,
                evidence_kind=evidence_kind, location=location, asset_ref=key,
                tags=tuple(tags), properties=dict(properties or {}),
            )
        return key

    # ------------------------------------------------------------------ findings
    def add_finding(
        self,
        *,
        rule_id: str,
        message: str,
        category: str,
        severity: str,
        confidence: str,
        evidence_kind: str,
        location: ModelLocation | None,
        asset_ref: str | None = None,
        quantum_risk: str | None = None,
        migration_status: str | None = None,
        tags: Iterable[str] = (),
        remediation: str | None = None,
        references: Iterable[str] = (),
        properties: dict[str, str] | None = None,
        narrative: bool = False,
        title: str | None = None,
        cwe: str | None = None,
    ) -> None:
        if location is None:
            return
        if narrative and not self.config.include_narrative:
            self.withheld_narrative += 1
            return
        if severity_rank(severity) < severity_rank(self.config.min_severity):
            return
        if confidence_rank(confidence) < confidence_rank(self.config.min_confidence):
            return
        for pat in self.config.ignore_rule_ids:
            if pat == rule_id or (pat.endswith("*") and rule_id.startswith(pat[:-1])):
                return
        if category in self.config.ignore_categories:
            return
        dedupe_key = (rule_id, location.sort_key(), asset_ref)
        if dedupe_key in self._seen_findings:
            return
        self._seen_findings.add(dedupe_key)
        self.findings.append(Finding(
            rule_id=rule_id, message=message, title=title or rule_id, category=category,
            severity=severity, confidence=confidence, evidence_kind=evidence_kind,
            location=location, asset_ref=asset_ref, quantum_risk=quantum_risk,
            migration_status=migration_status, tags=tuple(tags), remediation=remediation,
            references=tuple(references), properties=dict(properties or {}), narrative=narrative,
            cwe=cwe,
        ))

    def diagnostic(self, kind: str, message: str, *, path: str | None = None, line: int | None = None) -> None:
        self.diagnostics.append(Diagnostic(kind=kind, message=message, path=path, line=line))


def _common_name(dn: str) -> str:
    for part in dn.split(","):
        part = part.strip()
        if part.startswith("CN="):
            return part[3:].strip()
    return ""
