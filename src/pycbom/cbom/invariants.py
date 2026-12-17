"""Internal CycloneDX 1.7 CBOM invariants (structure, references, identities)."""

from __future__ import annotations

import re
from typing import Any

from ..crypto import registry

DEPRECATED_CRYPTO_FIELDS = {
    "curve": ("algorithmProperties",),
    "signatureAlgorithmRef": ("certificateProperties",),
    "subjectPublicKeyRef": ("certificateProperties",),
    "certificateExtension": ("certificateProperties",),
    "algorithmRef": ("relatedCryptoMaterialProperties",),
    "cryptoRefArray": ("protocolProperties",),
}


def _walk_dicts(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_dicts(v)


def check_invariants(bom: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if not isinstance(bom, dict):
        return ["BOM is not a JSON object"]
    if bom.get("bomFormat") != "CycloneDX":
        issues.append("bomFormat must be CycloneDX")
    if bom.get("specVersion") != "1.7":
        issues.append("specVersion must be 1.7")

    components = bom.get("components") or []
    refs: dict[str, dict] = {}
    for comp in components:
        if not isinstance(comp, dict):
            continue
        ref = comp.get("bom-ref")
        if not ref:
            issues.append(f"component {comp.get('name')} missing bom-ref (invariant I4)")
            continue
        if ref in refs:
            issues.append(f"duplicate bom-ref {ref} (invariant I1)")
        refs[ref] = comp
        if comp.get("type") == "cryptographic-asset":
            cp = comp.get("cryptoProperties")
            if not isinstance(cp, dict):
                issues.append(f"{ref}: cryptographic-asset missing cryptoProperties (invariant I4)")
                continue
            asset_type = cp.get("assetType")
            if not asset_type:
                issues.append(f"{ref}: cryptoProperties missing assetType (invariant I4)")
            if asset_type == "algorithm":
                ap = cp.get("algorithmProperties") or {}
                if not cp.get("oid"):
                    # allowed only when explicitly marked missingOid
                    props = {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}
                    if props.get("pycbom:missingOid") != "true":
                        issues.append(f"{ref}: algorithm component has no oid and no pycbom:missingOid=true (invariant I4)")
                fam = ap.get("algorithmFamily")
                if fam and fam not in registry.algorithm_families():
                    issues.append(f"{ref}: algorithmFamily {fam!r} not in registry enum (invariant I3)")
                curve = ap.get("ellipticCurve")
                if curve and curve not in registry.elliptic_curves():
                    issues.append(f"{ref}: ellipticCurve {curve!r} not in registry enum (invariant I3)")
                if ap.get("primitive") and ap["primitive"] not in registry._VALID_PRIMITIVES:
                    issues.append(f"{ref}: invalid primitive {ap['primitive']!r}")
                if ap.get("mode") and ap["mode"] not in registry._VALID_MODES:
                    issues.append(f"{ref}: invalid mode {ap['mode']!r}")
                if ap.get("padding") and ap["padding"] not in registry._VALID_PADDINGS:
                    issues.append(f"{ref}: invalid padding {ap['padding']!r}")
                # PQC table consistency
                pq = registry.pq_entry_by_oid(cp.get("oid"))
                if pq:
                    if ap.get("nistQuantumSecurityLevel") != pq.get("nistQuantumSecurityLevel"):
                        issues.append(
                            f"{ref}: PQ table says nistQuantumSecurityLevel {pq.get('nistQuantumSecurityLevel')}, "
                            f"component says {ap.get('nistQuantumSecurityLevel')} (invariant I3)"
                        )
                    if pq.get("parameterSet") and ap.get("parameterSetIdentifier") != pq.get("parameterSet"):
                        issues.append(f"{ref}: PQ table parameter set mismatch (invariant I3)")
            if asset_type == "certificate":
                cp2 = cp.get("certificateProperties") or {}
                for dep in ("signatureAlgorithmRef", "subjectPublicKeyRef", "certificateExtension"):
                    if dep in cp2:
                        issues.append(f"{ref}: deprecated certificate field {dep} emitted (invariant I5)")
                ext = cp2.get("certificateFileExtension")
                if ext and (ext.startswith(".") or " " in ext):
                    issues.append(f"{ref}: certificateFileExtension {ext!r} should be an extension without dot")
            if asset_type == "related-crypto-material":
                rm = cp.get("relatedCryptoMaterialProperties") or {}
                if rm.get("type") in ("private-key", "secret-key") and rm.get("value"):
                    issues.append(f"{ref}: private/secret key material must never carry a value (invariant I5)")
                if rm.get("type") == "private-key" and isinstance(rm.get("value"), str):
                    issues.append(f"{ref}: private key value emitted (invariant I5)")
            if asset_type == "protocol":
                pp = cp.get("protocolProperties") or {}
                if pp.get("cryptoRefArray"):
                    issues.append(f"{ref}: deprecated protocol field cryptoRefArray emitted (invariant I5)")
    # invariant 2: unique algorithm identity
    identities: dict[tuple, str] = {}
    for ref, comp in refs.items():
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") != "algorithm":
            continue
        ap = cp.get("algorithmProperties") or {}
        props = {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}
        ident = (
            cp.get("oid") or None,
            comp.get("name") or "",
            ap.get("parameterSetIdentifier") or None,
            ap.get("mode") or None,
            ap.get("padding") or None,
            ap.get("ellipticCurve") or None,
            props.get("pycbom:digest") or None,
        )
        if ident in identities and identities[ident] != ref:
            issues.append(f"algorithm identity collision {ident}: {identities[ident]} and {ref} (invariant I2)")
        else:
            identities[ident] = ref
    # reference resolution
    valid_refs = set(refs) | {"subject"}
    meta = bom.get("metadata") or {}
    subject = meta.get("component") or {}
    if subject.get("bom-ref"):
        valid_refs.add(subject["bom-ref"])
    for comp in components:
        ref = comp.get("bom-ref")
        cp = comp.get("cryptoProperties") or {}
        for asset_type, field in (
            ("certificate", "certificateProperties"),
            ("protocol", "protocolProperties"),
            ("related-crypto-material", "relatedCryptoMaterialProperties"),
        ):
            if cp.get("assetType") == asset_type:
                block = cp.get(field) or {}
                for rel in block.get("relatedCryptographicAssets", []) or []:
                    r = rel.get("ref") if isinstance(rel, dict) else None
                    if r and r not in valid_refs:
                        issues.append(f"{ref}: relatedCryptographicAssets ref does not resolve: {r} (invariant I1)")
                if asset_type == "protocol":
                    for cs in block.get("cipherSuites", []) or []:
                        for a in cs.get("algorithms", []) or []:
                            if isinstance(a, str) and a not in valid_refs:
                                issues.append(f"{ref}: cipherSuite algorithm ref does not resolve: {a} (invariant I1)")
    for dep in bom.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        ref = dep.get("ref")
        if ref and ref not in valid_refs:
            issues.append(f"dependencies ref does not resolve: {ref} (invariant I1)")
        for key in ("dependsOn", "provides"):
            for t in dep.get(key, []) or []:
                if t not in valid_refs:
                    issues.append(f"dependencies.{key} of {ref} does not resolve: {t} (invariant I1)")
    # deprecated fields anywhere in crypto properties
    for comp in components:
        cp = comp.get("cryptoProperties") or {}
        for field, containers in DEPRECATED_CRYPTO_FIELDS.items():
            for container in containers:
                if isinstance(cp.get(container), dict) and field in cp[container]:
                    issues.append(f"{comp.get('bom-ref')}: deprecated field {field} in {container} (invariant I5)")
        for occ in ((comp.get("evidence") or {}).get("occurrences") or []):
            if "column" in occ:
                issues.append(f"{comp.get('bom-ref')}: occurrence has unsupported column field (invariant I5)")
            if "location" not in occ or not occ.get("location"):
                issues.append(f"{comp.get('bom-ref')}: occurrence missing location (invariant I5)")
    return issues
