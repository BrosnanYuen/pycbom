"""CycloneDX 1.7 CBOM builder."""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

from ..crypto import registry
from ..models import Asset, ScanResult, utc_now_iso
from ..version import __version__


def _slug(value: str) -> str:
    return registry.slug(value)


def _asset_bom_ref(asset: Asset, taken: dict[str, Asset]) -> str:
    p = asset.profile
    if asset.kind == "algorithm":
        name = asset.name or "unknown"
        slug = _slug(name)
        oid = p.get("oid")
        base = f"crypto/algorithm/{slug}@{oid}" if oid else f"crypto/algorithm/{slug}@name:{slug}"
        extras: list[str] = []
        param = p.get("parameterSetIdentifier")
        if param and str(param) not in slug:
            extras.append(str(param))
        curve = p.get("ellipticCurve")
        if curve and curve.split("/")[-1].lower() not in slug and _slug(curve.split("/")[-1]) not in slug:
            extras.append("curve:" + _slug(curve.split("/")[-1]))
        digest = p.get("digest")
        if digest and str(digest).replace("-", "").lower() not in slug.replace("-", ""):
            extras.append("digest:" + str(digest))
        mode = p.get("mode")
        if mode and mode.lower() not in slug:
            extras.append("mode:" + str(mode))
        ref = base + ("/" + "/".join(extras) if extras else "")
    elif asset.kind == "certificate":
        der = p.get("derSha256") or hashlib.sha256(asset.key.encode()).hexdigest()
        name_slug = _slug(asset.name or "certificate")
        ref = f"crypto/certificate/{name_slug}@sha256:{der}"
    elif asset.kind == "related-crypto-material":
        mt = p.get("materialType") or "other"
        if mt == "public-key" and p.get("spkiSha256"):
            ref = f"crypto/public-key/{_slug(asset.name or 'key')}@spki-sha256:{p['spkiSha256']}"
        else:
            fmt = _slug(str(p.get("format") or "unknown"))
            loc_hash = hashlib.sha256(asset.key.encode()).hexdigest()[:16]
            ref = f"crypto/related-crypto-material/{mt}/{fmt}@loc:{loc_hash}"
    elif asset.kind == "protocol":
        ptype = p.get("protocolType") or "other"
        ver = p.get("version")
        scope_path = str(p.get("scopePath") or asset.key)
        loc_hash = hashlib.sha256(scope_path.encode()).hexdigest()[:12]
        ref = f"crypto/protocol/{ptype}" + (f"/{ver}" if ver else "") + f"@loc:{loc_hash}"
    elif asset.kind == "library":
        ref = p.get("purl") or f"pkg:generic/{_slug(asset.name)}@{p.get('version') or 'unknown'}"
    else:
        ref = f"crypto/{asset.kind}/{_slug(asset.name)}"

    base = ref
    n = 2
    while ref in taken and taken[ref] is not asset:
        ref = f"{base}~{n}"
        n += 1
    return ref


def _occ_list(asset: Asset) -> list[dict[str, Any]]:
    seen: set[tuple] = set()
    out: list[dict[str, Any]] = []
    for loc in sorted(asset.occurrences, key=lambda x: x.sort_key()):
        if loc is None:
            continue
        occ = loc.occurrence()
        key = (occ.get("location"), occ.get("line"), occ.get("offset"), occ.get("symbol"))
        if key in seen:
            continue
        seen.add(key)
        out.append(occ)
    return out


def _props_dict(props: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    for k in sorted(props):
        v = props[k]
        if v is None:
            continue
        sv = str(v)
        if not sv:
            continue
        out.append({"name": str(k), "value": sv[:2000]})
    return out


def _sorted_refs(values: Any, valid: dict[str, Asset]) -> list[str]:
    return sorted({v for v in (values or []) if v in valid})


def _algorithm_props(asset: Asset) -> dict[str, Any]:
    p = asset.profile
    ap: dict[str, Any] = {}
    prim = p.get("primitive")
    if prim:
        ap["primitive"] = prim
    fam = p.get("algorithmFamily") or p.get("family")
    if fam and fam in registry.algorithm_families():
        ap["algorithmFamily"] = fam
    if p.get("parameterSetIdentifier"):
        ap["parameterSetIdentifier"] = str(p["parameterSetIdentifier"])
    curve = p.get("ellipticCurve")
    if curve and curve in registry.elliptic_curves():
        ap["ellipticCurve"] = curve
    elif p.get("curve"):
        c = registry.canonical_curve(p.get("curve"))
        if c and c in registry.elliptic_curves():
            ap["ellipticCurve"] = c
    if p.get("mode"):
        ap["mode"] = p["mode"]
    if p.get("padding"):
        ap["padding"] = p["padding"]
    if p.get("cryptoFunctions"):
        funcs = [f for f in p["cryptoFunctions"] if f in registry._VALID_FUNCTIONS]
        if funcs:
            ap["cryptoFunctions"] = sorted(set(funcs))
    if p.get("classicalSecurityLevel") is not None:
        try:
            v = int(p["classicalSecurityLevel"])
            if v >= 0:
                ap["classicalSecurityLevel"] = v
        except Exception:
            pass
    if p.get("nistQuantumSecurityLevel") is not None:
        try:
            v = int(p["nistQuantumSecurityLevel"])
            if 0 <= v <= 6:
                ap["nistQuantumSecurityLevel"] = v
        except Exception:
            pass
    return ap


def _component_for(asset: Asset, ref: str, ref_by_key: dict[str, str], valid: dict[str, Asset]) -> dict[str, Any]:
    p = asset.profile
    comp: dict[str, Any] = {"type": "cryptographic-asset" if asset.kind != "library" else "library",
                            "bom-ref": ref, "name": asset.name or "unknown"}
    if asset.kind == "library":
        if p.get("version"):
            comp["version"] = str(p["version"])
        if p.get("purl"):
            comp["purl"] = p["purl"]
    if p.get("description"):
        comp["description"] = str(p["description"])[:2000]
    occs = _occ_list(asset)
    if occs:
        comp["evidence"] = {"occurrences": occs}
    props = _props_dict(asset.properties)
    if props:
        comp["properties"] = props

    if asset.kind == "algorithm":
        cp: dict[str, Any] = {"assetType": "algorithm"}
        ap = _algorithm_props(asset)
        if ap:
            cp["algorithmProperties"] = ap
        if p.get("oid"):
            cp["oid"] = str(p["oid"])
        comp["cryptoProperties"] = cp
    elif asset.kind == "certificate":
        cprops: dict[str, Any] = {}
        for k in ("serialNumber", "subjectName", "issuerName", "notValidBefore", "notValidAfter"):
            if p.get(k):
                cprops[k] = p[k]
        cprops["certificateFormat"] = p.get("certificateFormat") or "X.509"
        if p.get("fileExtension"):
            cprops["certificateFileExtension"] = str(p["fileExtension"]).lstrip(".")
        if p.get("fingerprint"):
            cprops["fingerprint"] = p["fingerprint"]
        if p.get("certificateState"):
            cprops["certificateState"] = p["certificateState"]
        for dk in ("creationDate", "activationDate", "deactivationDate", "revocationDate", "destructionDate"):
            if p.get(dk):
                cprops[dk] = p[dk]
        if p.get("extensions"):
            cprops["certificateExtensions"] = p["extensions"]
        related: list[dict[str, str]] = []
        for key_field, rtype in (("signatureAlgorithmRef", "algorithm"), ("publicKeyRef", "publicKey")):
            target = p.get(key_field)
            if target and target in ref_by_key:
                related.append({"type": rtype, "ref": ref_by_key[target]})
        if related:
            cprops["relatedCryptographicAssets"] = related
        comp["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": cprops}
    elif asset.kind == "protocol":
        pprops: dict[str, Any] = {"type": p.get("protocolType") or "other"}
        if p.get("version"):
            pprops["version"] = str(p["version"])
        suites = []
        for cs in p.get("cipherSuites", []) or []:
            entry: dict[str, Any] = {}
            if cs.get("name"):
                entry["name"] = str(cs["name"])[:200]
            refs = []
            for a in cs.get("algorithms", []) or []:
                if isinstance(a, str) and a in ref_by_key:
                    refs.append(ref_by_key[a])
            if refs:
                entry["algorithms"] = sorted(set(refs))
            if entry:
                suites.append(entry)
        if suites:
            pprops["cipherSuites"] = suites
        related = []
        for k in p.get("relatedKeys", []) or []:
            if k in ref_by_key:
                related.append({"type": "algorithm", "ref": ref_by_key[k]})
        if related:
            pprops["relatedCryptographicAssets"] = sorted(related, key=lambda x: x["ref"])
        comp["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": pprops}
    elif asset.kind == "related-crypto-material":
        mt = p.get("materialType") or "other"
        rm: dict[str, Any] = {"type": mt}
        if p.get("id"):
            rm["id"] = str(p["id"])
        if p.get("state"):
            rm["state"] = p["state"]
        if p.get("createdAt"):
            rm["creationDate"] = p["createdAt"]
        if p.get("expiresAt"):
            rm["expirationDate"] = p["expiresAt"]
        if p.get("size"):
            rm["size"] = int(p["size"])
        if p.get("format"):
            rm["format"] = str(p["format"])
        if mt == "public-key":
            if p.get("value"):
                rm["value"] = p["value"]
            fp = p.get("spkiSha256")
            if fp:
                rm["fingerprint"] = {"alg": "SHA-256", "content": fp}
        if p.get("fingerprint") and "fingerprint" not in rm:
            fpv = p["fingerprint"]
            if isinstance(fpv, dict):
                rm["fingerprint"] = fpv
            elif isinstance(fpv, str) and len(fpv) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", fpv):
                rm["fingerprint"] = {"alg": "SHA-256", "content": fpv.lower()}
        comp["cryptoProperties"] = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rm}
    return comp


def build_cbom(result: ScanResult) -> dict[str, Any]:
    cfg = result.config
    now = cfg.now if cfg is not None else None
    timestamp = utc_now_iso(now) if now or True else utc_now_iso()
    if result.metadata.timestamp:
        timestamp = result.metadata.timestamp

    assets = sorted(result.assets, key=lambda a: (a.kind, a.name.lower(), a.key))
    # assign bom refs deterministically
    taken: dict[str, Asset] = {}
    ref_by_key: dict[str, str] = {}
    for asset in assets:
        ref = _asset_bom_ref(asset, taken)
        taken[ref] = asset
        ref_by_key[asset.key] = ref
        asset.bom_ref = ref

    # merge finding-derived properties onto assets
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    def rank_name(s: str) -> int:
        return severity_rank.get(str(s).lower(), 0)
    asset_by_key = {a.key: a for a in assets}
    for f in result.findings:
        if f.asset_ref and f.asset_ref in asset_by_key:
            a = asset_by_key[f.asset_ref]
            a.properties.setdefault("pycbom:ruleId", f.rule_id)
            rids = set((a.properties.get("pycbom:ruleIds") or "").split(",")) - {""}
            rids.add(f.rule_id)
            a.properties["pycbom:ruleIds"] = ",".join(sorted(rids))
            # keep highest severity
            cur = a.properties.get("pycbom:severity")
            if not cur or rank_name(f.severity) > rank_name(cur):
                a.properties["pycbom:severity"] = str(f.severity)
            if f.category:
                cats = set((a.properties.get("pycbom:category") or "").split(",")) - {""}
                cats.add(f.category)
                a.properties["pycbom:category"] = ",".join(sorted(cats))
            if f.quantum_risk:
                a.properties["pycbom:quantumRisk"] = f.quantum_risk
            if f.migration_status:
                a.properties["pycbom:migrationStatus"] = f.migration_status

    # ensure PQC/CNSA props from profile meta (in case asset not enriched via add_algorithm)
    for a in assets:
        if a.kind == "algorithm":
            p = a.profile
            if p.get("digest"):
                a.properties.setdefault("pycbom:digest", str(p["digest"]))
            meta = {
                "name": a.name,
                "family": p.get("algorithmFamily") or p.get("family"),
                "primitive": p.get("primitive"),
                "oid": p.get("oid"),
                "key_size": p.get("key_size"),
                "parameterSetIdentifier": p.get("parameterSetIdentifier"),
                "ellipticCurve": p.get("ellipticCurve"),
            }
            if meta.get("oid") or meta.get("family") or meta.get("name"):
                pqc = registry.classify_pqc(meta)
                if pqc and "cdx:crypto:pqc:class" not in a.properties:
                    a.properties["cdx:crypto:pqc:class"] = pqc["class"]
                    for k in ("deprecatedAfter", "disallowedAfter", "disallowedIn", "transition", "replacement"):
                        if pqc.get(k):
                            a.properties[f"cdx:crypto:pqc:{k}"] = str(pqc[k])[:500]
                cnsa = registry.classify_cnsa(meta)
                if cnsa and "cdx:crypto:cnsa:status" not in a.properties:
                    a.properties["cdx:crypto:cnsa:status"] = cnsa
            if "pycbom:scope" not in a.properties:
                pass

    used_refs = {asset.key: ref for asset, ref in ((a, ref_by_key[a.key]) for a in assets)}
    # resolve dependencies/provides
    depends: dict[str, set[str]] = {}
    provides: dict[str, set[str]] = {}
    for dep in result.dependencies:
        ref = ref_by_key.get(dep.ref)
        if not ref:
            continue
        for k in dep.depends_on:
            t = ref_by_key.get(k)
            if t and t != ref:
                depends.setdefault(ref, set()).add(t)
        for k in dep.provides:
            t = ref_by_key.get(k)
            if t and t != ref:
                provides.setdefault(ref, set()).add(t)
    # certificate links
    for asset in assets:
        ref = ref_by_key.get(asset.key)
        if not ref:
            continue
        if asset.kind == "certificate":
            for field in ("signatureAlgorithmRef", "publicKeyRef"):
                tkey = asset.profile.get(field)
                tref = ref_by_key.get(tkey) if tkey else None
                if tref:
                    depends.setdefault(ref, set()).add(tref)

    components: list[dict[str, Any]] = []
    for asset in assets:
        ref = ref_by_key[asset.key]
        if asset.kind == "algorithm" and not asset.profile.get("oid"):
            asset.properties.setdefault("pycbom:missingOid", "true")
        comp = _component_for(asset, ref, ref_by_key, taken)
        if asset.kind == "related-crypto-material":
            # link key material -> algorithm(s) it depends on (from deps map)
            refs = sorted(depends.get(ref, set()))
            if refs:
                rm = comp["cryptoProperties"]["relatedCryptoMaterialProperties"]
                rm["relatedCryptographicAssets"] = [{"type": "algorithm", "ref": r} for r in refs]
        components.append(comp)

    dep_list = []
    all_refs = sorted(set(depends) | set(provides))
    for ref in all_refs:
        entry: dict[str, Any] = {"ref": ref}
        if depends.get(ref):
            entry["dependsOn"] = sorted(depends[ref])
        if provides.get(ref):
            entry["provides"] = sorted(provides[ref])
        if len(entry) > 1:
            dep_list.append(entry)

    # serial number
    scan_digest = result.metadata.scan_digest or hashlib.sha256(
        "|".join(sorted(ref_by_key.values())).encode()
    ).hexdigest()
    serial = cfg.serial_number if cfg is not None and cfg.serial_number else None
    if serial:
        serial_number = serial
    elif cfg is not None and cfg.deterministic:
        uid = uuid.uuid5(uuid.NAMESPACE_URL, "pycbom:" + scan_digest + ":" + timestamp)
        serial_number = f"urn:uuid:{uid}"
    else:
        serial_number = f"urn:uuid:{uuid.uuid4()}"

    subject_name = result.metadata.target or "."
    subject_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": "subject",
        "name": subject_name[:200] or "scanned-project",
        "properties": [
            {"name": "pycbom:scanTarget", "value": subject_name},
            {"name": "pycbom:languages", "value": ",".join(sorted(set(result.metadata.languages)))},
            {"name": "pycbom:ruleset", "value": f"pycbom/{__version__}"},
            {"name": "pycbom:scanDigest", "value": scan_digest},
        ],
    }

    bom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool:pycbom",
                        "name": "pycbom",
                        "version": __version__,
                        "supplier": {"name": "pycbom"},
                        "purl": f"pkg:pypi/pycbom@{__version__}",
                    }
                ]
            },
            "component": subject_component,
            "lifecycles": [{"phase": "build"}],
        },
        "components": components,
        "dependencies": dep_list,
    }
    top_props = [{"name": "pycbom:scanDigest", "value": scan_digest}]
    bom["properties"] = top_props
    return bom
