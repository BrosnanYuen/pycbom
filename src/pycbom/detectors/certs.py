"""Certificate and key material detector."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..crypto import registry
from ..models import Location as ModelLocation
from ..parse.certs import (
    ParsedCrypto,
    parse_crypto_binary,
    parse_crypto_text,
    parse_jwk,
)
from ..parse.der import read_node
from ..parse.x509 import parse_certificate_der
from ..parse.pem import parse_pem_blocks
from ..rules import register_rule
from .base import DetectionContext
from .common import add_algo

_RULES = [
    ("pycbom.cert.x509", "X.509 certificate detected", "Certificate", "info", ["theia:certificates", "cdxgen:certificates"]),
    ("pycbom.cert.csr", "Certificate signing request detected", "Certificate", "info", ["cryptoscan:CERT-CSR-001", "cdxgen:certificates"]),
    ("pycbom.cert.unreadable", "Unreadable certificate entry", "Certificate", "low", ["cdxgen:cert-unreadable"]),
    ("pycbom.cert.expired", "Expired certificate", "Certificate", "medium", ["cryptoscan:CERT-EXPIRY-001"]),
    ("pycbom.cert.not_yet_valid", "Certificate not yet valid", "Certificate", "medium", ["cryptoscan:CERT-EXPIRY-001"]),
    ("pycbom.cert.self_signed", "Self-signed certificate", "Certificate", "low", ["cryptoscan:CERT-SELFSIGNED-001"]),
    ("pycbom.cert.weak_signature", "Certificate signed with weak hash", "Certificate", "high", ["cryptoscan:CERT-SIGALG-WEAK-001"]),
    ("pycbom.key.private", "Private key material detected", "Key material", "high", ["cryptoscan:KEY-001", "theia:secrets", "cdxgen:key"]),
    ("pycbom.key.encrypted", "Encrypted private key material", "Key material", "info", ["cdxgen:key"]),
    ("pycbom.key.public", "Public key material detected", "Key material", "info", ["cdxgen:public-key"]),
    ("pycbom.key.keystore", "Keystore detected", "Key material", "medium", ["cdxgen:keystore", "theia:certificates"]),
    ("pycbom.key.pgp", "OpenPGP key detected", "Key material", "info", ["theia:secrets", "cdxgen:openpgp"]),
    ("pycbom.key.jwk", "JWK/JWKS key detected", "Key material", "info", ["cryptoscan:KEY-JWK-001", "cdxgen:jwk"]),
    ("pycbom.key.algorithm", "Key algorithm", "Asymmetric Encryption", "info", ["cdxgen:key"]),
    ("pycbom.trust.compromised", "Certificate with publicly compromised CA key", "Trust", "critical", ["cryptoscan:TRUST-COMPROMISED-KEY-001"]),
    ("pycbom.trust.distrusted_root", "Certificate chain anchored on distrusted root", "Trust", "high", ["cryptoscan:TRUST-DISTRUSTED-ROOT-001"]),
]
for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=None, category=_cat, severity=_sev, parity_refs=_parity, tags=("certificate", "key"))

# ---------------------------------------------------------------------------
# Trust table helpers (data: cryptoscan trust_keys.json, Apache-2.0)
# ---------------------------------------------------------------------------

_TRUST_CACHE: dict[str, Any] | None = None


def _trust_index() -> dict[str, Any]:
    global _TRUST_CACHE
    if _TRUST_CACHE is not None:
        return _TRUST_CACHE
    rows = registry.trust_keys()
    by_spki: dict[str, dict] = {}
    by_cert: dict[str, dict] = {}
    by_aki: dict[str, dict] = {}
    by_name: list[dict] = []
    for row in rows:
        if row.get("spkiSha256"):
            by_spki[row["spkiSha256"].lower()] = row
        for h in row.get("certSha256", []) or []:
            by_cert[h.lower()] = row
        # derive AKI (SHA-1 of subjectPublicKey BIT STRING) from the spki DER blob
        spki_b64 = row.get("spkiDer")
        if spki_b64:
            try:
                der = base64.b64decode(spki_b64)
                from ..parse.x509 import parse_spki
                node = read_node(der, 0)
                info = parse_spki(der, node, der)
                key_bytes = base64.b64decode(info.get("keyDerB64") or "")
                aki = hashlib.sha1(key_bytes).hexdigest().upper()
                by_aki[aki] = row
            except Exception:
                pass
        if row.get("name"):
            by_name.append(row)
    _TRUST_CACHE = {"by_spki": by_spki, "by_cert": by_cert, "by_aki": by_aki, "by_name": by_name}
    return _TRUST_CACHE


def _norm_hex(s: str | None) -> str:
    return (s or "").replace(":", "").replace(" ", "").lower().lstrip("0x")


def _check_trust(ctx: DetectionContext, path: str, line: int, cert_asset_key: str, profile: dict[str, Any], loc: ModelLocation) -> None:
    idx = _trust_index()
    der_sha = (profile.get("derSha256") or "").lower()
    spki_sha = ((profile.get("keyRef") or ":").split(":")[-1] if profile.get("keyRef") else "").lower()
    # public key asset stores spkiSha256; find it
    if profile.get("keyRef") and profile["keyRef"] in ctx.assets:
        spki_sha = (ctx.assets[profile["keyRef"]].profile.get("spkiSha256") or "").lower()
    aki = _norm_hex(profile.get("authorityKeyId"))
    subject = profile.get("subjectName") or ""
    issuer = profile.get("issuerName") or ""
    status = None
    row = None
    # Rule 1 / 3: own key or own certificate hash
    if spki_sha and spki_sha in idx["by_spki"]:
        row = idx["by_spki"][spki_sha]
        status = row.get("status")
    if row is None and der_sha and der_sha in idx["by_cert"]:
        row = idx["by_cert"][der_sha]
        status = row.get("status")
    # Rule 2 / 4: issued by a listed key/root (AKI or issuer DN)
    if row is None and aki and aki in idx["by_aki"]:
        row = idx["by_aki"][aki]
        status = row.get("status")
    if row is None:
        for r in idx["by_name"]:
            name = (r.get("name") or "").replace(" ", "")
            if name and (name.lower() in issuer.replace(" ", "").lower() or name.lower() in subject.replace(" ", "").lower()):
                row = r
                status = r.get("status")
                break
    if row is None:
        return
    if status == "compromised":
        ctx.add_finding(
            rule_id="pycbom.trust.compromised",
            title="Certificate linked to publicly compromised CA key",
            message=f"Certificate {subject[:80] or profile.get('derSha256','')} is linked to compromised key {row.get('name','')}",
            category="Trust", severity="critical", confidence="high",
            evidence_kind="certificate-field", location=loc,
            remediation="Replace the certificate/chain with one from a CA whose keys are not compromised and remove it from trust bundles.",
            references=tuple(row.get("source", []) or []),
            properties={"pycbom:trustStatus": "compromised", "pycbom:keyName": row.get("name", "")},
        )
        ctx._merge_props(ctx.assets[cert_asset_key], {"pycbom:trustStatus": "compromised"})
    elif status == "distrusted":
        ctx.add_finding(
            rule_id="pycbom.trust.distrusted_root",
            title="Certificate anchored on distrusted root",
            message=f"Certificate {subject[:80]} is a distrusted root or chains to {row.get('name','')}",
            category="Trust", severity="high", confidence="high",
            evidence_kind="certificate-field", location=loc,
            remediation="Replace the chain with one anchored in a currently trusted root and remove the root from shipped bundles.",
            references=tuple(row.get("source", []) or []),
            properties={"pycbom:trustStatus": "distrusted", "pycbom:keyName": row.get("name", "")},
        )
        ctx._merge_props(ctx.assets[cert_asset_key], {"pycbom:trustStatus": "distrusted"})


# ---------------------------------------------------------------------------
# Registration of parsed results
# ---------------------------------------------------------------------------

def _key_algorithm_asset(ctx: DetectionContext, info: dict[str, Any], loc: ModelLocation, *, rule_id: str = "pycbom.key.algorithm") -> str | None:
    kt = info.get("keyType") or info.get("algorithmName")
    if not kt:
        return None
    raw = kt
    bits = info.get("keySize")
    curve = info.get("curve") or info.get("curveRegistry")
    meta = registry.canonicalize_algorithm(raw, key_size=bits if isinstance(bits, int) else None, curve=curve)
    if meta.get("name") == "unknown":
        meta["name"] = raw
    # Keep informative key names (RSA-2048, ECDSA-P256, DSA-2048, ...)
    kt = str(raw or "")
    if re.match(r"^(?:RSA|DSA)-\d{3,4}$", kt):
        meta["name"] = kt
    elif meta.get("name") in ("RSA", "DSA") and isinstance(bits, int):
        meta["name"] = f"{meta['name']}-{bits}"
    elif kt.startswith("ECDSA-") and meta.get("name") == "ECDSA":
        meta["name"] = kt
    if not meta.get("key_size") and isinstance(bits, int):
        meta["key_size"] = bits
    return ctx.add_algorithm(None, loc, rule_id=None, meta=meta, properties={"pycbom:origin": "key-material"})


def _register_key(ctx: DetectionContext, path: str, info: dict[str, Any], loc: ModelLocation) -> None:
    kind = info.get("kind") or "private-key"
    fmt = info.get("format") or "unknown"
    encrypted = bool(info.get("keyEncrypted"))
    size = info.get("keySize") if isinstance(info.get("keySize"), int) else None
    key_type = info.get("keyType")
    alg_key = _key_algorithm_asset(ctx, info, loc)
    # Encrypted keys carry plaintext KDF/cipher metadata (PBES2 or legacy
    # DEK-Info); expose those as algorithm assets instead of hiding them in
    # key-material properties only.
    if info.get("cipher"):
        add_algo(ctx, None, 0, str(info["cipher"]), "pycbom.key.encrypted", location=loc,
                 message=f"Encrypted key cipher {info['cipher']}", evidence_kind="certificate-field",
                 functions=["encrypt", "decrypt"])
    if info.get("kdf"):
        kprops: dict[str, str] = {}
        if info.get("kdfIterations"):
            kprops["pycbom:kdfIterations"] = str(info["kdfIterations"])
        for _k in ("kdfCost", "kdfBlockSize", "kdfParallelization"):
            if info.get(_k):
                kprops[f"pycbom:{_k}"] = str(info[_k])
        add_algo(ctx, None, 0, str(info["kdf"]), "pycbom.key.encrypted", location=loc,
                 message=f"Encrypted key KDF {info['kdf']}", evidence_kind="certificate-field",
                 digest=info.get("kdfDigest"), functions=["keyderive"], properties=kprops)
    props: dict[str, str] = {"pycbom:material:redacted": "true"}
    if encrypted:
        props["cdx:crypto:keyEncrypted"] = "true"
    if size:
        props["cdx:crypto:keyStrength"] = str(size)
    if key_type:
        props["pycbom:keyType"] = str(key_type)
    if info.get("kdf"):
        props["cdx:crypto:kdf"] = str(info["kdf"])
    if info.get("kdfIterations"):
        props["cdx:crypto:kdfIterations"] = str(info["kdfIterations"])
    for _k in ("kdfCost", "kdfBlockSize", "kdfParallelization"):
        if info.get(_k):
            props[f"pycbom:{_k}"] = str(info[_k])
    if info.get("cipher"):
        props["cdx:crypto:cipher"] = str(info["cipher"])
    if info.get("pemLabel"):
        props["pycbom:pemLabel"] = str(info["pemLabel"])
    if info.get("fingerprintSha256"):
        props["pycbom:fingerprintSha256"] = str(info["fingerprintSha256"])
    if info.get("keystore"):
        props["pycbom:keystore"] = str(info["keystore"])
    profile_extra: dict[str, Any] = {"keyEncrypted": encrypted}
    if info.get("keystore"):
        profile_extra["keystore"] = info["keystore"]
    for fld in ("kdf", "kdfIterations", "kdfDigest", "cipher", "kdfCost", "kdfBlockSize", "kdfParallelization"):
        if info.get(fld):
            profile_extra[fld] = info[fld]
    spki_sha = info.get("spkiSha256")
    if kind == "public-key" and spki_sha:
        profile_extra["spkiSha256"] = spki_sha
        props["pycbom:spkiSha256"] = str(spki_sha)
        if info.get("keyDerB64"):
            profile_extra["value"] = info["keyDerB64"]
    rule = "pycbom.key.private" if kind == "private-key" else ("pycbom.key.public" if kind == "public-key" else "pycbom.key.keystore")
    if info.get("keystore") in ("JKS", "JCEKS", "PKCS12"):
        rule = "pycbom.key.keystore"
    if info.get("ssh"):
        rule = "pycbom.key.public" if kind == "public-key" else rule
    if encrypted and kind == "private-key":
        rule = "pycbom.key.encrypted"
        sev = "info"
    else:
        sev = "high" if kind == "private-key" else "info"
    display = f"{key_type or 'key'}{('-' + str(size)) if size and str(size) not in str(key_type or '') else ''} ({fmt})"
    ident = f"spki:{spki_sha}" if kind == "public-key" and spki_sha else (
        f"pgp:{info.get('fingerprintSha256') or ''}" if info.get("format") == "OpenPGP" and info.get("fingerprintSha256")
        else f"{path}:{loc.line}:{rule}:{info.get('pemLabel', '')}:{fmt}:{kind}"
    )
    ctx.add_related_material(
        material_type=kind, format=fmt, location=loc,
        name=display,
        size=size, algorithm_key=alg_key, properties=props,
        rule_id=rule, severity=sev if rule != "pycbom.key.keystore" else "medium",
        message=f"{kind.replace('-', ' ').title()} material detected ({fmt}{', encrypted' if encrypted else ''})",
        evidence_kind="pem-block" if info.get("pemLabel") else "certificate-field",
        identity=ident,
        profile_extra=profile_extra,
        tags=("key-material",),
    )


def _register_cert(ctx: DetectionContext, path: str, record: dict[str, Any], loc: ModelLocation, *, ext: str | None = None) -> str:
    if not record.get("fileExtension") and ext:
        record["fileExtension"] = ext
    key = ctx.add_certificate(record, loc, rule_id="pycbom.cert.x509", include_finding=False)
    profile = ctx.assets[key].profile
    _check_trust(ctx, path, loc.line or 0, key, profile, loc)
    # lifecycle / weak-signature findings
    from datetime import datetime, timezone
    now = ctx.config.now
    if isinstance(now, str):
        try:
            v = now.strip()
            if v.endswith("Z"):
                v = v[:-1] + "+00:00"
            now_dt = datetime.fromisoformat(v)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            now_val = now_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except Exception:
            now_val = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    elif isinstance(now, datetime):
        now_val = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    else:
        now_val = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    nb, na = profile.get("notValidBefore"), profile.get("notValidAfter")
    if na and str(na) < now_val:
        ctx.add_finding(
            rule_id="pycbom.cert.expired", title="Expired certificate",
            message=f"Certificate {ctx.assets[key].name} expired on {na}",
            category="Certificate", severity="medium", confidence="high",
            evidence_kind="certificate-field", location=loc, asset_ref=key,
            remediation="Renew the certificate and replace it in all trust/chain bundles.",
        )
    elif nb and str(nb) > now_val:
        ctx.add_finding(
            rule_id="pycbom.cert.not_yet_valid", title="Certificate not yet valid",
            message=f"Certificate {ctx.assets[key].name} is not valid before {nb}",
            category="Certificate", severity="medium", confidence="high",
            evidence_kind="certificate-field", location=loc, asset_ref=key,
        )
    if record.get("selfIssued"):
        ctx.add_finding(
            rule_id="pycbom.cert.self_signed", title="Self-signed certificate",
            message=f"Self-signed certificate {ctx.assets[key].name}",
            category="Certificate", severity="low", confidence="high",
            evidence_kind="certificate-field", location=loc, asset_ref=key,
        )
    sig_name = (record.get("signatureAlgorithmName") or "").lower()
    sig_oid = record.get("signatureAlgorithmOid") or ""
    if "md5" in sig_name or "sha1" in sig_name or sig_name.endswith("sha-1") or sig_oid in (
        "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3"
    ):
        ctx.add_finding(
            rule_id="pycbom.cert.weak_signature", title="Certificate signed with weak hash",
            message=f"Certificate {ctx.assets[key].name} is signed with {record.get('signatureAlgorithmName')}",
            category="Certificate", severity="high", confidence="high",
            evidence_kind="certificate-field", location=loc, asset_ref=key,
            remediation="Re-issue the certificate with a SHA-256 or stronger signature algorithm.",
        )
    return key


def _register_csr(ctx: DetectionContext, path: str, csr: dict[str, Any], loc: ModelLocation) -> None:
    ctx.add_finding(
        rule_id="pycbom.cert.csr", title="Certificate signing request",
        message=f"Certificate signing request for {csr.get('subjectName') or 'unknown subject'}",
        category="Certificate", severity="info", confidence="high",
        evidence_kind="pem-block", location=loc,
    )
    keyinfo = csr.get("key") or {}
    key_type = keyinfo.get("keyName") or "key"
    info = dict(keyinfo)
    info["keyType"] = keyinfo.get("keyName")
    if keyinfo.get("keyName", "").startswith("RSA-"):
        info["keyType"] = "RSA"
    alg_key = _key_algorithm_asset(ctx, info, loc)
    if alg_key:
        ctx.add_related_material(
            material_type="public-key", format="SPKI", location=loc, name=key_type,
            algorithm_key=alg_key, rule_id=None, identity=f"{path}:{loc.line}:csr-pub",
            profile_extra={"spkiSha256": keyinfo.get("spkiSha256")},
        )


def _register_pgp(ctx: DetectionContext, path: str, packet: dict[str, Any], loc: ModelLocation) -> None:
    is_priv = packet.get("kind") == "private-key"
    algo = packet.get("algorithm")
    bits = packet.get("keySize")
    alg_key = None
    if algo:
        meta = registry.canonicalize_algorithm(algo, key_size=bits if isinstance(bits, int) else None, curve=packet.get("curve"))
        if meta.get("name") == "unknown":
            meta["name"] = algo
        alg_key = ctx.add_algorithm(None, loc, rule_id=None, meta=meta, properties={"pycbom:origin": "openpgp-key"})
    props: dict[str, str] = {"pycbom:material:redacted": "true", "pycbom:openpgpVersion": str(packet.get("version"))}
    if packet.get("fingerprint"):
        props["pycbom:fingerprint"] = packet["fingerprint"]
    if packet.get("keyId"):
        props["pycbom:keyId"] = packet["keyId"]
    if packet.get("created"):
        props["cdx:crypto:createdAt"] = packet["created"]
    ctx.add_related_material(
        material_type="private-key" if is_priv else "public-key",
        format="OpenPGP", location=loc,
        name=f"{algo or 'OpenPGP'}{('-' + str(bits)) if bits else ''}",
        size=bits if isinstance(bits, int) else None, algorithm_key=alg_key,
        properties=props, rule_id="pycbom.key.pgp",
        severity="high" if is_priv else "info",
        message=f"OpenPGP {'private' if is_priv else 'public'} key detected",
        identity=f"{path}:{loc.line}:pgp:{packet.get('fingerprint') or ''}",
        profile_extra={"fingerprint": packet.get("fingerprint"), "keyId": packet.get("keyId")},
        tags=("key-material", "openpgp"),
    )


def _register_jwk(ctx: DetectionContext, path: str, keys: list[dict[str, Any]], loc: ModelLocation) -> None:
    for k in keys:
        is_priv = k.get("kind") == "private-key"
        info = dict(k)
        kty = k.get("kty")
        if kty == "OKP":
            info["keyType"] = k.get("curve")
        elif kty == "EC":
            info["keyType"] = "ECDSA"
        elif kty == "RSA":
            info["keyType"] = "RSA"
        elif kty == "oct":
            info["keyType"] = "HMAC" if k.get("alg", "").startswith("HS") else "secret"
        alg_key = _key_algorithm_asset(ctx, info, loc) if kty in ("RSA", "EC", "OKP") else None
        props: dict[str, str] = {"pycbom:material:redacted": "true", "pycbom:jwkKty": str(kty)}
        if k.get("kid"):
            props["pycbom:keyId"] = str(k["kid"])
        if k.get("alg"):
            props["pycbom:jwkAlg"] = str(k["alg"])
        if k.get("use"):
            props["pycbom:jwkUse"] = str(k["use"])
        if k.get("privateParamsPresent"):
            props["pycbom:jwkPrivateParams"] = "true"
        ctx.add_related_material(
            material_type="private-key" if is_priv else "public-key",
            format="JWK", location=loc,
            name=f"{k.get('keyType') or kty}{('-' + str(k.get('keySize'))) if k.get('keySize') else ''}",
            size=k.get("keySize"), algorithm_key=alg_key, properties=props,
            rule_id="pycbom.key.jwk", severity="high" if is_priv and kty == "oct" else ("medium" if is_priv else "info"),
            message=f"JWK {'private/secret' if is_priv else 'public'} key detected ({kty})",
            identity=f"{path}:{loc.line}:jwk:{k.get('kid') or len(ctx.assets)}",
            profile_extra={"kid": k.get("kid"), "kty": kty, "use": k.get("use")},
            tags=("key-material", "jwk"),
        )


def _unreadable_cert(ctx: DetectionContext, path: str, sha: str, line: int, reason: str) -> None:
    key = f"cert:{sha}"
    loc = ModelLocation(path=path, line=line, column=1, offset=0, symbol="unreadable certificate")
    from ..models import Asset

    asset = ctx.assets.get(key)
    if asset is None:
        asset = Asset(kind="certificate", name=f"{Path(path).name}#{line}", key=key,
                      profile={"derSha256": sha, "readable": False, "parseIssues": [reason or "malformed-encoding"],
                               "fingerprint": {"alg": "SHA-256", "content": sha}, "certificateFormat": "X.509"})
        ctx.assets[key] = asset
    asset.add_occurrence(loc)
    ctx._merge_props(asset, {"cdx:crypto:certificateReadable": "false", "cdx:crypto:parseIssues": reason or "malformed-encoding"})
    ctx.add_finding(
        rule_id="pycbom.cert.unreadable", title="Unreadable certificate entry",
        message=f"Certificate entry could not be parsed ({reason or 'malformed-encoding'})",
        category="Certificate", severity="low", confidence="high",
        evidence_kind="certificate-field", location=loc, asset_ref=key,
    )


def _register_sigstore(ctx: DetectionContext, path: str, obj: dict[str, Any]) -> None:
    vm = obj.get("verificationMaterial") or {}
    raw_certs: list[str] = []
    try:
        cert_obj = (vm.get("certificate") or {})
        if cert_obj.get("rawBytes"):
            raw_certs.append(cert_obj["rawBytes"])
        chain = ((vm.get("x509CertificateChain") or {}).get("certificates") or [])
        for c in chain:
            if isinstance(c, dict) and c.get("rawBytes"):
                raw_certs.append(c["rawBytes"])
    except Exception:
        pass
    loc = ModelLocation(path=path, line=1, column=1, offset=0, symbol="sigstore bundle")
    for b64 in raw_certs:
        try:
            der = base64.b64decode(b64)
        except Exception:
            continue
        rec = parse_certificate_der(der)
        rec["pemLine"] = 1
        if rec.get("readable"):
            key = _register_cert(ctx, path, rec, loc)
            ctx._merge_props(ctx.assets[key], {"pycbom:provenance": "sigstore-bundle"})
    # message signature digest algorithm hint
    try:
        digest_alg = ((obj.get("messageSignature") or {}).get("messageDigest") or {}).get("algorithm")
        if digest_alg:
            add_algo(ctx, None, 0, str(digest_alg).replace("_", "-"), "pycbom.cert.x509",
                     location=loc, functions=["digest"],
                     properties={"pycbom:provenance": "sigstore-bundle"},
                     evidence_kind="certificate-field")
    except Exception:
        pass


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _process_parsed(ctx: DetectionContext, path: str, text: str, parsed: ParsedCrypto, *, ext: str | None,
                    allow_unreadable: bool = True) -> None:
    for rec in parsed.certs:
        line = rec.get("pemLine") or 1
        loc = ModelLocation(path=path, line=line, column=1, offset=0,
                            symbol=rec.get("subjectName", "")[:120] or "certificate")
        _register_cert(ctx, path, rec, loc, ext=ext)
    if allow_unreadable:
        for u in parsed.unreadable:
            _unreadable_cert(ctx, path, u.get("sha256", ""), u.get("line") or 1, u.get("reason", "malformed-encoding"))
    for info in parsed.keys:
        line = info.get("line") or 1
        loc = ModelLocation(path=path, line=line, column=1, offset=0,
                            symbol=info.get("pemLabel", info.get("format", "key"))[:100])
        # OpenSSH public key lines have per-line numbers
        if "ssh" in info and isinstance(info.get("line"), int) and info["line"] > 1:
            loc = ModelLocation(path=path, line=info["line"], column=1, offset=0,
                                symbol=info.get("keyType", "ssh-key"))
        if info.get("keystore"):
            # one keystore asset per file/entry; register certs already added above
            kkind = info.get("kind")
            mtype = ("other" if kkind == "other"
                     else ("secret-key" if kkind == "secret-key" else "private-key"))
            kprops: dict[str, str] = {"pycbom:material:redacted": "true"}
            if info.get("keyEncrypted"):
                kprops["cdx:crypto:keyEncrypted"] = "true"
            if info.get("keystore") == "PKCS12":
                kprops["cdx:crypto:keystoreReadable"] = "false" if info.get("keyEncrypted") else "true"
            ctx.add_related_material(
                material_type=mtype,
                format=info.get("keystore", "keystore"), location=loc,
                name=f"{info.get('keystore', 'keystore')} keystore entry",
                profile_extra={"keystore": info.get("keystore"), "keyEncrypted": bool(info.get("keyEncrypted"))},
                rule_id="pycbom.key.keystore", severity="medium",
                message=f"{info.get('keystore')} keystore contains key material",
                evidence_kind="certificate-field",
                properties=kprops,
                identity=f"{path}:{info.get('keystore')}:{len(ctx.assets)}",
                tags=("key-material", "keystore"),
            )
        else:
            _register_key(ctx, path, info, loc)
    for csr in parsed.csrs:
        loc = ModelLocation(path=path, line=csr.get("pemLine") or 1, column=1, offset=0, symbol="CSR")
        _register_csr(ctx, path, csr, loc)
    for packet in parsed.pgp:
        loc = ModelLocation(path=path, line=1, column=1, offset=0, symbol=f"PGP {packet.get('algorithm', 'key')}")
        _register_pgp(ctx, path, packet, loc)


def detect_certs(ctx: DetectionContext, path: str, text: str | None, data: bytes, *, ext: str | None = None,
                 allow_unreadable: bool = True) -> None:
    """Detect certificates/keys from a dedicated cert file or embedded PEM/JSON."""
    if text is not None:
        parsed = parse_crypto_text(text, path, ext=ext)
        # JWK / JWKS JSON and Sigstore bundles
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                obj = json.loads(text)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                jwk_keys = parse_jwk(obj)
                if jwk_keys:
                    _register_jwk(ctx, path, jwk_keys, ModelLocation(path=path, line=1, column=1, offset=0, symbol="JWK"))
                # Sigstore bundle: verificationMaterial carries the signing certificate
                if path.endswith(".sigstore.json") or "sigstore" in str(obj.get("mediaType", "")).lower():
                    _register_sigstore(ctx, path, obj)
        # Kubernetes TLS secret / embedded base64 certs
        for m in re.finditer(
            r"(?:tls\.crt|tls\.key|ca\.crt|client-certificate-data|client-key-data|certificate-authority-data)\s*[:=]\s*['\"]?([A-Za-z0-9+/=\s]{60,})['\"]?",
            text,
        ):
            b64 = re.sub(r"\s+", "", m.group(1))
            try:
                raw = base64.b64decode(b64, validate=False)
            except Exception:
                continue
            if b"-----BEGIN" in raw or raw[:1] == b"\x30":
                try:
                    sub = parse_crypto_text(raw.decode("utf-8", errors="ignore"), path, ext="pem") if b"-----BEGIN" in raw else parse_crypto_binary(raw, path, ext="der")
                except Exception:
                    continue
                line = _line_of_offset(text, m.start())
                # fix line numbers in parsed results
                for rec in sub.certs:
                    rec["pemLine"] = line
                for u in sub.unreadable:
                    u["line"] = line
                for info in sub.keys:
                    info["line"] = line
                _process_parsed(ctx, path, text, sub, ext=ext, allow_unreadable=allow_unreadable)
        # Register standard parsed content
        _process_parsed(ctx, path, text, parsed, ext=ext, allow_unreadable=allow_unreadable)
    if data and (text is None or (not text and data[:1] in (b"\x30", b"\xfe", b"\xce"))):
        parsed_bin = parse_crypto_binary(data, path, ext=ext)
        _process_parsed(ctx, path, "", parsed_bin, ext=ext, allow_unreadable=allow_unreadable)
    elif data and data[:1] in (b"\x30", b"\xfe", b"\xce") and not text:
        parsed_bin = parse_crypto_binary(data, path, ext=ext)
        _process_parsed(ctx, path, "", parsed_bin, ext=ext, allow_unreadable=allow_unreadable)


_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")


def detect_source_pem(ctx: DetectionContext, path: str, src, *, ext: str | None = None) -> None:
    """Extract PEM material embedded in source-code string literals.

    Handles concatenated/escaped PEM blocks in JS/TS, Python, PHP, Java,
    C/C++, Go and Rust source (e.g. node-forge X.509/PKCS#12 test fixtures).
    Line numbers are preserved by padding the synthetic PEM text.
    """
    lits = getattr(src, "literals", None) or []
    if not lits:
        return
    i = 0
    while i < len(lits):
        val = lits[i].value
        m = _PEM_BEGIN_RE.search(val)
        if not m:
            i += 1
            continue
        label = m.group(1).strip()
        end_marker = f"-----END {label}-----"
        chunks = [val[m.start():]]
        j = i + 1
        while not any(end_marker in c for c in chunks) and j < len(lits) and j - i <= 300:
            v2 = lits[j].value
            stripped = v2.strip()
            if (end_marker in v2 or re.match(r"^[A-Za-z0-9+/=\s\r\n:,-]+$", v2)
                    or stripped.startswith("-----")):
                chunks.append(v2)
                j += 1
            else:
                break
        block = "".join(chunks)
        if end_marker in block:
            # Require a real non-empty base64/armor body: source constants such as
            # "-----BEGIN PUBLIC KEY-----" + "\n-----END PUBLIC KEY-----" must
            # not be parsed as keys.
            bm = re.search(r"-----BEGIN [A-Z0-9 ]+-----(.*?)-----END [A-Z0-9 ]+-----", block, re.S)
            body = bm.group(1) if bm else ""
            payload = []
            for ln in body.splitlines():
                ln = ln.strip()
                if not ln or ln.startswith(("Proc-Type:", "DEK-Info:")):
                    continue
                payload.append(ln)
            joined = "".join(payload)
            if len(joined) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=]+", joined):
                i += 1
                continue
            try:
                line = src.line_col(lits[i].start + m.start())[0]
                padded = "\n" * max(0, line - 1) + block
                detect_certs(ctx, path, padded, b"", ext=ext, allow_unreadable=False)
            except Exception:
                pass
            i = j
            continue
        i += 1
