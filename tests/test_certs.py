import base64
import json
from pathlib import Path

import pycbom

FIX = Path(__file__).parent / "fixtures"


def scan(target):
    return pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(target))


def cert_assets(res):
    return [a for a in res.assets if a.kind == "certificate"]


def alg_names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


def test_root_certificate_parsing():
    res = scan(FIX / "certs" / "linagora-root.pem")
    certs = cert_assets(res)
    assert len(certs) == 1
    c = certs[0].profile
    assert c["readable"] is True
    assert c["role"] == "root"
    assert c["subjectName"].startswith("emailAddress=") or "CN=Linagora CA" in c["subjectName"]
    assert c["notValidBefore"] == "2015-09-14T08:50:19Z"
    assert c["notValidAfter"] == "2025-09-11T08:50:19Z"
    assert c["fingerprint"]["alg"] == "SHA-256" and len(c["fingerprint"]["content"]) == 64
    assert "RSA-2048" in alg_names(res)
    assert "RSASSA-PKCS1-v1_5-SHA-256" in alg_names(res)
    exts = {e.get("commonExtensionName") for e in c["extensions"]}
    assert {"subjectKeyIdentifier", "authorityKeyIdentifier", "basicConstraints"} <= exts
    assert c["isCA"] is True


def test_ecdsa_leaf_and_extension_rendering():
    res = scan(FIX / "certs" / "ecdsa-leaf.pem")
    certs = cert_assets(res)
    assert len(certs) == 1
    c = certs[0].profile
    assert c["role"] == "leaf"
    assert "ECDSA-P256" in alg_names(res)
    assert "ML-DSA-44" in alg_names(res)  # fixture leaf is signed with ML-DSA-44
    assert c["extensions"]
    assert c["fileExtension"] == "pem"


def test_mldsa_certificate():
    res = scan(FIX / "certs" / "mldsa65-root.pem")
    assert "ML-DSA-65" in alg_names(res)
    c = cert_assets(res)[0].profile
    assert c["readable"] is True
    assert c["selfIssued"] is True


def test_der_certificate():
    res = scan(FIX / "certs" / "composite-root.crt")
    certs = cert_assets(res)
    assert certs and all(c.profile["readable"] for c in certs)
    assert any("ML-DSA" in n or "ECDSA" in n for n in alg_names(res))


def test_trust_rules():
    comp = scan(FIX / "certs" / "trust-compromised-issued.crt")
    assert any(f.rule_id == "pycbom.trust.compromised" for f in comp.findings)
    root = scan(FIX / "certs" / "trust-distrusted-root.crt")
    assert any(f.rule_id == "pycbom.trust.distrusted_root" for f in root.findings)
    ctrl = scan(FIX / "certs" / "trust-control-bundle.crt")
    assert not any(f.rule_id.startswith("pycbom.trust.") for f in ctrl.findings)


def test_private_key_material_never_has_value():
    res = scan(FIX / "keys" / "rsa.pem")
    mats = [a for a in res.assets if a.kind == "related-crypto-material"]
    assert mats and mats[0].profile["materialType"] == "private-key"
    assert mats[0].profile["format"] == "PKCS1"
    assert mats[0].profile["size"] == 2048
    assert "RSA-2048" in alg_names(res)
    assert any(f.rule_id == "pycbom.key.private" and f.severity == "high" for f in res.findings)
    bom = res.to_cbom()
    for comp in bom["components"]:
        cp = comp.get("cryptoProperties") or {}
        rm = cp.get("relatedCryptoMaterialProperties") or {}
        if rm.get("type") == "private-key":
            assert "value" not in rm


def test_encrypted_private_key():
    res = scan(FIX / "keys" / "pbes2.pem")
    mats = [a for a in res.assets if a.kind == "related-crypto-material"]
    assert mats
    m = mats[0].profile
    assert m["materialType"] == "private-key"
    assert m["format"] == "ENCRYPTED-PKCS8"
    assert m.get("keyEncrypted") is True
    assert m.get("kdf") == "PBKDF2"
    assert "cdx:crypto:kdf" in mats[0].properties
    assert any(f.rule_id == "pycbom.secret.private_key" for f in res.findings)
    assert "BEGIN ENCRYPTED PRIVATE KEY" in "\n".join(
        p.read_text() for p in [FIX / "keys" / "pbes2.pem"]
    )


def test_jwk_file(tmp_path):
    p = tmp_path / "key.jwk"
    p.write_text(json.dumps({
        "kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
        "n": base64.urlsafe_b64encode(b"\x01" * 256).decode().rstrip("="), "e": "AQAB",
    }))
    res = scan(p)
    mats = [a for a in res.assets if a.kind == "related-crypto-material"]
    assert mats and mats[0].profile.get("materialType") == "public-key"
    assert mats[0].profile.get("format") == "JWK"
    assert any(n.startswith("RSA") for n in alg_names(res))


def test_kubernetes_tls_secret_base64(tmp_path):
    pem = (FIX / "certs" / "p256-rootA.pem").read_text()
    b64 = base64.b64encode(pem.encode()).decode()
    f = tmp_path / "k8s-secret.yaml"
    f.write_text("apiVersion: v1\nkind: Secret\ndata:\n  tls.crt: " + b64 + "\n")
    res = scan(f)
    assert cert_assets(res)
    assert cert_assets(res)[0].profile["readable"] is True


def test_openssh_public_key(tmp_path):
    f = tmp_path / "id_ed25519.pub"
    sep = tmp_path / "authorized_keys.pub"
    # minimal synthetic ssh-ed25519 public key blob
    import struct
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"\x01" * 32
    sep.write_text("ssh-ed25519 " + base64.b64encode(blob).decode() + " user@host\n")
    res = scan(sep)
    mats = [a for a in res.assets if a.kind == "related-crypto-material"]
    assert mats and mats[0].profile.get("materialType") == "public-key"
    assert "Ed25519" in alg_names(res)


def test_cert_lifecycle_and_self_signed_findings():
    cfg = pycbom.ScanConfig(include_skipped=True, now="2026-12-17T00:00:00Z")
    res = pycbom.Scanner(cfg).scan_path(str(FIX / "certs" / "linagora-root.pem"))
    rules = {f.rule_id for f in res.findings}
    assert "pycbom.cert.expired" in rules
    assert "pycbom.cert.self_signed" in rules
    p256 = pycbom.Scanner(cfg).scan_path(str(FIX / "certs" / "p256-rootA.pem"))
    rules2 = {f.rule_id for f in p256.findings}
    assert "pycbom.cert.expired" not in rules2
    assert "pycbom.cert.self_signed" in rules2
