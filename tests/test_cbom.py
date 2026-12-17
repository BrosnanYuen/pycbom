import json
from pathlib import Path

import pycbom

FIX = Path(__file__).parent / "fixtures"


def test_cbom_structure_and_schema():
    res = pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(FIX / "crypto-samples"))
    bom = res.to_cbom()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["version"] == 1
    meta = bom["metadata"]
    assert "timestamp" in meta
    assert meta["tools"]["components"][0]["name"] == "pycbom"
    assert meta["component"]["type"] == "application"
    assert meta["lifecycles"] == [{"phase": "build"}]
    assert bom["components"]
    rep = pycbom.validate_cbom(bom)
    assert rep.ok, rep.issues


def test_cbom_constraints_and_no_deprecated_fields():
    res = pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(FIX / "certs" / "ecdsa-leaf.pem"))
    bom = res.to_cbom()
    text = json.dumps(bom)
    for dep in ('"curve"', '"signatureAlgorithmRef"', '"subjectPublicKeyRef"', '"certificateExtension"', '"algorithmRef"', '"cryptoRefArray"'):
        assert dep not in text
    for comp in bom["components"]:
        for occ in (comp.get("evidence") or {}).get("occurrences", []):
            assert "column" not in occ
            assert occ.get("location")
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "algorithm":
            ap = cp.get("algorithmProperties") or {}
            assert ap.get("primitive") in (None, "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap", "other", "unknown")
        if cp.get("assetType") == "certificate":
            cp2 = cp["certificateProperties"]
            assert cp2["certificateFileExtension"] == "pem"
            assert len(cp2["fingerprint"]["content"]) == 64
    rep = pycbom.validate_cbom(bom)
    assert rep.ok, rep.issues


def test_cbom_dependencies_resolve_invariants():
    res = pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(FIX / "certificate" if (FIX / "certificate").exists() else FIX / "certs" / "linagora-root.pem"))
    bom = res.to_cbom()
    refs = {c["bom-ref"] for c in bom["components"]} | {"subject"}
    for dep in bom["dependencies"]:
        assert dep["ref"] in refs
        for k in ("dependsOn", "provides"):
            for t in dep.get(k, []):
                assert t in refs
    # cert depends on its signature algorithm and public key
    cert = next(c for c in bom["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "certificate")
    rel = cert["cryptoProperties"]["certificateProperties"]["relatedCryptographicAssets"]
    rel_types = {r["type"] for r in rel}
    assert "algorithm" in rel_types and "publicKey" in rel_types
    assert any(d["ref"] == cert["bom-ref"] for d in bom["dependencies"])


def test_cbom_pqc_properties():
    res = pycbom.Scanner().scan_text(
        'import hashlib\nhashlib.sha256(b"x")\n'
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'rsa.generate_private_key(public_exponent=65537, key_size=2048)\n'
        'from cryptography.hazmat.primitives.asymmetric import ml_kem\n' if False else
        'import hashlib\nhashlib.sha256(b"x")\n'
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'rsa.generate_private_key(public_exponent=65537, key_size=2048)\n',
        "python",
    )
    bom = res.to_cbom()
    props = {}
    for c in bom["components"]:
        p = {x["name"]: x["value"] for x in c.get("properties", [])}
        props[c["name"]] = p
    assert props["RSA-2048"].get("cdx:crypto:pqc:class") in ("quantum-vulnerable-signature", "quantum-vulnerable-public-key")
    assert "cdx:crypto:cnsa:status" in props["RSA-2048"]
    assert "nistQuantumSecurityLevel" in next(c for c in bom["components"] if c["name"] == "RSA-2048")["cryptoProperties"]["algorithmProperties"]


def test_pq_algorithm_identity_from_text():
    res = pycbom.Scanner().scan_text(
        'import oqs\noqs.KeyEncapsulation("ML-KEM-768")\noqs.Signature("ML-DSA-65")\n',
        "python",
    )
    bom = res.to_cbom()
    alg = {c["name"]: c for c in bom["components"] if c["type"] == "cryptographic-asset"}
    mk = alg["ML-KEM-768"]["cryptoProperties"]
    assert mk["oid"] == "2.16.840.1.101.3.4.4.2"
    assert mk["algorithmProperties"]["algorithmFamily"] == "ML-KEM"
    assert mk["algorithmProperties"]["primitive"] == "kem"
    assert mk["algorithmProperties"]["parameterSetIdentifier"] == "768"
    assert mk["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    rep = pycbom.validate_cbom(bom)
    assert rep.ok, rep.issues


def test_invariants_detect_tampering():
    res = pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(FIX / "crypto-samples" / "crypto_samples.py"))
    bom = res.to_cbom()
    # break a dependency reference
    bad = json.loads(json.dumps(bom))
    bad["dependencies"].append({"ref": "missing-ref", "dependsOn": ["nope"]})
    rep = pycbom.validate_cbom(bad, schema=False)
    assert not rep.ok and any("does not resolve" in i for i in rep.issues)
    # inject deprecated field
    bad2 = json.loads(json.dumps(bom))
    for c in bad2["components"]:
        if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm":
            c["cryptoProperties"]["algorithmProperties"]["curve"] = "P-256"
            break
    rep2 = pycbom.validate_cbom(bad2, schema=False)
    assert not rep2.ok


def test_audit_and_compliance():
    res = pycbom.Scanner().scan_text(
        'import hashlib\nhashlib.md5(b"x")\n'
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'rsa.generate_private_key(public_exponent=65537, key_size=2048)\n',
        "python",
    )
    bom = res.to_cbom()
    audit_findings = pycbom.audit(bom)
    rule_ids = {f["ruleId"] for f in audit_findings}
    assert "CBS-001" in rule_ids
    assert "PQC-006" in rule_ids or "PQC-007" in rule_ids
    comp = pycbom.compliance.check(bom, policy="quantum_safe")
    assert comp["globalComplianceStatus"] is False
    results = {f["bom-ref"]: f["result"] for f in comp["findings"]}
    assert any(v == "quantum-vulnerable" for v in results.values())

    res2 = pycbom.Scanner().scan_text(
        'import oqs\noqs.KeyEncapsulation("ML-KEM-768")\n', "python"
    )
    comp2 = pycbom.compliance.check(res2.to_cbom(), policy="quantum_safe")
    assert any(f["result"] == "quantum-safe" for f in comp2["findings"])
