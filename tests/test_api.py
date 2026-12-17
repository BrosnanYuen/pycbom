import json
import pytest

import pycbom
from pycbom.errors import ScanError


def test_version_and_rules():
    assert pycbom.__version__
    assert len(pycbom.list_rules()) >= 100


def test_scan_text_python_finds_algorithms():
    res = pycbom.Scanner().scan_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "hashlib.md5(b'x')\nAESGCM.generate_key(bit_length=256)\n",
        "python", path="demo.py",
    )
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "MD5" in names
    assert "AES-256-GCM" in names
    md5 = [f for f in res.findings if f.rule_id == "py.python.hashlib" and "MD5" in f.message]
    assert md5 and md5[0].severity == "high"
    assert md5[0].location.line == 3


def test_decoys_are_not_detected():
    text = (
        "# MD5 and AES-256-GCM and RSA mentioned in a comment\n"
        'print("Using Ed25519 for authentication")\n'
        'msg = "Encrypting with AES-256-GCM and SHA-1"\n'
        'raise ValueError("key_type must be a valid Ed25519 or RSA identifier")\n'
        "x = 'MD5'\n"
    )
    res = pycbom.Scanner().scan_text(text, "python", path="decoys.py")
    assert res.assets == []
    assert res.findings == []


def test_scan_result_filters_and_serialization():
    res = pycbom.Scanner().scan_text("import hashlib\nhashlib.md5(b'x')\n", "python")
    filtered = res.filter(min_severity="high")
    assert filtered.findings
    assert all(f.severity == "high" for f in filtered.findings)
    data = res.to_findings_json()
    assert data["scanTarget"] == "<memory>"
    sarif = res.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "pycbom"
    summary = res.summary()
    assert summary["findings"] == len(res.findings)


def test_scan_paths_multiple(tmp_path):
    a = tmp_path / "a.py"
    b = tmp_path / "b.js"
    a.write_text("import hashlib\nhashlib.md5(b'x')\n")
    b.write_text("const crypto=require('crypto'); crypto.createHash('sha256');\n")
    res = pycbom.Scanner().scan_paths([a, b])
    names = {x.name for x in res.assets}
    assert "MD5" in names and "SHA-256" in names
    assert len({f.location.path for f in res.findings}) == 2


def test_scan_nonexistent_raises():
    with pytest.raises(ScanError):
        pycbom.Scanner().scan_path("/definitely/not/here")


def test_deterministic_output():
    cfg = pycbom.ScanConfig(deterministic=True, now="2026-12-17T00:00:00Z")
    res = pycbom.Scanner(cfg).scan_text("import hashlib\nhashlib.sha256(b'x')\n", "python")
    bom1 = json.dumps(res.to_cbom(), sort_keys=True)
    bom2 = json.dumps(pycbom.Scanner(cfg).scan_text("import hashlib\nhashlib.sha256(b'x')\n", "python").to_cbom(), sort_keys=True)
    assert bom1 == bom2
    assert res.to_cbom()["metadata"]["timestamp"] == "2026-12-17T00:00:00Z"


def test_secret_values_never_leak_into_cbom(tmp_path):
    secret = "SuperSecretValue1234567890"
    text = (
        'JWT_SECRET = "SuperSecretValue1234567890"\n'
        'token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"\n'
    )
    f = tmp_path / "secrets.py"
    f.write_text(text)
    res = pycbom.Scanner().scan_path(f)
    assert any(x.rule_id == "pycbom.secret.jwt_secret" for x in res.findings)
    blob = json.dumps(res.to_cbom())
    assert secret not in blob
    assert "eyJhbGciOiJIUzI1NiJ9" not in blob
    for comp in res.to_cbom()["components"]:
        cp = comp.get("cryptoProperties") or {}
        rm = cp.get("relatedCryptoMaterialProperties") or {}
        if rm.get("type") in ("private-key", "secret-key"):
            assert "value" not in rm


def test_enrich_cbom(tmp_path):
    f = tmp_path / "demo.py"
    f.write_text("import hashlib\nhashlib.sha256(b'x')\n")
    res = pycbom.Scanner().scan_text("import hashlib\nhashlib.md5(b'x')\n", "python")
    existing = res.to_cbom()
    n_before = len(existing["components"])
    merged = pycbom.enrich_cbom(existing, str(f))
    assert merged["specVersion"] == "1.7"
    assert len(merged["components"]) > n_before
    assert merged["version"] == 2


def test_scan_async_runs(tmp_path):
    import asyncio
    from pycbom.api import scan_async
    f = tmp_path / "demo.py"
    f.write_text("import hashlib\nhashlib.sha256(b'x')\n")
    res = asyncio.run(scan_async(str(f)))
    assert any(a.name == "SHA-256" for a in res.assets)
