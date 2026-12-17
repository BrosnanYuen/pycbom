import json
import sys
from pathlib import Path

import pytest

from pycbom.cli import main

FIX = Path(__file__).parent / "fixtures"


def test_cli_scan_json_and_validate(tmp_path, capsys):
    out = tmp_path / "bom.json"
    rc = main(["scan", str(FIX / "crypto-samples" / "crypto_samples.py"), "-o", str(out),
               "--deterministic", "--now", "2026-12-17T00:00:00Z", "--validate"])
    assert rc == 0
    bom = json.loads(out.read_text())
    assert bom["specVersion"] == "1.7"
    rc2 = main(["validate", str(out)])
    assert rc2 == 0
    captured = capsys.readouterr()
    assert "Valid" in captured.out


def test_cli_scan_text_format(capsys):
    rc = main(["scan", str(FIX / "crypto-samples" / "crypto_samples.py"), "--format", "text"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Files scanned" in out and "py.python" in out


def test_cli_gate_exit_codes(tmp_path):
    f = tmp_path / "weak.py"
    f.write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert main(["scan", str(f)]) == 0
    assert main(["gate", str(f), "--fail-on", "high"]) == 1
    assert main(["gate", str(f), "--fail-on", "critical"]) == 0


def test_cli_validate_invalid(tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
        {"type": "cryptographic-asset", "name": "x", "cryptoProperties": {"assetType": "algorithm"}}
    ]}))
    rc = main(["validate", str(p), "--no-schema"])
    assert rc == 3
    assert "INVALID" in capsys.readouterr().out


def test_cli_rules_and_version(capsys):
    assert main(["version"]) == 0
    assert "pycbom" in capsys.readouterr().out
    assert main(["rules", "list", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    ids = {r["id"] for r in data}
    assert "py.python.hashlib" in ids and "pycbom.cert.x509" in ids
    assert main(["rules", "coverage", "--format", "json"]) == 0
    cov = json.loads(capsys.readouterr().out)
    assert cov["rules"] == len(ids)


def test_cli_diff_and_audit(tmp_path, capsys):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    f1 = tmp_path / "one.py"
    f1.write_text("import hashlib\nhashlib.md5(b'x')\n")
    f2 = tmp_path / "two.py"
    f2.write_text("import hashlib\nhashlib.sha256(b'x')\n")
    assert main(["scan", str(f1), "-o", str(a)]) == 0
    assert main(["scan", str(f2), "-o", str(b)]) == 0
    assert main(["diff", str(a), str(b)]) == 0
    diff = json.loads(capsys.readouterr().out)
    assert diff["counts"]["added"] >= 1 and diff["counts"]["removed"] >= 1
    assert main(["audit", str(a), "--report", "json"]) == 0
    findings = json.loads(capsys.readouterr().out)
    assert any(f["ruleId"] == "CBS-001" for f in findings)


def test_cli_enrich(tmp_path, capsys):
    f = tmp_path / "demo.py"
    f.write_text("import hashlib\nhashlib.md5(b'x')\n")
    base = tmp_path / "base.json"
    assert main(["scan", str(f), "-o", str(base)]) == 0
    f2 = tmp_path / "more.py"
    f2.write_text("import hashlib\nhashlib.sha256(b'x')\n")
    out = tmp_path / "out.json"
    assert main(["enrich", "--bom", str(base), str(f2), "-o", str(out)]) == 0
    merged = json.loads(out.read_text())
    names = {c["name"] for c in merged["components"]}
    assert "MD5" in names and "SHA-256" in names
    assert merged["version"] == 2
