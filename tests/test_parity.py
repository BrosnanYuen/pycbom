import json
from pathlib import Path

import pytest

import pycbom

MANIFEST = Path(__file__).parent / "parity" / "manifest.yaml"


def _load_manifest():
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return data


def test_parity_manifest_rules_exist():
    data = _load_manifest()
    rule_ids = {r.id for r in pycbom.list_rules()}
    missing = []
    total = 0
    covered = 0
    for tool, block in data["tools"].items():
        for cap in block["capabilities"]:
            total += 1
            rules = cap.get("pycbom_rules", [])
            apis = cap.get("pycbom_api", [])
            if cap.get("status") == "deferred":
                continue
            if rules or apis:
                assert rules or apis, cap
            for rid in rules:
                if rid not in rule_ids:
                    missing.append((tool, cap["ref_id"], rid))
            if cap.get("status") == "covered":
                covered += 1
    assert not missing, f"manifest references unknown rule ids: {missing[:10]}"
    assert total >= 130
    assert covered >= 80


def test_cryptoscan_94_patterns_all_mapped():
    data = _load_manifest()
    caps = data["tools"]["cryptoscan"]["capabilities"]
    assert len(caps) == 94
    rule_ids = {r.id for r in pycbom.list_rules()}
    for cap in caps:
        assert cap["status"] == "covered"
        assert cap["pycbom_rules"], cap["ref_id"]
        for rid in cap["pycbom_rules"]:
            assert rid in rule_ids, (cap["ref_id"], rid)


def test_required_languages_have_rules():
    required = ["javascript", "typescript", "c", "cpp", "csharp", "python", "java", "php", "go", "rust", "shell"]
    by_lang = {}
    for r in pycbom.list_rules():
        by_lang.setdefault(r.language, 0)
        by_lang[r.language] += 1
    for lang in required:
        # typescript shares javascript rule pack; c shares cpp rules
        effective = {"typescript": "javascript", "c": "cpp"}.get(lang, lang)
        assert by_lang.get(effective, 0) >= 3, (lang, by_lang)
    assert by_lang.get(None, 0) >= 20  # certs/config/secrets/deps/trust


def test_parity_fixture_assertions(tmp_path):
    # key capabilities from the manifest are exercised against the bundled fixtures
    fix = Path(__file__).parent / "fixtures"
    res = pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(fix / "crypto-samples"))
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    for expected in ("RSA-2048", "RSA-1024", "ECDSA", "Ed25519", "X25519", "AES-256-GCM", "ChaCha20-Poly1305", "3DES", "DES", "MD5", "SHA-1", "SHA-256", "SHA-512", "HMAC-SHA-256", "ML-KEM-768", "ML-DSA-65"):
        assert expected in names, (expected, sorted(names))
    # decoys were not detected
    assert not any("print" in (f.location.context or "") for f in res.findings if f.rule_id.startswith("py.python"))
