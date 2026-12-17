from pathlib import Path

import pycbom


def _mkroot(tmp_path):
    (tmp_path / "etc/systemd/system").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "proc/net").mkdir(parents=True)
    (tmp_path / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    (tmp_path / "var/lib/dpkg/status").write_text(
        "Package: libssl3\nStatus: install ok installed\nVersion: 3.5.0-1ubuntu1\n\n"
        "Package: libgcrypt20\nStatus: install ok installed\nVersion: 1.10.3-2\n\n"
        "Package: bash\nVersion: 5.2-1\n\n"
    )
    (tmp_path / "proc/crypto").write_text(
        "name         : sha256\n"
        "driver       : sha256-generic\n"
        "module       : kernel\n"
        "type         : ahash\n"
        "\n"
        "name         : cbc(aes)\n"
        "driver       : cbc-aes-aesni\n"
        "type         : skcipher\n"
        "\n"
    )
    (tmp_path / "proc/net/tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2\n"
    )
    (tmp_path / "etc/systemd/system/nginx.service").write_text("[Unit]\nDescription=nginx\n")
    return tmp_path


def test_host_collector(tmp_path):
    root = _mkroot(tmp_path)
    cfg = pycbom.ScanConfig(include_skipped=True, include_host=True)
    res = pycbom.Scanner(cfg).scan_path(str(root))
    libs = [a for a in res.assets if a.kind == "library"]
    purls = [a.profile.get("purl", "") for a in libs]
    assert any("libssl3" in p for p in purls)
    assert any("libgcrypt20" in p for p in purls)
    assert not any("bash" in p for p in purls)
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "SHA-256" in names and "AES-CBC" in names
    assert any(f.rule_id == "pycbom.host.service" for f in res.findings)
    protos = [a for a in res.assets if a.kind == "protocol"]
    assert any(a.profile.get("protocolType") == "tls" for a in protos)
    rep = pycbom.validate_cbom(res.to_cbom())
    assert rep.ok, rep.issues
