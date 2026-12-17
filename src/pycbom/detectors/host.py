"""Lightweight rootfs/host collector (cbom-generator parity for file/system facts).

Reads package databases, /proc/crypto, listening sockets and systemd unit files
without executing anything or modifying the host.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from ..crypto import registry
from ..models import Location as ModelLocation
from ..rules import register_rule
from .base import DetectionContext
from .common import add_algo

_RULES = [
    ("pycbom.host.package", "Installed crypto library package", "Dependency", "info", ["cbom-generator:packages"]),
    ("pycbom.host.kernel_crypto", "Kernel crypto algorithm registered", "Cryptography", "info", ["cbom-generator:kernel"]),
    ("pycbom.host.port", "Listening service port", "Protocol", "info", ["cbom-generator:services"]),
    ("pycbom.host.service", "Crypto/TLS system service unit", "Configuration", "info", ["cbom-generator:services"]),
]
for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=None, category=_cat, severity=_sev, parity_refs=_parity, tags=("host",))

# package name prefix -> (display, ecosystem purl type, provides algorithms)
_PKG_LIBS: dict[str, tuple[str, str, list[str]]] = {
    "openssl": ("OpenSSL", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256", "ChaCha20-Poly1305"]),
    "libssl": ("OpenSSL libssl", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libcrypto": ("OpenSSL libcrypto", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libgcrypt": ("libgcrypt", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libsodium": ("libsodium", "deb", ["Ed25519", "X25519", "ChaCha20-Poly1305", "Argon2id"]),
    "libmbedtls": ("mbedTLS", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libmbedcrypto": ("mbedTLS", "deb", ["AES-256-GCM", "RSA", "ECDSA"]),
    "libgnutls": ("GnuTLS", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libnss3": ("NSS", "deb", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "libcrypto++": ("Crypto++", "deb", ["AES-256-GCM", "RSA", "ECDSA"]),
    "libwolfssl": ("wolfSSL", "deb", ["AES-256-GCM", "RSA", "ECDSA"]),
    "libbotan": ("Botan", "deb", ["AES-256-GCM", "RSA", "ECDSA"]),
    "libtomcrypt": ("LibTomCrypt", "deb", ["AES-256-CBC", "RSA", "SHA-256"]),
    "gnupg": ("GnuPG", "deb", ["RSA", "Ed25519", "AES-256"]),
    "ca-certificates": ("CA certificates bundle", "deb", ["RSA", "ECDSA", "SHA-256"]),
    "libssh": ("libssh", "deb", ["Ed25519", "ECDH"]),
    "python3-cryptography": ("PyCA cryptography", "deb", ["AES-256-GCM", "RSA", "ECDSA"]),
    "nodejs": ("Node.js", "deb", ["AES-256-GCM", "SHA-256", "RSA"]),
}


def _loc(root: Path, rel: str, line: int, symbol: str, context: str = "") -> ModelLocation:
    return ModelLocation(path=rel, line=line, column=1, offset=0, symbol=symbol[:250], context=context[:300] or None)


def _add_pkg(ctx: DetectionContext, root: Path, rel: str, line: int, pkg: str, version: str, distro: str, ecosystem: str) -> None:
    for prefix, (display, purl_type, algos) in _PKG_LIBS.items():
        if pkg.lower().startswith(prefix) or pkg.lower() == prefix:
            purl = f"pkg:{purl_type}/{distro}/{pkg}@{version}" if distro else f"pkg:{purl_type}/{pkg}@{version}"
            loc = _loc(root, rel, line, f"{pkg}@{version}")
            props = {"pycbom:hostPackage": pkg, "pycbom:ecosystem": ecosystem}
            if distro:
                props["pycbom:distro"] = distro
            alg_keys = []
            for a in algos[:8]:
                meta = registry.canonicalize_algorithm(a)
                if meta.get("name") != "unknown":
                    alg_keys.append(ctx.add_algorithm(None, loc, rule_id=None, meta=meta,
                                                      properties={"pycbom:origin": "host-package-provides"}))
            lib_key = ctx.add_library(
                display, version, purl=purl, location=loc, rule_id="pycbom.host.package",
                message=f"Installed crypto package {pkg}{(' ' + version) if version else ''}",
                properties=props, confidence="high", evidence_kind="host-package",
                tags=("host", "package"), severity="info",
            )
            for k in alg_keys:
                ctx.provides.setdefault(lib_key, set()).add(k)
            return


def _read_distro(root: Path) -> str:
    for cand in ("etc/os-release", "usr/lib/os-release"):
        p = root / cand
        if p.is_file():
            try:
                for line in p.read_text(errors="ignore").splitlines():
                    m = re.match(r'ID\s*=\s*"?([A-Za-z0-9_.-]+)"?', line)
                    if m:
                        return m.group(1).lower()
            except Exception:
                pass
    return ""


def _parse_dpkg(ctx: DetectionContext, root: Path, distro: str) -> None:
    p = root / "var/lib/dpkg/status"
    if not p.is_file():
        return
    try:
        text = p.read_text(errors="ignore")
    except Exception:
        return
    pkg = ver = None
    start_line = 1
    line_no = 0
    for line in text.splitlines():
        line_no += 1
        if line.startswith("Package:"):
            pkg = line.split(":", 1)[1].strip()
            start_line = line_no
        elif line.startswith("Version:"):
            ver = line.split(":", 1)[1].strip()
        elif line.strip() == "":
            if pkg and ver:
                _add_pkg(ctx, root, "var/lib/dpkg/status", start_line, pkg, ver, distro, "dpkg")
            pkg = ver = None
    if pkg and ver:
        _add_pkg(ctx, root, "var/lib/dpkg/status", start_line, pkg, ver, distro, "dpkg")


def _parse_apk(ctx: DetectionContext, root: Path, distro: str) -> None:
    p = root / "lib/apk/db/installed"
    if not p.is_file():
        return
    try:
        lines = p.read_text(errors="ignore").splitlines()
    except Exception:
        return
    pkg = ver = None
    line_no = 0
    start = 1
    for line in lines + [""]:
        line_no += 1
        if line.startswith("P:"):
            pkg = line[2:].strip(); start = line_no
        elif line.startswith("V:"):
            ver = line[2:].strip()
        elif line.strip() == "":
            if pkg and ver:
                _add_pkg(ctx, root, "lib/apk/db/installed", start, pkg, ver, distro or "alpine", "apk")
            pkg = ver = None


def _parse_pacman(ctx: DetectionContext, root: Path, distro: str) -> None:
    d = root / "var/lib/pacman/local"
    if not d.is_dir():
        return
    for desc in sorted(d.glob("*/desc")):
        try:
            lines = desc.read_text(errors="ignore").splitlines()
        except Exception:
            continue
        pkg = ver = None
        for i, line in enumerate(lines):
            if line.strip() == "%NAME%" and i + 1 < len(lines):
                pkg = lines[i + 1].strip()
            elif line.strip() == "%VERSION%" and i + 1 < len(lines):
                ver = lines[i + 1].strip()
        if pkg and ver:
            _add_pkg(ctx, root, str(desc.relative_to(root)), 1, pkg, ver, distro or "arch", "pacman")


def _parse_rpm_sqlite(ctx: DetectionContext, root: Path, distro: str) -> None:
    candidates = list((root / "usr/lib/sysimage/rpm").glob("rpmdb.sqlite")) + list((root / "var/lib/rpm").glob("rpmdb.sqlite"))
    for db in candidates:
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            cur = con.execute("SELECT name, version, release FROM Packages")
            for name, version, release in cur.fetchall():
                v = f"{version}-{release}" if release else str(version)
                _add_pkg(ctx, root, str(db.relative_to(root)), 1, str(name), v, distro or "rpm", "rpm")
            con.close()
        except Exception:
            continue


def _parse_proc_crypto(ctx: DetectionContext, root: Path) -> None:
    candidates = [root / "proc/crypto", Path("/proc/crypto")] if root == Path("/") else [root / "proc/crypto"]
    text = None
    rel = "proc/crypto"
    for p in candidates:
        if p.is_file():
            try:
                text = p.read_text(errors="ignore")
                break
            except Exception:
                continue
    if not text:
        return
    block: dict[str, str] = {}
    line_no = 0
    start = 1
    for line in text.splitlines() + [""]:
        line_no += 1
        if line.strip() and ":" in line:
            if not block:
                start = line_no
            k, v = line.split(":", 1)
            block[k.strip()] = v.strip()
        elif not line.strip() and block:
            name = block.get("name", "")
            ctype = block.get("type", "")
            if name:
                meta = None
                low = name.lower()
                # templates like cbc(aes), hmac(sha256), rsa, ecdh
                m = re.match(r"^(\w+)\(([^)]+)\)$", low)
                if m:
                    outer, inner = m.group(1), m.group(2)
                    if outer in ("cbc", "ctr", "gcm", "ccm", "xts", "ecb", "cfb", "ofb") and inner in ("aes", "des3_ede", "des"):
                        raw = "AES" if inner == "aes" else ("3DES" if inner.startswith("des3") else "DES")
                        meta = registry.canonicalize_algorithm(raw, mode=outer)
                    elif outer == "hmac":
                        dig = registry._canonical_digest_from_name(inner) or inner
                        meta = registry.canonicalize_algorithm(f"HMAC-{dig}", digest=dig)
                    elif outer in ("cbcmac", "cmac"):
                        meta = registry.canonicalize_algorithm("CMAC")
                    elif outer in ("authenc", "rfc4106", "rfc4543", "gcm"):
                        meta = registry.canonicalize_algorithm("AES", mode="gcm")
                elif low in ("sha256", "sha224", "sha384", "sha512", "sha1", "sha3-256", "sha3-512", "md5"):
                    dig = registry._canonical_digest_from_name(low)
                    meta = registry.canonicalize_algorithm(dig) if dig else None
                elif low.startswith("aes"):
                    meta = registry.canonicalize_algorithm("AES")
                elif low.startswith("des3") or low.startswith("tripledes"):
                    meta = registry.canonicalize_algorithm("3DES")
                elif low.startswith("des"):
                    meta = registry.canonicalize_algorithm("DES")
                elif low in ("rsa", "pkcs1pad(rsa)", "pkcs1pad(rsa,sha256)"):
                    meta = registry.canonicalize_algorithm("RSA")
                elif low.startswith("ecdh") or low.startswith("curve25519"):
                    meta = registry.canonicalize_algorithm("X25519" if "25519" in low else "ECDH")
                elif low in ("dh", "ffdh"):
                    meta = registry.canonicalize_algorithm("DH")
                elif low.startswith("crc32") or low.startswith("deflate") or low.startswith("lzo") or low.startswith("zstd"):
                    meta = None
                if meta and meta.get("name") != "unknown":
                    loc = _loc(root, rel, start, name, f"{ctype} kernel crypto {name}")
                    add_algo(ctx, None, 0, None, "pycbom.host.kernel_crypto", location=loc, meta=meta,
                             evidence_kind="host-kernel")
            block = {}


def _parse_listening_ports(ctx: DetectionContext, root: Path) -> None:
    tls_ports = {443, 8443, 993, 995, 465, 587, 636, 853, 9443, 8444, 6443, 2376, 5671, 8883}
    names = {"443": 443}
    base = root if (root / "proc/net").is_dir() else Path("/")
    for fname in ("proc/net/tcp", "proc/net/tcp6"):
        p = base / fname
        if not p.is_file():
            continue
        try:
            lines = p.read_text(errors="ignore").splitlines()[1:]
        except Exception:
            continue
        for lineno, line in enumerate(lines, 2):
            parts = line.split()
            if len(parts) < 4:
                continue
            local, state = parts[1], parts[3]
            if state != "0A":
                continue
            try:
                port = int(local.split(":")[1], 16)
            except Exception:
                continue
            if port in tls_ports:
                ctx.add_protocol(
                    "tls", location=_loc(root, fname, lineno, f"listening port {port}"),
                    rule_id="pycbom.host.port",
                    message=f"TLS-capable service listening on port {port}",
                    severity="info", confidence="medium", evidence_kind="host-port",
                    properties={"pycbom:hostPort": str(port)},
                )


_SERVICE_UNITS = ("nginx", "apache2", "httpd", "sshd", "ssh", "postgresql", "mysql", "mariadb",
                  "redis", "mongod", "elasticsearch", "haproxy", "openvpn", "strongswan", "stunnel", "caddy", "traefik")


def _parse_systemd(ctx: DetectionContext, root: Path) -> None:
    for base_rel in ("etc/systemd/system", "lib/systemd/system", "usr/lib/systemd/system"):
        base = root / base_rel
        if not base.is_dir():
            continue
        for unit in sorted(base.glob("*.service")):
            stem = unit.stem.lower()
            if any(stem.startswith(s) or s in stem for s in _SERVICE_UNITS):
                ctx.add_finding(
                    rule_id="pycbom.host.service", title="Crypto/TLS system service unit",
                    message=f"Service unit {unit.name} present",
                    category="Configuration", severity="info", confidence="high",
                    evidence_kind="host-service",
                    location=_loc(root, f"{base_rel}/{unit.name}", 1, unit.name),
                    properties={"pycbom:service": stem},
                )


def detect_host(ctx: DetectionContext, root: Path | str = "/") -> None:
    root = Path(root)
    distro = _read_distro(root)
    _parse_dpkg(ctx, root, distro)
    _parse_apk(ctx, root, distro)
    _parse_pacman(ctx, root, distro)
    _parse_rpm_sqlite(ctx, root, distro)
    _parse_proc_crypto(ctx, root)
    _parse_listening_ports(ctx, root)
    _parse_systemd(ctx, root)
