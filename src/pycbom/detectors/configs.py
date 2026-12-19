"""Configuration and infrastructure file detectors."""

from __future__ import annotations

import base64
import re
from typing import Any

from ..crypto import registry
from ..crypto.tls import has_weak_token, parse_group_list, parse_openssl_cipher_list, parse_ssh_algorithms
from ..models import Location as ModelLocation, ScanConfig
from ..rules import register_rule
from .base import DetectionContext
from .common import add_algo

_RULES = [
    ("pycbom.config.nginx", "nginx TLS configuration", "Protocol", "info", ["cdxgen:infra.nginx"]),
    ("pycbom.config.apache", "Apache TLS configuration", "Protocol", "info", ["cdxgen:infra.apache"]),
    ("pycbom.config.openssl", "OpenSSL configuration", "Protocol", "info", ["cdxgen:infra.openssl"]),
    ("pycbom.config.java_security", "java.security configuration", "Configuration", "info", ["cdxgen:infra.java_security"]),
    ("pycbom.config.ssh", "SSH configuration", "Protocol", "info", ["cdxgen:infra.ssh"]),
    ("pycbom.config.vpn", "VPN/IPsec configuration", "Protocol", "info", ["cdxgen:infra.vpn"]),
    ("pycbom.config.database", "Database TLS configuration", "Protocol", "info", ["cdxgen:infra.database"]),
    ("pycbom.config.transport", "Client transport TLS settings", "Configuration", "info", ["cdxgen:infra.transport"]),
    ("pycbom.config.terraform", "Terraform crypto resources", "Cryptography", "info", ["cdxgen:infra.terraform"]),
    ("pycbom.config.kubernetes", "Kubernetes TLS configuration", "Protocol", "info", ["cdxgen:infra.kubernetes"]),
    ("pycbom.config.weak_tls", "Weak TLS/SSH configuration", "Protocol", "medium", ["cryptoscan:TLS-001", "cryptoscan:CIPHER-001"]),
    ("pycbom.config.cleartext", "Cleartext transport configuration", "Configuration", "medium", ["cdxgen:infra.transport"]),
    ("pycbom.config.verify_bypass", "TLS verification disabled in configuration", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("pycbom.config.pqc_library", "Crypto library PQC readiness", "Dependency", "info", ["cdxgen:pqc.library"]),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=None, category=_cat, severity=_sev, parity_refs=_parity, tags=("config",))

_ELB_POLICIES = {
    "ELBSecurityPolicy-2016-08": "weak",
    "ELBSecurityPolicy-TLS-1-2-2017-01": "ok",
    "ELBSecurityPolicy-TLS13-1-2-2021-06": "ok",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09": "pq",
}


def _loc(path: str, line: int, symbol: str = "", context: str = "") -> ModelLocation:
    return ModelLocation(path=path, line=line, column=1, offset=0,
                         symbol=(symbol or "")[:250], context=(context[:300] or None))


def _norm_tls_version(v: str) -> str | None:
    s = (v or "").strip().strip("'\"").lower()
    s = s.replace("tlsv", "").replace("tls", "").replace("_", ".").replace("-", ".")
    s = s.strip(".v")
    if s in ("1", "1.0"):
        return "1.0"
    if s == "1.1":
        return "1.1"
    if s == "1.2":
        return "1.2"
    if s == "1.3":
        return "1.3"
    if s in ("ssl3", "ssl"):
        return "SSL"
    return None


def _add_proto_versions(ctx: DetectionContext, path: str, line: int, versions: list[str],
                        symbol: str, *, rule_id: str = "pycbom.config.nginx",
                        message: str = "", evidence="config-directive") -> bool:
    """Register TLS protocol versions; return True if any is weak."""
    weak_any = False
    for ver in versions:
        weak = ver in ("1.0", "1.1", "SSL")
        if weak:
            weak_any = True
        ctx.add_protocol(
            "tls", version=(ver if ver != "SSL" else None), location=_loc(path, line, symbol),
            rule_id="pycbom.config.weak_tls" if weak else rule_id,
            message=message or f"TLS configuration {symbol} ({ver})",
            severity="medium" if weak else "info",
            evidence_kind=evidence,
        )
    return weak_any


def _add_cipher_list(ctx: DetectionContext, path: str, line: int, value: str, symbol: str,
                     *, rule_id: str = "pycbom.config.nginx") -> bool:
    suites = parse_openssl_cipher_list(value)
    suite_objs: list[dict[str, Any]] = []
    for suite in suites:
        parts = suite.get("parts", [])
        suite_objs.append({"name": value[:100]})
        for part in parts:
            meta = registry.canonicalize_algorithm(part)
            add_algo_from_meta(ctx, meta, path, line, symbol, rule_id)
    # Only enabled tokens count: OpenSSL-like "!MD5", "-RC4", "+..." and "+"
    # groups are exclusions/preferences, not enabled weak ciphers.
    enabled_tokens = [
        tok for tok in re.split(r"[:,\s]+", value.strip())
        if tok and not tok.startswith(("!", "-", "+", "@"))
    ]
    weak = any(suite.get("weak") for suite in suites) or any(
        has_weak_token(tok) for tok in enabled_tokens
        if tok.upper() not in ("HIGH", "MEDIUM", "LOW", "DEFAULT", "ALL", "COMPLEMENTOFDEFAULT", "COMPLEMENTOFALL")
    )
    ctx.add_protocol(
        "tls", location=_loc(path, line, symbol), cipher_suites=suite_objs,
        rule_id="pycbom.config.weak_tls" if weak else rule_id,
        message=f"TLS cipher configuration {symbol}: {value[:100]!r}",
        severity="medium" if weak else "info", evidence_kind="config-directive",
    )
    return weak


def add_algo_from_meta(ctx: DetectionContext, meta: dict[str, Any], path: str, line: int, symbol: str, rule_id: str) -> None:
    if not meta or meta.get("name") == "unknown":
        return
    loc = _loc(path, line, symbol)
    add_algo(ctx, None, 0, None, rule_id, location=loc, meta=meta, evidence_kind="config-directive")


def _add_groups(ctx: DetectionContext, path: str, line: int, value: str, symbol: str, rule_id: str) -> None:
    for group in parse_group_list(value):
        if group.get("combiner"):
            add_algo(ctx, None, 0, "combiner", rule_id, location=_loc(path, line, symbol),
                     functions=["keyderive"], evidence_kind="config-directive")
            for part in group.get("parts", []):
                add_algo(ctx, None, 0, part, rule_id, location=_loc(path, line, symbol),
                         functions=["keyderive"], evidence_kind="config-directive")
        else:
            for part in group.get("parts", []):
                add_algo(ctx, None, 0, part, rule_id, location=_loc(path, line, symbol),
                         curve=group.get("curve"), functions=["keyderive"], evidence_kind="config-directive")


# ---------------------------------------------------------------------------
# File-format detectors
# ---------------------------------------------------------------------------

def detect_nginx(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"ssl_protocols\s+([^;]+);", s)
        if m:
            vers = []
            for tok in m.group(1).split():
                v = _norm_tls_version(tok)
                if v:
                    vers.append(v)
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "ssl_protocols", rule_id="pycbom.config.nginx",
                                    message=f"nginx ssl_protocols: {m.group(1).strip()}")
        m = re.match(r"ssl_ciphers\s+([^;]+);", s)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1).strip(), "ssl_ciphers")
        m = re.match(r"ssl_ecdh_curve\s+([^;]+);", s)
        if m:
            _add_groups(ctx, path, lineno, m.group(1).strip(), "ssl_ecdh_curve", "pycbom.config.nginx")
        m = re.match(r"proxy_ssl_protocols\s+([^;]+);", s)
        if m:
            vers = [v for v in (_norm_tls_version(t) for t in m.group(1).split()) if v]
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "proxy_ssl_protocols", rule_id="pycbom.config.nginx")


def _apache_present_versions(value: str) -> list[str]:
    """Resolve Apache SSLProtocol directives like 'all -SSLv3 -TLSv1 +TLSv1.2'."""
    tokens = value.split()
    known = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    enabled = set()
    if any(t.lower() == "all" for t in tokens):
        enabled = set(known)
    for t in tokens:
        tl = t.lower()
        if tl == "all":
            continue
        sign = tl[0] if tl[0] in "+-" else "+"
        name = tl[1:] if tl[0] in "+-" else tl
        for k in known:
            if k.lower() == name:
                if sign == "-":
                    enabled.discard(k)
                else:
                    enabled.add(k)
    if not tokens:
        return []
    out = []
    for k in known:
        if k in enabled:
            v = _norm_tls_version(k)
            if v:
                out.append(v)
    return out


def detect_apache(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"SSLProtocol\s+(.+)$", s, re.I)
        if m:
            vers = _apache_present_versions(m.group(1))
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "SSLProtocol", rule_id="pycbom.config.apache",
                                    message=f"Apache SSLProtocol: {m.group(1).strip()}")
        m = re.match(r"SSLCipherSuite\s+(.+)$", s, re.I)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1).strip(), "SSLCipherSuite", rule_id="pycbom.config.apache")
        m = re.match(r"SSLOpenSSLConfCmd\s+(\w+)\s+(.+)$", s, re.I)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if key in ("MinProtocol", "MaxProtocol"):
                v = _norm_tls_version(val)
                if v:
                    _add_proto_versions(ctx, path, lineno, [v], key, rule_id="pycbom.config.apache")
            elif key in ("Groups", "Curves"):
                _add_groups(ctx, path, lineno, val, key, "pycbom.config.apache")


def detect_openssl_cnf(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"(MinProtocol|MaxProtocol)\s*=\s*(.+)$", s)
        if m:
            v = _norm_tls_version(m.group(2))
            if v:
                _add_proto_versions(ctx, path, lineno, [v], m.group(1), rule_id="pycbom.config.openssl")
        m = re.match(r"CipherString\s*=\s*(.+)$", s)
        if m:
            val = m.group(1).strip()
            if re.search(r"@SECLEVEL\s*=\s*[01]\b", val, re.I):
                ctx.add_finding(
                    rule_id="pycbom.config.weak_tls", title="OpenSSL weak SECLEVEL",
                    message=f"OpenSSL CipherString sets a low security level: {val[:100]}",
                    category="Protocol", severity="medium", confidence="high",
                    evidence_kind="config-directive", location=_loc(path, lineno, "CipherString"),
                )
            elif not val.upper().startswith("DEFAULT"):
                _add_cipher_list(ctx, path, lineno, val, "CipherString", rule_id="pycbom.config.openssl")
            else:
                _add_cipher_list(ctx, path, lineno, val, "CipherString", rule_id="pycbom.config.openssl")
        m = re.match(r"Ciphersuites\s*=\s*(.+)$", s)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1).strip(), "Ciphersuites", rule_id="pycbom.config.openssl")
        m = re.match(r"(Groups|Curves)\s*=\s*(.+)$", s)
        if m:
            _add_groups(ctx, path, lineno, m.group(2).strip(), m.group(1), "pycbom.config.openssl")
        m = re.match(r"default_md\s*=\s*(\w+)", s)
        if m:
            meta = registry.canonicalize_algorithm(m.group(1))
            add_algo_from_meta(ctx, meta, path, lineno, "default_md", "pycbom.config.openssl")


def detect_java_security(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"(jdk\.tls\.disabledAlgorithms|jdk\.certpath\.disabledAlgorithms)\s*=\s*(.+)$", s)
        if m:
            ctx.add_finding(
                rule_id="pycbom.config.java_security", title=f"java.security {m.group(1)}",
                message=f"java.security {m.group(1)}: {m.group(2)[:160]}",
                category="Configuration", severity="info", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, m.group(1)),
                properties={"pycbom:disabledAlgorithms": m.group(2)[:500]},
            )
        m = re.match(r"jdk\.tls\.namedGroups\s*=\s*(.+)$", s)
        if m:
            _add_groups(ctx, path, lineno, m.group(1), "jdk.tls.namedGroups", "pycbom.config.java_security")
        m = re.match(r"jdk\.tls\.(?:client|server)\.protocols\s*=\s*(.+)$", s)
        if m:
            vers = []
            for tok in m.group(1).split(","):
                v = _norm_tls_version(tok.strip())
                if v:
                    vers.append(v)
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "jdk.tls.protocols", rule_id="pycbom.config.java_security")


def detect_ssh_config(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|CASignatureAlgorithms)\s+(.+)$", s, re.I)
        if m:
            key, val = m.group(1), m.group(2).strip()
            val_clean = val.lstrip("+-^")
            weak = any(w in val.lower() for w in ("diffie-hellman-group1", "group14-sha1", "3des", "arcfour", "hmac-md5", "ssh-dss", "hmac-sha1", "ssh-rsa"))
            added = False
            for kind, name in parse_ssh_algorithms(val_clean):
                meta = registry.canonicalize_algorithm(name, curve=(name if name in ("P-256", "P-384", "P-521") else None))
                if meta.get("name") == "unknown":
                    meta["name"] = name
                add_algo(ctx, None, 0, None, "pycbom.config.ssh", location=_loc(path, lineno, key), meta=meta,
                         evidence_kind="config-directive")
                added = True
            ctx.add_protocol(
                "ssh", location=_loc(path, lineno, key), rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.ssh",
                message=f"SSH config {key} {val_clean[:100]}", severity="medium" if weak else "info",
                evidence_kind="config-directive",
            )
        m = re.match(r"(HostKey|HostCertificate)\s+(\S+)$", s, re.I)
        if m:
            low = m.group(2).lower()
            raw = "RSA" if "rsa" in low else ("ECDSA" if "ecdsa" in low else ("Ed25519" if "ed25519" in low else None))
            if raw:
                add_algo(ctx, None, 0, raw, "pycbom.config.ssh", location=_loc(path, lineno, m.group(1)),
                         evidence_kind="config-directive")


def _ipsec_proposals(ctx: DetectionContext, path: str, lineno: int, value: str, key: str) -> None:
    for proposal in value.split(","):
        for tok in proposal.strip().split("-"):
            t = tok.strip().lower()
            if not t:
                continue
            if t.startswith("aes"):
                m = re.match(r"aes(\d+)(gcm\d+|cbc|ctr|ccm)?", t)
                if m:
                    bits = m.group(1)
                    mode = (m.group(2) or "").replace("gcm16", "gcm").replace("gcm12", "gcm").replace("gcm8", "gcm")
                    name = f"AES-{bits}-{mode.upper()}" if mode else f"AES-{bits}"
                    add_algo(ctx, None, 0, name, "pycbom.config.vpn", location=_loc(path, lineno, key),
                             evidence_kind="config-directive")
            elif t.startswith("3des") or t == "des":
                add_algo(ctx, None, 0, "3DES" if "3des" in t else "DES", "pycbom.config.vpn",
                         location=_loc(path, lineno, key), evidence_kind="config-directive")
            elif t.startswith("chacha20"):
                add_algo(ctx, None, 0, "ChaCha20-Poly1305" if "poly1305" in t else "ChaCha20", "pycbom.config.vpn",
                         location=_loc(path, lineno, key), evidence_kind="config-directive")
            elif t.startswith("prf"):
                dig = registry._canonical_digest_from_name(t)
                if dig:
                    add_algo(ctx, None, 0, dig, "pycbom.config.vpn", location=_loc(path, lineno, key),
                             functions=["keyderive"], evidence_kind="config-directive")
            elif t.startswith("sha") or t.startswith("md5"):
                if t in ("sha1", "sha_1", "sha"):
                    add_algo(ctx, None, 0, "SHA-1", "pycbom.config.vpn", location=_loc(path, lineno, key), evidence_kind="config-directive")
                elif t.startswith("md5"):
                    add_algo(ctx, None, 0, "MD5", "pycbom.config.vpn", location=_loc(path, lineno, key), evidence_kind="config-directive")
                else:
                    dig = registry._canonical_digest_from_name(t)
                    if dig:
                        add_algo(ctx, None, 0, dig, "pycbom.config.vpn", location=_loc(path, lineno, key), evidence_kind="config-directive")
            elif t.startswith("ecp"):
                curve = "P-" + t[3:] if len(t) > 3 else None
                add_algo(ctx, None, 0, "ECDH", "pycbom.config.vpn", location=_loc(path, lineno, key),
                         curve=curve, functions=["keyderive"], evidence_kind="config-directive")
            elif t.startswith("modp") or t.startswith("dh"):
                m = re.search(r"(\d{4})", t)
                add_algo(ctx, None, 0, "DH", "pycbom.config.vpn", location=_loc(path, lineno, key),
                         key_size=int(m.group(1)) if m else None, functions=["keyderive"],
                         evidence_kind="config-directive")


def detect_ipsec(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("ike=") or s.startswith("esp="):
            key, val = s.split("=", 1)
            key = key.strip()
            weak = any(w in val.lower() for w in ("3des", "des-", "md5", "sha1", "modp1024", "modp768", "null"))
            _ipsec_proposals(ctx, path, lineno, val.strip(), key)
            ctx.add_protocol("ipsec", location=_loc(path, lineno, key),
                             rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.vpn",
                             message=f"IPsec {key} proposal: {val.strip()[:100]}",
                             severity="medium" if weak else "info", evidence_kind="config-directive")
        elif s.startswith(("leftauth=", "rightauth=")):
            pass


def detect_haproxy(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        is_bind = s.startswith("bind ") or "\nbind " in s or s.startswith("bind\t")
        if is_bind or s.startswith(("ssl-default-bind-ciphers", "ssl-default-bind-ciphersuites", "ssl-default-bind-options")):
            low = s.lower()
            if not ("ssl" in low or "ciphers" in low):
                continue
            weak = False
            for m in re.finditer(r"(?:ciphers|ciphersuites)\s+(\S+)", s):
                weak = _add_cipher_list(ctx, path, lineno, m.group(1).strip("'\""), "haproxy", rule_id="pycbom.config.vpn") or weak
            m = re.search(r"ssl-min-ver\s+(\S+)", s)
            if m:
                v = _norm_tls_version(m.group(1))
                if v:
                    weak = _add_proto_versions(ctx, path, lineno, [v], "ssl-min-ver", rule_id="pycbom.config.vpn") or weak
            m = re.search(r"ssl-max-ver\s+(\S+)", s)
            if m:
                v = _norm_tls_version(m.group(1))
                if v:
                    weak = _add_proto_versions(ctx, path, lineno, [v], "ssl-max-ver", rule_id="pycbom.config.vpn") or weak
            if is_bind:
                ctx.add_protocol("tls", location=_loc(path, lineno, "bind"), rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.vpn",
                                 message="HAProxy TLS bind configuration", severity="medium" if weak else "info",
                                 evidence_kind="config-directive")


def detect_openvpn(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        parts = s.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key in ("cipher", "data-ciphers", "data-ciphers-fallback"):
            for tok in re.split(r"[:,\s]+", val):
                if not tok:
                    continue
                meta = registry.canonicalize_algorithm(tok)
                if meta.get("name") == "unknown":
                    meta["name"] = tok
                add_algo(ctx, None, 0, None, "pycbom.config.vpn", location=_loc(path, lineno, key), meta=meta,
                         functions=["encrypt", "decrypt"], evidence_kind="config-directive")
            if has_weak_token(val):
                ctx.add_finding(
                    rule_id="pycbom.config.weak_tls", title="OpenVPN weak cipher",
                    message=f"OpenVPN {key} {val}", category="Protocol", severity="medium",
                    confidence="high", evidence_kind="config-directive", location=_loc(path, lineno, key),
                )
        elif key == "auth":
            dig = registry._canonical_digest_from_name(val)
            if dig:
                add_algo(ctx, None, 0, dig, "pycbom.config.vpn", location=_loc(path, lineno, key),
                         functions=["tag"], evidence_kind="config-directive")
            if val.lower() in ("sha1", "md5"):
                ctx.add_finding(
                    rule_id="pycbom.config.weak_tls", title="OpenVPN weak auth digest",
                    message=f"OpenVPN auth {val}", category="Protocol", severity="medium",
                    confidence="high", evidence_kind="config-directive", location=_loc(path, lineno, key),
                )
        elif key in ("tls-cipher", "tls-ciphersuites"):
            _add_cipher_list(ctx, path, lineno, val, key, rule_id="pycbom.config.vpn")
        elif key in ("tls-groups",):
            _add_groups(ctx, path, lineno, val, key, "pycbom.config.vpn")


def detect_wireguard(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        key, val = [x.strip() for x in s.split("=", 1)]
        if key in ("PrivateKey", "PresharedKey", "PublicKey"):
            # never copy the value
            ctx.add_related_material(
                material_type="private-key" if key == "PrivateKey" else ("secret-key" if key == "PresharedKey" else "public-key"),
                format="base64", location=_loc(path, lineno, key),
                properties={"pycbom:protocol": "wireguard"},
                identity=f"{path}:{lineno}:{key}",
            )
    # WireGuard is X25519 + ChaCha20-Poly1305
    loc = _loc(path, 1, "wireguard")
    add_algo(ctx, None, 0, "X25519", "pycbom.config.vpn", location=loc,
             functions=["keyderive"], properties={"pycbom:protocol": "wireguard"},
             evidence_kind="config-directive")
    add_algo(ctx, None, 0, "ChaCha20-Poly1305", "pycbom.config.vpn", location=loc,
             functions=["encrypt", "decrypt"], properties={"pycbom:protocol": "wireguard"},
             evidence_kind="config-directive")


def detect_database(ctx: DetectionContext, path: str, fmt: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        low = s.lower()
        # PostgreSQL
        m = re.match(r"ssl_min_protocol_version\s*=\s*'?([^'\s]+)", s, re.I)
        if m:
            v = _norm_tls_version(m.group(1))
            if v:
                _add_proto_versions(ctx, path, lineno, [v], "ssl_min_protocol_version", rule_id="pycbom.config.database")
        m = re.match(r"ssl_ciphers\s*=\s*'([^']*)'", s, re.I)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1), "ssl_ciphers", rule_id="pycbom.config.database")
        m = re.match(r"password_encryption\s*=\s*(\w+)", s, re.I)
        if m and m.group(1).lower() == "md5":
            add_algo(ctx, None, 0, "MD5", "pycbom.config.weak_tls",
                     location=_loc(path, lineno, "password_encryption"),
                     evidence_kind="config-directive")
        # MySQL
        m = re.match(r"tls_version\s*=\s*(.+)$", s, re.I)
        if m:
            vers = [v for v in (_norm_tls_version(t) for t in m.group(1).split(",")) if v]
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "tls_version", rule_id="pycbom.config.database")
        m = re.match(r"ssl_cipher\s*=\s*(.+)$", s, re.I)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1).strip(), "ssl_cipher", rule_id="pycbom.config.database")
        # Redis
        m = re.match(r"tls-protocols\s+\"?([^\"\n]+)\"?", s, re.I)
        if m:
            vers = [v for v in (_norm_tls_version(t) for t in m.group(1).split()) if v]
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "tls-protocols", rule_id="pycbom.config.database")
        m = re.match(r"tls-ciphers(?:\-suites)?\s+(.+)$", s, re.I)
        if m:
            _add_cipher_list(ctx, path, lineno, m.group(1).strip(), "tls-ciphers", rule_id="pycbom.config.database")
        # MongoDB / generic YAML
        m = re.match(r"(disabledProtocols|enabledProtocols|minimumProtocolVersion)\s*:\s*(.+)$", s, re.I)
        if m:
            vals = re.findall(r"[A-Za-z0-9v_.]+", m.group(2))
            if "disabled" in m.group(1).lower():
                # disabled protocols don't tell what is enabled; skip
                pass
            else:
                vers = [v for v in (_norm_tls_version(x) for x in vals) if v]
                if vers:
                    _add_proto_versions(ctx, path, lineno, vers, m.group(1), rule_id="pycbom.config.database")
        m = re.match(r"(?:xpack\.security\.[\w.]+\.enabled_protocols|ssl\.enabled_protocols)\s*:\s*(.+)$", s, re.I)
        if m:
            vers = [v for v in (_norm_tls_version(x.strip("'\" ")) for x in m.group(1).split(",")) if v]
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "enabled_protocols", rule_id="pycbom.config.database")
        if re.search(r"require_secure_transport\s*=\s*(?:OFF|0|false)\b", s, re.I):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="MySQL cleartext transport allowed",
                message="MySQL require_secure_transport is disabled",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "require_secure_transport"),
            )


def _yaml_kv(line: str) -> tuple[str, str] | None:
    m = re.match(r"\s*([A-Za-z0-9_.\-/]+)\s*:\s*(.*)$", line)
    if not m:
        return None
    return m.group(1), m.group(2).strip()


def detect_kubernetes_or_envoy(ctx: DetectionContext, path: str, text: str) -> None:
    lines = text.splitlines()
    kind = None
    for line in lines:
        km = re.match(r"\s*kind\s*:\s*(\w+)", line)
        if km:
            kind = km.group(1)
            break
    for lineno, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        kv = _yaml_kv(line)
        if not kv:
            continue
        key, val = kv
        vclean = val.strip("'\"")
        klow = key.lower()
        # Envoy / Istio TLS params and generic min/max protocol version
        if klow in ("min_protocol_version", "max_protocol_version", "minimum_protocol_version", "minprotocol"):
            v = _norm_tls_version(vclean)
            if v:
                _add_proto_versions(ctx, path, lineno, [v], key, rule_id="pycbom.config.kubernetes")
        if klow in ("cipher_suites", "ciphersuites", "ssl_protocols", "enabled_protocols"):
            if "TLSv1." in vclean or "TLSv1_" in vclean or "TLS_" in vclean:
                # could be list or comma / bracket
                vals = re.findall(r"[A-Za-z0-9_.\-]+", vclean)
                vers = [v for v in (_norm_tls_version(x) for x in vals) if v]
                ciphers = [x for x in vals if x.upper().startswith("TLS_")]
                if vers:
                    _add_proto_versions(ctx, path, lineno, vers, key, rule_id="pycbom.config.kubernetes")
                elif ciphers:
                    for c in ciphers:
                        _add_cipher_list(ctx, path, lineno, c, key, rule_id="pycbom.config.kubernetes")
        if klow in ("ecdh_curves", "groups", "curves"):
            _add_groups(ctx, path, lineno, vclean.strip("[]"), key, "pycbom.config.kubernetes")
        if klow in ("minprotocol", "cipherstring"):
            pass
        # cert-manager
        if klow == "algorithm" and kind == "Certificate":
            # privateKey.algorithm: RSA / ECDSA / Ed25519
            size_m = re.search(r"privateKey\s*:\s*\n(?:\s+\w+:.*\n)*?\s+size\s*:\s*(\d+)", text)
            size = int(size_m.group(1)) if size_m else None
            add_algo(ctx, None, 0, vclean, "pycbom.config.kubernetes",
                     location=_loc(path, lineno, "privateKey.algorithm"), key_size=size,
                     functions=["keygen"], evidence_kind="config-directive")
        if klow == "size" and kind == "Certificate":
            prev = "\n".join(lines[max(0, lineno - 6):lineno])
            if "privateKey" in prev:
                am = re.search(r"algorithm\s*:\s*(\w+)", prev)
                if am:
                    add_algo(ctx, None, 0, am.group(1), "pycbom.config.kubernetes",
                             location=_loc(path, lineno, "privateKey.size"), key_size=int(vclean) if vclean.isdigit() else None,
                             functions=["keygen"], evidence_kind="config-directive")
        # ingress-nginx annotations
        if "nginx.ingress.kubernetes.io/ssl-protocols" in key:
            vals = re.findall(r"TLSv[\d.]+|SSLv[\d.]+", vclean)
            vers = [v for v in (_norm_tls_version(x) for x in vals) if v]
            if vers:
                _add_proto_versions(ctx, path, lineno, vers, "ingress ssl-protocols", rule_id="pycbom.config.kubernetes")
        if "nginx.ingress.kubernetes.io/ssl-ciphers" in key:
            _add_cipher_list(ctx, path, lineno, vclean, "ingress ssl-ciphers", rule_id="pycbom.config.kubernetes")
        # ELB policy name
        if klow in ("ssl_policy", "ssl_policy_name"):
            if vclean:
                weak = _ELB_POLICIES.get(vclean) == "weak"
                ctx.add_protocol("tls", location=_loc(path, lineno, key),
                                 rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.kubernetes",
                                 message=f"ELB TLS policy {vclean}",
                                 severity="medium" if weak else "info",
                                 evidence_kind="config-directive")
        if klow == "minimum_protocol_version":
            v = _norm_tls_version(vclean)
            if v:
                weak = v in ("1.0", "1.1")
                ctx.add_finding(
                    rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.kubernetes",
                    title="CloudFront minimum protocol version",
                    message=f"minimum_protocol_version {vclean}",
                    category="Protocol", severity="medium" if weak else "info",
                    confidence="high", evidence_kind="config-directive",
                    location=_loc(path, lineno, key),
                )


def detect_transport(ctx: DetectionContext, path: str, text: str) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        low = s.lower()
        lno = line.lower()
        # specific insecure settings
        if re.search(r"security\.protocol\s*[=:]\s*plaintext", low):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="Kafka cleartext transport",
                message="Kafka security.protocol is PLAINTEXT",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "security.protocol"),
            )
        if re.search(r"sslmode\s*[=:]\s*['\"]?(disable|allow|prefer)", low):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="PostgreSQL weak sslmode",
                message="PostgreSQL sslmode allows cleartext or unverified TLS",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "sslmode"),
            )
        if re.search(r"ssl[-_]?mode\s*[=:]\s*['\"]?(disabled|preferred)", low):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="MySQL weak ssl-mode",
                message="MySQL ssl-mode allows cleartext",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "ssl-mode"),
            )
        if re.search(r"\btls\s*=\s*false|\bssl\s*=\s*false", low):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="MongoDB TLS disabled",
                message="MongoDB TLS/SSL disabled in connection string",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "tls"),
            )
        if re.search(r"redis://|amqp://|mongodb://|jdbc:[a-z0-9]+://[^\s]*usessl=false", low) and not re.search(r"rediss://|amqps://|mongodb\+srv", low):
            if re.search(r"redis://|amqp://|mongodb://", low):
                ctx.add_finding(
                    rule_id="pycbom.config.cleartext", title="Cleartext broker/database URI",
                    message="Connection URI uses a cleartext scheme",
                    category="Configuration", severity="medium", confidence="medium",
                    evidence_kind="config-directive", location=_loc(path, lineno, "uri"),
                )
        if re.search(r"trustservercertificate\s*=\s*true|verifyservercertificate\s*=\s*false", low):
            ctx.add_finding(
                rule_id="pycbom.config.verify_bypass", title="Database TLS verification disabled",
                message="Connection string disables server certificate verification",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "connection-string"),
            )
        if re.search(r"use_ssl\s*[=:]\s*false|usessl\s*=\s*false", low):
            ctx.add_finding(
                rule_id="pycbom.config.cleartext", title="Database TLS disabled",
                message="Connection string disables TLS",
                category="Configuration", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "connection-string"),
            )
        if re.search(r"node_tls_reject_unauthorized\s*[=:]\s*['\"]?0", low) or "rejectunauthorized: false" in low or "reverse_proxy" in low:
            if "rejectunauthorized" in low or "node_tls_reject_unauthorized" in low:
                ctx.add_finding(
                    rule_id="pycbom.config.verify_bypass", title="TLS verification disabled in config",
                    message=s[:140],
                    category="Configuration", severity="high", confidence="high",
                    evidence_kind="config-directive", location=_loc(path, lineno, "tls-verify"),
                )
        if re.search(r"sslmode\s*[=:]\s*['\"]?(require|verify-ca|verify-full)", low):
            ctx.add_finding(
                rule_id="pycbom.config.transport", title="PostgreSQL sslmode",
                message=f"PostgreSQL sslmode configured: {s[:100]}",
                category="Configuration", severity="info", confidence="high",
                evidence_kind="config-directive", location=_loc(path, lineno, "sslmode"),
            )
        # generic key=value for properties/env
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*[=:]\s*(.+)$", s)
        if m and "ssl" in m.group(1).lower() or (m and "tls" in m.group(1).lower()):
            pass


def detect_terraform(ctx: DetectionContext, path: str, text: str) -> None:
    # resource blocks
    for m in re.finditer(r'resource\s+"([\w]+)"\s+"([\w-]+)"\s*\{', text):
        rtype = m.group(1)
        start = m.end()
        # find matching brace line-wise
        depth = 1
        end = len(text)
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        block = text[start:end]
        line = text.count("\n", 0, m.start()) + 1
        loc = _loc(path, line, rtype)
        if rtype == "tls_private_key":
            alg = re.search(r'algorithm\s*=\s*"([^"]+)"', block)
            bits = re.search(r"rsa_bits\s*=\s*(\d+)", block)
            curve = re.search(r'ecdsa_curve\s*=\s*"([^"]+)"', block)
            raw = alg.group(1) if alg else "RSA"
            add_algo(ctx, None, 0, raw, "pycbom.config.terraform", location=loc,
                     key_size=int(bits.group(1)) if bits else None,
                     curve=curve.group(1) if curve else None, functions=["keygen"],
                     evidence_kind="config-directive")
        elif rtype in ("tls_self_signed_cert", "tls_cert_request", "tls_locally_signed_cert"):
            alg = re.search(r'algorithm\s*=\s*"([^"]+)"', block)
            if alg:
                add_algo(ctx, None, 0, alg.group(1), "pycbom.config.terraform", location=loc,
                         functions=["keygen"], evidence_kind="config-directive")
        elif rtype == "aws_kms_key":
            spec = re.search(r'key_spec\s*=\s*"([^"]+)"', block) or re.search(r'customer_master_key_spec\s*=\s*"([^"]+)"', block)
            if spec:
                s = spec.group(1)
                if s.startswith("RSA_"):
                    add_algo(ctx, None, 0, "RSA", "pycbom.config.terraform", location=loc,
                             key_size=int(s.split("_")[-1]) if s.split("_")[-1].isdigit() else None,
                             functions=["keygen"], evidence_kind="config-directive")
                elif "ECC" in s:
                    add_algo(ctx, None, 0, "ECDSA", "pycbom.config.terraform", location=loc,
                             curve=s.replace("ECC_", ""), functions=["keygen"], evidence_kind="config-directive")
                elif "SYMMETRIC" in s:
                    add_algo(ctx, None, 0, "AES-256-GCM", "pycbom.config.terraform", location=loc,
                             functions=["encrypt", "decrypt"], evidence_kind="config-directive")
        elif rtype == "aws_acm_certificate":
            alg = re.search(r'key_algorithm\s*=\s*"([^"]+)"', block)
            if alg:
                add_algo(ctx, None, 0, alg.group(1), "pycbom.config.terraform", location=loc,
                         functions=["keygen"], evidence_kind="config-directive")
        elif rtype in ("aws_elb", "aws_alb", "aws_lb", "aws_lb_listener", "aws_alb_listener"):
            pol = re.search(r'ssl_policy\s*=\s*"([^"]+)"', block)
            if pol:
                weak = _ELB_POLICIES.get(pol.group(1)) == "weak"
                ctx.add_protocol("tls", location=loc,
                                 rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.terraform",
                                 message=f"ELB ssl_policy {pol.group(1)}",
                                 severity="medium" if weak else "info", evidence_kind="config-directive")
        elif rtype == "aws_cloudfront_distribution":
            m2 = re.search(r'minimum_protocol_version\s*=\s*"([^"]+)"', block)
            if m2:
                v = _norm_tls_version(m2.group(1))
                weak = v in ("1.0", "1.1")
                ctx.add_finding(
                    rule_id="pycbom.config.weak_tls" if weak else "pycbom.config.terraform",
                    title="CloudFront minimum protocol version",
                    message=f"CloudFront minimum_protocol_version {m2.group(1)}",
                    category="Protocol", severity="medium" if weak else "info",
                    confidence="high", evidence_kind="config-directive", location=loc,
                )
    # simple direct key scan fallback
    for lineno, line in enumerate(text.splitlines(), 1):
        m = re.search(r'minimum_protocol_version\s*=\s*"([^"]+)"', line)
        if m and not re.search(r"resource\s+\"", line):
            pass


_GENERIC_CRYPTO_KEYS = (
    "method", "cipher", "cipher_method", "cipher-name", "cipher_name", "cipher_suite",
    "cipher_suites", "ciphersuites", "encryption", "encryption_method", "encryption-method",
    "crypto_method", "ssl_cipher", "ssl_ciphers", "tls_cipher", "tls_ciphers", "algorithm",
    "hash", "digest", "kex", "mac",
)


def _detect_generic_crypto_config(ctx: DetectionContext, path: str, text: str) -> None:
    """Detect concise algorithm values in YAML/JSON/TOML/INI/Ruby-style config.

    This complements format-specific TLS directives and catches deployment
    configs such as ``method: aes-256-gcm`` or ``"cipher": "aes-128-cbc"``.
    Only exact, canonicalizable algorithm/cipher tokens are accepted.
    """
    key_alt = "|".join(re.escape(k) for k in sorted(_GENERIC_CRYPTO_KEYS, key=len, reverse=True))
    pat = re.compile(
        r"(?i)(?:['\"])?\b(" + key_alt + r")\b(?:['\"])?\s*[:=]\s*(['\"]?)([A-Za-z0-9][A-Za-z0-9_.+/:-]{1,79})\2"
    )
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or len(line) > 2000:
            continue
        for m in pat.finditer(line):
            key, val = m.group(1), m.group(3).strip()
            low = val.lower()
            # Skip obvious placeholders / booleans / numbers / paths / file refs.
            if low in ("true", "false", "null", "none", "auto", "default", "enabled", "disabled", "required"):
                continue
            if "://" in val or "/" in val and not re.match(r"(?:aes|chacha|des|tls|ssl)", low):
                continue
            if val.startswith(("TLS_", "SSL_")) and "_WITH_" in val.upper():
                suite = parse_tls_cipher_parts(val)
                for part in suite:
                    add_algo(ctx, None, 0, part, "pycbom.config.weak_tls" if has_weak_token(val) else "pycbom.config.kubernetes",
                             location=_loc(path, lineno, key), symbol=key, evidence_kind="config-directive")
                continue
            meta = registry.canonicalize_algorithm(val)
            if not (meta.get("oid") or meta.get("family") or meta.get("primitive")):
                continue
            # Avoid picking up generic words that are not crypto selectors.
            if meta.get("name") in (None, "unknown", val):
                if not re.match(r"^(?:aes|des|chacha|rc4|sm4|aria|camellia|blowfish|twofish|salsa|python|sha|md5|hmac|rsa|ecdsa|ed25519|x25519|ml-|slh-|tls)", low):
                    continue
            add_algo(ctx, None, 0, None, "pycbom.config.weak_tls" if has_weak_token(val) else "pycbom.config.kubernetes",
                     location=_loc(path, lineno, key), meta=meta, symbol=key,
                     evidence_kind="config-directive")


def parse_tls_cipher_parts(value: str) -> list[str]:
    suite = parse_openssl_cipher_list(value)
    out: list[str] = []
    for s in suite:
        out.extend(s.get("parts", []))
    if not out:
        from ..crypto.tls import parse_tls_cipher_suite
        out.extend(parse_tls_cipher_suite(value).get("parts", []))
    return out


def detect_config(
    ctx: DetectionContext,
    path: str,
    fmt: str,
    text: str,
) -> None:
    _detect_generic_crypto_config(ctx, path, text)
    if fmt == "nginx":
        detect_nginx(ctx, path, text)
    elif fmt == "apache":
        detect_apache(ctx, path, text)
    elif fmt == "openssl_cnf":
        detect_openssl_cnf(ctx, path, text)
    elif fmt == "java_security":
        detect_java_security(ctx, path, text)
    elif fmt == "ssh":
        detect_ssh_config(ctx, path, text)
    elif fmt == "ipsec":
        detect_ipsec(ctx, path, text)
    elif fmt == "haproxy":
        detect_haproxy(ctx, path, text)
    elif fmt == "openvpn":
        detect_openvpn(ctx, path, text)
    elif fmt == "wireguard":
        detect_wireguard(ctx, path, text)
    elif fmt in ("postgres", "mysql", "redis", "mongodb", "elasticsearch"):
        detect_database(ctx, path, fmt, text)
    elif fmt == "conf":
        detect_database(ctx, path, fmt, text)
    elif fmt == "transport":
        detect_transport(ctx, path, text)
    elif fmt == "terraform":
        detect_terraform(ctx, path, text)
    elif fmt in ("yaml", "json"):
        detect_kubernetes_or_envoy(ctx, path, text)
        if path.endswith((".yml", ".yaml", ".properties", ".env")) or "/." in path or path.endswith(("values.yaml", "application.yml", "application.properties")):
            detect_transport(ctx, path, text)
