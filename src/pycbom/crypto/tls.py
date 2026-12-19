"""Helpers for TLS/SSH/OpenSSL algorithm names, cipher suites and groups."""

from __future__ import annotations

import re

from . import registry

WEAK_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON", "aNULL", "eNULL", "SSLv2", "SSLv3")


def has_weak_token(text: str) -> bool:
    up = (text or "").upper().replace("-", "_")
    return any(tok.upper().replace("-", "_") in up for tok in WEAK_TOKENS)


def parse_tls_cipher_suite(name: str) -> dict:
    """Return {'version': '1.3'|'1.2'|None, 'parts': [algorithm names], 'weak': bool}."""
    raw = (name or "").strip()
    up = raw.upper()
    tls13_hint = False
    if up.startswith("MBEDTLS_"):
        up = up[len("MBEDTLS_"):]
    if up.startswith("TLS1_3_"):
        tls13_hint = True
        up = up[len("TLS1_3_"):]
    elif up.startswith("TLS1_2_"):
        up = up[len("TLS1_2_"):]
    elif up.startswith("TLS_"):
        up = up[len("TLS_"):]
    elif up.startswith("SSL_"):
        up = up[len("SSL_"):]
    up = up.replace("-", "_")
    parts: list[str] = []
    version = "1.3" if tls13_hint else None
    weak = has_weak_token(raw)
    # TLS 1.3 suites
    if up in ("AES_128_GCM_SHA256",):
        return {"version": "1.3", "parts": ["AES-128-GCM", "SHA-256"], "weak": False}
    if up in ("AES_256_GCM_SHA384",):
        return {"version": "1.3", "parts": ["AES-256-GCM", "SHA-384"], "weak": False}
    if up in ("CHACHA20_POLY1305_SHA256",):
        return {"version": "1.3", "parts": ["ChaCha20-Poly1305", "SHA-256"], "weak": False}
    if up in ("AES_128_CCM_SHA256", "AES_128_CCM_8_SHA256"):
        return {"version": "1.3", "parts": ["AES-128-CCM", "SHA-256"], "weak": False}

    head, sep, tail = up.partition("_WITH_")
    if not sep:
        # OpenSSL TLS1.2/1.3 style without WITH: ECDHE_RSA_AES256_GCM_SHA384
        m = re.match(r"^(ECDHE|DHE|ECDH|DH|RSA|PSK)_(RSA|ECDSA|ED25519|ED448)?_?(AES\d+_(?:GCM|CBC|CCM|CCM8)|CHACHA20_POLY1305|3DES_EDE_CBC|RC4|DES_CBC|CAMELLIA\d+_(?:GCM|CBC|SHA\d+)?|ARIA\d+_(?:GCM|CBC))_?((?:SHA|MD5)\d*)?$", up)
        if m:
            version = "1.2"
            kex, auth, enc, mac = m.groups()
            return _suite_parts(kex, auth, enc, mac, weak, "1.2")
        # TLS 1.3 OpenSSL style AES256_GCM_SHA384
        m = re.match(r"^(AES\d+)_(GCM|CCM|CCM8)_(SHA\d+)$", up)
        if m:
            return {"version": "1.3", "parts": [f"{m.group(1)}-{m.group(2)}", m.group(3)], "weak": False}
        # simple OpenSSL symmetric aliases: AES128-SHA256, AES256-SHA256, CAMELLIA256-SHA384, etc.
        m_alias = re.match(r"^(AES|ARIA|CAMELLIA)(128|192|256)(?:[-_]?(SHA256|SHA384|SHA1|SHA|MD5))?(?:[-_]?CBC)?$", up)
        if m_alias:
            fam, bits, mac = m_alias.groups()
            parts_alias = [f"{fam}-{bits}-CBC"]
            if mac:
                mac_name = {"SHA": "SHA-1", "SHA1": "SHA-1", "SHA256": "SHA-256",
                            "SHA384": "SHA-384", "MD5": "MD5"}[mac]
                parts_alias.append(mac_name)
            return {"version": "1.2", "parts": parts_alias,
                    "weak": bool(mac and mac in ("SHA", "SHA1", "MD5"))}
        # weak / simple OpenSSL suite names (RC4-SHA, DES-CBC3-SHA, NULL-SHA, 3DES-EDE-CBC-SHA)
        parts_simple: list[str] = []
        if re.match(r"^(?:RC4|ARCFOUR)(?:$|[_-])", up):
            parts_simple.append("RC4")
        elif re.match(r"^(?:3DES(?:$|[_-])|DES_CBC3(?:$|[_-])|DES_EDE3(?:$|[_-])|DES-EDE3(?:$|[_-]))", up):
            parts_simple.append("3DES")
        elif re.match(r"^DES(?:$|[_-])", up):
            parts_simple.append("DES")
        elif re.match(r"^NULL(?:$|[_-])", up):
            parts_simple.append("NULL")
        elif re.match(r"^RC2(?:$|[_-])", up):
            parts_simple.append("RC2")
        if parts_simple:
            if up.endswith("SHA256") or "_SHA256" in up:
                parts_simple.append("SHA-256")
            elif up.endswith("SHA384") or "_SHA384" in up:
                parts_simple.append("SHA-384")
            elif up.endswith("SHA") or "_SHA" in up:
                parts_simple.append("SHA-1")
            elif up.endswith("MD5") or "_MD5" in up:
                parts_simple.append("MD5")
            return {"version": "1.2", "parts": parts_simple, "weak": True}
        return {"version": None, "parts": parts, "weak": weak}

    kex_auth = head
    enc_mac = tail
    kex = ""
    auth = ""
    for prefix in ("ECDHE_PSK", "DHE_PSK", "ECDHE", "DHE", "ECDH", "DH", "RSA_EXPORT", "RSA", "PSK", "SRP", "DSS", "ECCPWD", "RSA_PSK"):
        if kex_auth.startswith(prefix):
            kex = prefix
            rest = kex_auth[len(prefix):].lstrip("_")
            auth = rest
            break
    if not kex:
        return {"version": None, "parts": [], "weak": weak}
    enc_matched = False
    m = re.match(r"^(AES_?(?:128|192|256))_(GCM|CBC|CCM|CCM8|CCM_8)_((?:SHA|MD5)\d*)?$", enc_mac)
    enc = mac = ""
    if m:
        enc = f"{m.group(1).replace('_', '-')}-{m.group(2).replace('_8', '')}"
        mac = m.group(3) or ""
        enc_matched = True
    elif enc_mac.startswith("CHACHA20_POLY1305"):
        enc = "ChaCha20-Poly1305"
        mac = enc_mac[len("CHACHA20_POLY1305"):].lstrip("_") or "SHA-256"
        enc_matched = True
    elif enc_mac.startswith("3DES_EDE_CBC"):
        enc = "3DES-CBC"
        mac = enc_mac[len("3DES_EDE_CBC"):].lstrip("_")
        enc_matched = True
    elif enc_mac.startswith("RC4"):
        enc = "RC4"
        rest = enc_mac[len("RC4"):].lstrip("_")
        rm = re.match(r"^(?:40|56|64|128)?_?(.*)$", rest)
        mac = (rm.group(1) if rm else rest) or ""
        enc_matched = True
    elif enc_mac.startswith("DES40_CBC") or enc_mac.startswith("DES_CBC"):
        prefix = "DES40_CBC" if enc_mac.startswith("DES40_CBC") else "DES_CBC"
        enc = "DES-CBC"
        mac = enc_mac[len(prefix):].lstrip("_")
        enc_matched = True
    elif enc_mac.startswith(("CAMELLIA", "ARIA")):
        cm = re.match(r"^(CAMELLIA|ARIA)_?(128|192|256)_(GCM|CBC|CCM|CCM_8)?(?:_?((?:SHA|MD5)\d*))?$", enc_mac)
        if cm:
            enc = f"{cm.group(1)}-{cm.group(2)}" + (f"-{cm.group(3).replace('_8','')}" if cm.group(3) else "")
            mac = cm.group(4) or ""
        else:
            parts_ = enc_mac.split("_")
            enc = "-".join(parts_[:2]) if len(parts_) >= 2 else enc_mac
            mac = parts_[2] if len(parts_) > 2 else ""
    else:
        # Remaining recognized encodings
        if enc_mac.startswith(("CAMELLIA", "ARIA", "3DES_EDE_CBC", "RC4", "DES_CBC", "AES_")):
            enc = enc_mac
            enc_matched = True
        else:
            # Unknown/arbitrary TLS_* token: do not invent an algorithm part.
            return {"version": None, "parts": [], "weak": weak}
    if not enc_matched:
        return {"version": None, "parts": [], "weak": weak}
    if tls13_hint or up in ("AES_128_GCM_SHA256", "AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256", "AES_128_CCM_SHA256", "AES_128_CCM_8_SHA256"):
        version = "1.3"
    elif kex in ("ECDHE", "DHE", "RSA", "DH", "ECDH", "DSS", "PSK", "SRP"):
        version = "1.2"
    return _suite_parts(kex, auth, enc, mac, weak, version)


def _suite_parts(kex: str, auth: str, enc: str, mac: str, weak: bool, version: str | None) -> dict:
    parts: list[str] = []
    if kex in ("ECDHE", "ECDH"):
        parts.append("ECDH")
    elif kex in ("DHE", "DH"):
        parts.append("DH")
    elif kex == "RSA":
        parts.append("RSA")
    if auth in ("RSA",):
        parts.append("RSASSA-PKCS1-v1_5")
    elif auth in ("ECDSA",):
        parts.append("ECDSA")
    elif auth in ("ED25519",):
        parts.append("Ed25519")
    elif auth in ("ED448",):
        parts.append("Ed448")
    if enc:
        if enc.upper().startswith("NULL"):
            enc = ""
            mac = ""
    if mac and mac.upper().startswith("NULL"):
        mac = ""
    if enc:
        e = enc.replace("AES128", "AES-128").replace("AES256", "AES-256").replace("AES192", "AES-192")
        e = e.replace("AES-128-", "AES-128-").replace("DES-EDE3-CBC", "3DES").replace("_", "-")
        if e.startswith("AES-") and e.count("-") >= 2:
            parts.append(e)
        else:
            parts.append(e)
    if mac:
        mc = mac.upper()
        if mc.startswith("SHA") and mc[3:].isdigit() and len(mc) == 6:
            parts.append(f"SHA-{mc[3:]}")
        elif mc == "SHA":
            parts.append("SHA-1")
        elif mc.startswith("MD5"):
            parts.append("MD5")
        elif mc in ("SHA256", "SHA384", "SHA512"):
            parts.append("SHA-" + mc[3:])
        elif mc.startswith("SHA3"):
            parts.append("SHA3-" + mc[4:])
    return {"version": version, "parts": parts, "weak": weak}


def parse_openssl_cipher_list(text: str) -> list[dict]:
    """Parse a colon/comma/space separated list of cipher suites or groups."""
    out: list[dict] = []
    for token in re.split(r"[:,\s]+", (text or "").strip()):
        tok = token.strip()
        if not tok or tok.upper() in ("HIGH", "MEDIUM", "LOW", "DEFAULT", "ALL", "@STRENGTH", "!ANULL", "!ENULL") or tok.startswith(("!", "-", "+", "@")):
            continue
        suite = parse_tls_cipher_suite(tok)
        if suite.get("parts") or suite.get("version"):
            out.append(suite)
    return out


def parse_group_list(text: str) -> list[dict]:
    """Parse TLS group names like X25519:P-256:X25519MLKEM768."""
    out: list[dict] = []
    for token in re.split(r"[:,\s]+", (text or "").strip()):
        tok = token.strip()
        if not tok:
            continue
        up = tok.upper()
        if "SECP256R1MLKEM768" in up or "P256MLKEM768" in up or "SECP256R1_KYBER768" in up:
            out.append({"name": "SecP256r1MLKEM768", "combiner": True,
                        "parts": ["ECDH", "ML-KEM-768"], "curve": "secg/secp256r1"})
        elif "X25519MLKEM768" in up or "MLKEM768X25519" in up or "X25519_KYBER768" in up:
            out.append({"name": "X25519MLKEM768", "combiner": True,
                        "parts": ["X25519", "ML-KEM-768"]})
        elif up in ("X25519", "CURVE25519"):
            out.append({"name": "X25519", "parts": ["X25519"]})
        elif up in ("P-256", "SECP256R1", "PRIME256V1"):
            out.append({"name": "P-256", "parts": ["ECDH"], "curve": "secg/secp256r1"})
        elif up in ("P-384", "SECP384R1"):
            out.append({"name": "P-384", "parts": ["ECDH"], "curve": "secg/secp384r1"})
        elif up in ("P-521", "SECP521R1"):
            out.append({"name": "P-521", "parts": ["ECDH"], "curve": "secg/secp521r1"})
        elif up in ("SECP256K1",):
            out.append({"name": "secp256k1", "parts": ["ECDH"], "curve": "secg/secp256k1"})
        elif up.startswith("FFDHE") or up.startswith("MODP"):
            out.append({"name": tok, "parts": ["DH"]})
        elif "MLKEM" in up or "KYBER" in up:
            size = "1024" if "1024" in up else ("768" if "768" in up else "512")
            out.append({"name": f"ML-KEM-{size}", "parts": [f"ML-KEM-{size}"]})
    return out


def parse_ssh_algorithms(text: str) -> list[tuple[str, str]]:
    """Return list of (kind, algorithm-name) from an SSH algorithm list string."""
    out: list[tuple[str, str]] = []
    for token in re.split(r"[,\s]+", (text or "").strip()):
        t = token.strip().lstrip("+-^")
        if not t:
            continue
        low = t.lower()
        if low.startswith("diffie-hellman-group"):
            out.append(("kex", "DH"))
            if low.endswith("sha1"):
                out.append(("kex", "SHA-1"))
            elif low.endswith("sha256"):
                out.append(("kex", "SHA-256"))
            elif low.endswith("sha512"):
                out.append(("kex", "SHA-512"))
        elif low.startswith("curve25519"):
            out.append(("kex", "X25519"))
        elif "mlkem" in low and "x25519" in low:
            size = "1024" if "mlkem1024" in low else ("512" if "mlkem512" in low else "768")
            out.append(("kex", "X25519"))
            out.append(("kex", f"ML-KEM-{size}"))
        elif "mlkem" in low or "sntrup761x25519" in low:
            size = "1024" if "mlkem1024" in low else ("512" if "mlkem512" in low else "768")
            out.append(("kex", "X25519"))
            out.append(("kex", f"ML-KEM-{size}"))
        elif low.startswith("ecdh-sha2-"):
            out.append(("kex", "ECDH"))
            curve = low.split("ecdh-sha2-")[-1]
            if curve in ("nistp256",):
                out.append(("kex", "P-256"))
            elif curve in ("nistp384",):
                out.append(("kex", "P-384"))
            elif curve in ("nistp521",):
                out.append(("kex", "P-521"))
        elif low.startswith(("3des-", "des-", "aes", "chacha20-poly1305", "arcfour", "twofish", "blowfish", "cast", "rijndael")):
            c = low.split("@")[0]
            if c in ("aes128-cbc", "aes128-ctr"):
                out.append(("cipher", "AES-128-CBC" if c.endswith("cbc") else "AES-128-CTR"))
            elif c in ("aes192-cbc", "aes192-ctr"):
                out.append(("cipher", "AES-192-CBC" if c.endswith("cbc") else "AES-192-CTR"))
            elif c in ("aes256-cbc", "aes256-ctr", "aes256-gcm"):
                out.append(("cipher", {"aes256-cbc": "AES-256-CBC", "aes256-ctr": "AES-256-CTR", "aes256-gcm": "AES-256-GCM"}[c]))
            elif c in ("aes128-gcm",):
                out.append(("cipher", "AES-128-GCM"))
            elif c.startswith("3des"):
                out.append(("cipher", "3DES"))
            elif c.startswith("chacha20-poly1305"):
                out.append(("cipher", "ChaCha20-Poly1305"))
            elif c.startswith("arcfour"):
                out.append(("cipher", "RC4"))
            elif c.startswith("des"):
                out.append(("cipher", "DES"))
        elif low.startswith("hmac-"):
            base = low.replace("-etm@openssh.com", "").replace("@openssh.com", "")
            if base == "hmac-md5" or base.startswith("hmac-md5-"):
                out.append(("mac", "HMAC-MD5"))
            elif base.startswith("hmac-sha1"):
                out.append(("mac", "HMAC-SHA-1"))
            elif base.startswith("hmac-sha2-256"):
                out.append(("mac", "HMAC-SHA-256"))
            elif base.startswith("hmac-sha2-512"):
                out.append(("mac", "HMAC-SHA-512"))
        elif low.startswith(("ssh-rsa", "rsa-sha2-", "ssh-dss", "ssh-ed25519", "ssh-ed448", "ecdsa-sha2-", "ssh-mldsa", "ssh-ml-dsa")):
            if low.startswith("ssh-mldsa") or low.startswith("ssh-ml-dsa"):
                mm = re.search(r"ml-?dsa-?(44|65|87)", low)
                if mm:
                    out.append(("hostkey", f"ML-DSA-{mm.group(1)}"))
                if "ed25519" in low:
                    out.append(("hostkey", "Ed25519"))
                elif "p384" in low or "nistp384" in low:
                    out.append(("hostkey", "ECDSA-SHA-384"))
                    out.append(("hostkey", "P-384"))
                elif "p256" in low or "nistp256" in low:
                    out.append(("hostkey", "ECDSA-SHA-256"))
                    out.append(("hostkey", "P-256"))
            elif low.startswith("ssh-rsa"):
                out.append(("hostkey", "RSA"))
            elif low.startswith("rsa-sha2-256"):
                out.append(("hostkey", "RSASSA-PKCS1-v1_5-SHA-256"))
            elif low.startswith("rsa-sha2-512"):
                out.append(("hostkey", "RSASSA-PKCS1-v1_5-SHA-512"))
            elif low.startswith("ssh-dss"):
                out.append(("hostkey", "DSA"))
            elif low.startswith("ssh-ed25519"):
                out.append(("hostkey", "Ed25519"))
            elif low.startswith("ssh-ed448"):
                out.append(("hostkey", "Ed448"))
            elif low.startswith("ecdsa-sha2-nistp256"):
                out.append(("hostkey", "ECDSA-SHA-256"))
                out.append(("hostkey", "P-256"))
            elif low.startswith("ecdsa-sha2-nistp384"):
                out.append(("hostkey", "ECDSA-SHA-384"))
                out.append(("hostkey", "P-384"))
            elif low.startswith("ecdsa-sha2-nistp521"):
                out.append(("hostkey", "ECDSA-SHA-512"))
                out.append(("hostkey", "P-521"))
    return out
