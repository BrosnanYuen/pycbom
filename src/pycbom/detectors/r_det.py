"""R source detector (openssl, digest, sodium, jose/jwt, bcrypt/argon2, TLS)."""

from __future__ import annotations

import re
from typing import Any

from ..crypto import registry
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, split_top_level

_LANG = "r"

_RULES = [
    ("py.r.import", "R crypto package import", "Library Import", "low", ["cdxgen:r"]),
    ("py.r.crypto", "R cryptographic primitive", "Cryptography", "info", []),
    ("py.r.openssl", "R openssl package primitive", "Cryptography", "info", []),
    ("py.r.digest", "R digest package primitive", "Hash Function", "info", []),
    ("py.r.sodium", "R sodium package primitive", "Cryptography", "info", []),
    ("py.r.jwt", "R JWT/JOSE usage", "Asymmetric Encryption", "info", []),
    ("py.r.password", "R password hashing", "Key Derivation Function", "info", []),
    ("py.r.tls.protocol", "R TLS protocol configuration", "Protocol", "info", []),
    ("py.r.tls.weak", "R weak TLS protocol configuration", "Protocol", "medium", []),
    ("py.r.tls.verify_bypass", "R TLS certificate verification disabled", "Configuration", "high", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev,
                  parity_refs=_parity, tags=("r",))

_CRYPTO_PKGS = {
    "openssl", "digest", "sodium", "bcrypt", "argon2", "scrypt", "jose", "jwt",
    "PKI", "x509", "gpg", "sigstore", "keyring", "secret", "vaultr",
}
_CRYPTO_PKGS_LOW = {p.lower(): p for p in _CRYPTO_PKGS}

_HASH_NAMES = {
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha": "SHA-1",
    "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
    "sha512224": "SHA-512/224", "sha512256": "SHA-512/256",
    "sha3224": "SHA3-224", "sha3256": "SHA3-256", "sha3384": "SHA3-384", "sha3512": "SHA3-512",
    "blake2b": "BLAKE2b-256", "blake2b256": "BLAKE2b-256", "blake2b512": "BLAKE2b-512",
    "blake2s": "BLAKE2s-256", "blake2s256": "BLAKE2s-256", "blake3": "BLAKE3",
    "ripemd160": "RIPEMD-160", "keccak": "SHA3-256", "sm3": "SM3",
}
_NON_CRYPTO_HASHES = {"crc32", "crc32c", "xxhash32", "xxhash64", "murmur32", "spookyhash",
                      "xxh3_64", "xxh3_128", "crc32c"}


def _r_parts(args: str) -> list[str]:
    return [p.strip() for p in split_top_level(args, ",") if p.strip()]


def _r_named(arg: str) -> tuple[str | None, str]:
    m = re.match(r"^([A-Za-z.][A-Za-z0-9._]*)\s*=\s*(.*)$", arg, re.S)
    if m:
        return m.group(1), m.group(2).strip()
    return None, arg.strip()


def _r_arg(parts: list[str], names: tuple[str, ...], consts: dict[str, str],
           position: int | None = None, default: str | None = None) -> str | None:
    for part in parts:
        name, value = _r_named(part)
        if name and name in names:
            v = arg_value(value, consts)
            return v if v is not None else value
    if position is not None and position < len(parts):
        name, value = _r_named(parts[position])
        v = arg_value(value, consts)
        return v if v is not None else value
    return default


def _r_digest(raw: str | None) -> str | None:
    if not raw:
        return None
    s = str(raw).strip().strip("'\"")
    c = re.sub(r"[^a-z0-9]+", "", s.lower())
    if c in _NON_CRYPTO_HASHES:
        return None
    if c in _HASH_NAMES:
        return _HASH_NAMES[c]
    m = re.match(r"^(sha3?|sha|blake2[bs]?|md5|md4|md2|ripemd160|blake3)(\d+)?$", c)
    if m:
        base, bits = m.groups()
        if base == "sha2" and bits in ("224", "256", "384", "512"):
            return f"SHA-{bits}"
        if base == "sha3" and bits in ("224", "256", "384", "512"):
            return f"SHA3-{bits}"
        if base == "sha" and bits in ("1", "224", "256", "384", "512"):
            return "SHA-1" if bits == "1" else f"SHA-{bits}"
        if base in ("blake2b", "blake2s") and bits in ("256", "384", "512"):
            if base == "blake2s" and bits != "256":
                return "BLAKE2s-256"
            return f"{base.capitalize()}-{bits}"
    return None


def _add(ctx: DetectionContext, src, pos: int, raw: str | None, rule: str = "py.r.crypto", **kw: Any) -> None:
    if not raw:
        return
    add_algo(ctx, src, pos, raw, rule, **kw)


def _handle_openssl(ctx: DetectionContext, src, fn: str, pos: int, args: str,
                    consts: dict[str, str], rule: str) -> None:
    lf = fn.lower()
    parts = _r_parts(args)
    if lf.startswith("aes_"):
        if "cbc" in lf:
            _add(ctx, src, pos, "AES-CBC", rule, functions=["encrypt", "decrypt"])
        elif "ctr" in lf:
            _add(ctx, src, pos, "AES-CTR", rule, functions=["encrypt", "decrypt"])
        elif "gcm" in lf:
            _add(ctx, src, pos, "AES-GCM", rule, functions=["encrypt", "decrypt"])
        elif lf in ("aes_keywrap", "aes_keyunwrap"):
            _add(ctx, src, pos, "AES-WRAP", rule, functions=["encrypt", "decrypt"])
        elif lf == "aes_keygen":
            length = _r_arg(parts, ("length", "size"), consts, 0, default="16")
            bits = None
            if length and str(length).isdigit():
                n = int(length)
                bits = n * 8 if n in (16, 24, 32) else (n if n in (128, 192, 256) else None)
            _add(ctx, src, pos, "AES", rule, key_size=bits, functions=["keygen"])
        elif lf in ("aes_encrypt", "aes_decrypt"):
            _add(ctx, src, pos, "AES", rule, functions=["encrypt", "decrypt"])
        return
    if lf in ("sha1", "sha224", "sha256", "sha384", "sha512", "md4", "md5", "ripemd160"):
        raw = {"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
               "sha384": "SHA-384", "sha512": "SHA-512", "md4": "MD4",
               "md5": "MD5", "ripemd160": "RIPEMD-160"}[lf]
        key_val = _r_arg(parts, ("key",), consts, 1)
        if key_val is not None and str(key_val).strip().upper() not in ("NULL", "NA", "FALSE"):
            _add(ctx, src, pos, f"HMAC-{raw}", rule, digest=raw, functions=["tag"])
        else:
            _add(ctx, src, pos, raw, rule, functions=["digest"])
        return
    if lf in ("sha2",):
        bits = _r_arg(parts, ("size", "bits"), consts, 1, default="256")
        m = re.search(r"(224|256|384|512)", str(bits or "256"))
        _add(ctx, src, pos, f"SHA-{m.group(1) if m else '256'}", rule, functions=["digest"])
        return
    if lf in ("sha3", "keccak"):
        bits = _r_arg(parts, ("size", "bits"), consts, 1, default="256")
        m = re.search(r"(224|256|384|512)", str(bits or "256"))
        _add(ctx, src, pos, f"SHA3-{m.group(1) if m else '256'}", rule, functions=["digest"])
        return
    if lf in ("blake2b", "blake2s"):
        bits = _r_arg(parts, ("size", "digest_size"), consts, 1)
        raw = "BLAKE2b-512" if lf == "blake2b" and str(bits or "") in ("64", "512") else (
            "BLAKE2b-256" if lf == "blake2b" else "BLAKE2s-256")
        _add(ctx, src, pos, raw, rule, functions=["digest"])
        return
    if lf in ("md_init", "hmac_init", "connectionhashes", "connectionhmac"):
        algo = _r_arg(parts, ("algo", "algorithm"), consts, 0)
        dig = _r_digest(algo)
        if lf == "hmac_init":
            add_algo(ctx, src, pos, f"HMAC-{dig}" if dig else "HMAC", rule, digest=dig, functions=["tag"])
        elif dig:
            add_algo(ctx, src, pos, dig, rule, functions=["digest"])
        return
    if lf in ("signature_create", "signature_verify", "hash_sign", "hash_verify", "rsa_sign"):
        hash_val = _r_arg(parts, ("hash",), consts, 1 if lf in ("signature_create", "signature_verify") else 0)
        m = re.search(r"\b(md5|sha1|sha224|sha256|sha384|sha512|sha3_?256|sha3_?512)\b", args, re.I)
        dig = _r_digest(hash_val) or _r_digest(m.group(1) if m else None) or "SHA-1"
        add_algo(ctx, src, pos, dig, rule, functions=["digest"])
        if lf == "rsa_sign":
            _add(ctx, src, pos, "RSA", rule, functions=["sign"])
        return
    if lf == "rsa_keygen":
        bits = _r_arg(parts, ("bits", "size"), consts, 0, default="2048")
        m = re.search(r"(\d{3,4})", str(bits or "2048"))
        _add(ctx, src, pos, "RSA", rule, key_size=int(m.group(1)) if m else 2048, functions=["keygen"])
        return
    if lf in ("rsa_encrypt", "rsa_decrypt"):
        oaep = _r_arg(parts, ("oaep",), consts, None, default="FALSE")
        if str(oaep).strip().upper() not in ("FALSE", "F", "NULL", "NA"):
            dig = _r_digest(str(oaep))
            if dig:
                meta = registry.canonicalize_algorithm("RSAES-OAEP")
                meta.update({"name": f"RSAES-OAEP-{dig}", "digest": dig, "padding": "oaep"})
                add_algo(ctx, src, pos, None, rule, meta=meta, functions=["encrypt", "decrypt"])
            else:
                _add(ctx, src, pos, "RSAES-OAEP", rule, padding="oaep", functions=["encrypt", "decrypt"])
        _add(ctx, src, pos, "RSA", rule, functions=["encrypt", "decrypt"])
        return
    if lf == "ec_keygen":
        curve = _r_arg(parts, ("curve",), consts, 0, default="P-256")
        _add(ctx, src, pos, "ECDSA", rule, curve=curve, functions=["keygen"])
        return
    if lf == "ec_dh":
        _add(ctx, src, pos, "ECDH", rule, functions=["keyderive"])
        return
    if lf in ("ed25519_keygen", "ed25519_sign", "ed25519_verify"):
        _add(ctx, src, pos, "Ed25519", rule,
             functions=["keygen"] if lf.endswith("keygen") else ["sign", "verify"])
        return
    if lf in ("x25519_keygen", "x25519_diffie_hellman"):
        _add(ctx, src, pos, "X25519", rule,
             functions=["keygen"] if lf.endswith("keygen") else ["keyderive"])
        return
    if lf == "mldsa_keygen":
        _add(ctx, src, pos, "ML-DSA-65", rule, functions=["keygen"])
        return
    if lf == "mlkem_keygen":
        _add(ctx, src, pos, "ML-KEM-768", rule, functions=["keygen"])
        return
    if lf == "dsa_keygen":
        _add(ctx, src, pos, "DSA", rule, functions=["keygen"])
        return
    if lf == "bcrypt_pbkdf":
        _add(ctx, src, pos, "bcrypt", rule, functions=["keyderive"])
        return


def _handle_digest(ctx: DetectionContext, src, fn: str, pos: int, args: str,
                   consts: dict[str, str], rule: str) -> None:
    lf = fn.lower()
    parts = _r_parts(args)
    if lf == "digest":
        algo = _r_arg(parts, ("algo", "algorithm"), consts, 1)
        if algo is None:
            # digest::digest default is md5
            dig = "MD5"
        else:
            m = re.search(r"['\"]?([A-Za-z0-9_-]+)['\"]?", str(algo))
            dig = _r_digest(m.group(1) if m else str(algo))
        if dig:
            add_algo(ctx, src, pos, dig, rule, functions=["digest"])
        return
    if lf == "hmac":
        algo = _r_arg(parts, ("algo", "algorithm"), consts, 2, default="md5")
        dig = _r_digest(algo) or "MD5"
        add_algo(ctx, src, pos, f"HMAC-{dig}", rule, digest=dig, functions=["tag"])
        return
    if lf in ("sha1", "sha1_digest", "sha1_attr_digest"):
        add_algo(ctx, src, pos, "SHA-1", rule, functions=["digest"])
        return
    if lf == "aes":
        mode = _r_arg(parts, ("mode",), consts, 1, default="ECB")
        mm = re.search(r"['\"]?(ECB|CBC|CFB|CTR|GCM)['\"]?", str(mode or "ECB"), re.I)
        raw = f"AES-{mm.group(1).upper() if mm else 'ECB'}"
        add_algo(ctx, src, pos, raw, rule, functions=["encrypt", "decrypt"])
        return


def _handle_sodium(ctx: DetectionContext, src, fn: str, pos: int, args: str,
                   consts: dict[str, str], rule: str) -> None:
    lf = fn.lower()
    parts = _r_parts(args)
    if lf in ("data_encrypt", "data_decrypt", "data_tag", "data_verify",
              "auth_encrypt", "auth_decrypt"):
        add_algo(ctx, src, pos, "XSalsa20-Poly1305", rule, functions=["encrypt", "decrypt"])
        return
    if lf in ("simple_encrypt", "simple_decrypt", "box"):
        add_algo(ctx, src, pos, "X25519", rule, functions=["keyderive"])
        add_algo(ctx, src, pos, "XSalsa20-Poly1305", rule, functions=["encrypt", "decrypt"])
        return
    if lf in ("sig_keygen", "sig_pubkey", "sig_sign", "sig_verify", "sign"):
        add_algo(ctx, src, pos, "Ed25519", rule,
                 functions=["keygen"] if "keygen" in lf else ["sign", "verify"])
        return
    if lf in ("keygen", "pubkey", "diffie_hellman"):
        add_algo(ctx, src, pos, "X25519", rule,
                 functions=["keygen"] if lf == "keygen" else ["keyderive"])
        return
    if lf in ("chacha20", "xchacha20", "salsa20", "xsalsa20"):
        raw = {"chacha20": "ChaCha20", "xchacha20": "XChaCha20",
               "salsa20": "Salsa20", "xsalsa20": "XSalsa20"}[lf]
        add_algo(ctx, src, pos, raw, rule, functions=["encrypt", "decrypt"])
        return
    if lf == "sha256":
        add_algo(ctx, src, pos, "SHA-256", rule, functions=["digest"])
        if re.search(r"\bkey\s*=\s*[^,)]+", args) and not re.search(r"\bkey\s*=\s*NULL\b", args):
            add_algo(ctx, src, pos, "HMAC-SHA-256", rule, digest="SHA-256", functions=["tag"])
        return
    if lf == "sha512":
        add_algo(ctx, src, pos, "SHA-512", rule, functions=["digest"])
        if re.search(r"\bkey\s*=\s*[^,)]+", args) and not re.search(r"\bkey\s*=\s*NULL\b", args):
            add_algo(ctx, src, pos, "HMAC-SHA-512", rule, digest="SHA-512", functions=["tag"])
        return
    if lf in ("hash", "generichash"):
        size = _r_arg(parts, ("size",), consts, 2, default="32")
        raw = "BLAKE2b-512" if str(size).strip() in ("64", "512") else "BLAKE2b-256"
        add_algo(ctx, src, pos, raw, rule, functions=["digest"])
        return
    if lf == "shorthash":
        add_algo(ctx, src, pos, "SipHash", rule, functions=["tag"])
        return
    if lf == "scrypt" or lf in ("password_store", "password_verify"):
        add_algo(ctx, src, pos, "scrypt", rule, functions=["keyderive"])
        return
    if lf == "argon2":
        add_algo(ctx, src, pos, "Argon2id", rule, functions=["keyderive"])
        return


def _handle_jose(ctx: DetectionContext, src, fn: str, pos: int, args: str,
                 consts: dict[str, str], rule: str) -> None:
    lf = fn.lower()
    parts = _r_parts(args)
    if lf in ("jwt_encode_hmac", "jwt_decode_hmac"):
        size = _r_arg(parts, ("size",), consts, 2, default="256")
        m = re.search(r"(256|384|512)", str(size or "256"))
        bits = m.group(1) if m else "256"
        add_algo(ctx, src, pos, f"HMAC-SHA-{bits}", rule, functions=["tag"])
        return
    if lf in ("jwe_encrypt", "jwt_encrypt"):
        enc = _r_arg(parts, ("enc",), consts, 3, default="A256GCM")
        alg = _r_arg(parts, ("alg",), consts, 2)
        for label in (enc, alg):
            if not label:
                continue
            for meta in registry.expand_jose_label(str(label).strip().strip("'\"")):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, pos, None, rule, meta=meta,
                             functions=["encrypt", "decrypt"] if label is enc else ["keyderive"])
        return
    if lf in ("jwt_sign", "jwt_verify", "jwt_create", "jwt_decode", "jwt_encode", "jwt_decode_sig",
              "jwt_encode_sig"):
        alg = _r_arg(parts, ("alg", "algorithm"), consts, 2 if lf in ("jwt_sign", "jwt_verify") else None)
        if alg:
            for meta in registry.expand_jose_label(str(alg).strip().strip("'\"")):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, pos, None, rule, meta=meta,
                             functions=["sign", "verify"] if "decode" not in lf else ["verify"])
        return


def _handle_password(ctx: DetectionContext, src, fn: str, pos: int, args: str,
                     consts: dict[str, str], rule: str) -> None:
    lf = fn.lower()
    if lf in ("hashpw", "checkpw", "gensalt", "hash", "verify", "argon2"):
        pass


def _dispatch(ctx: DetectionContext, src, pkg: str | None, fn: str, pos: int, args: str,
              consts: dict[str, str], *, rule: str) -> None:
    lf = fn.lower()
    p = (pkg or "").lower()
    if p == "openssl" or (pkg is None and (
            lf.startswith("aes_") or lf in {
                "sha1", "sha224", "sha256", "sha384", "sha512", "md4", "md5", "ripemd160",
                "sha2", "sha3", "keccak", "blake2b", "blake2s", "md_init", "hmac_init",
                "connectionhashes", "connectionhmac", "signature_create", "signature_verify",
                "hash_sign", "hash_verify", "rsa_keygen", "rsa_encrypt", "rsa_decrypt",
                "rsa_sign", "ec_keygen", "ec_dh", "ed25519_keygen", "ed25519_sign",
                "ed25519_verify", "x25519_keygen", "x25519_diffie_hellman", "mldsa_keygen",
                "mlkem_keygen", "dsa_keygen", "bcrypt_pbkdf"})):
        _handle_openssl(ctx, src, fn, pos, args, consts, rule)
        return
    if p == "digest" or (pkg is None and lf in {"digest", "hmac", "sha1", "sha1_digest", "sha1_attr_digest", "aes"}):
        _handle_digest(ctx, src, fn, pos, args, consts, rule)
        return
    if p == "sodium" or (pkg is None and lf in {
            "data_encrypt", "data_decrypt", "data_tag", "data_verify", "auth_encrypt", "auth_decrypt",
            "simple_encrypt", "simple_decrypt", "sig_keygen", "sig_pubkey", "sig_sign", "sig_verify",
            "diffie_hellman", "chacha20", "xchacha20", "salsa20", "xsalsa20", "password_store",
            "password_verify"}):
        _handle_sodium(ctx, src, fn, pos, args, consts, rule)
        return
    if p in ("jose", "jwt") or (pkg is None and lf in {
            "jwt_encode_hmac", "jwt_decode_hmac", "jwe_encrypt", "jwt_encrypt", "jwt_decrypt",
            "jwt_sign", "jwt_verify", "jwt_create", "jwt_decode", "jwt_encode",
            "jwt_encode_sig", "jwt_decode_sig"}):
        _handle_jose(ctx, src, fn, pos, args, consts, rule if p != "jwt" else "py.r.jwt")
        return
    if p == "bcrypt" or (pkg is None and lf in {"hashpw", "gensalt", "checkpw"} and "bcrypt" in src.text.lower()):
        if lf in ("hashpw", "gensalt", "checkpw"):
            add_algo(ctx, src, pos, "bcrypt", "py.r.password", functions=["keyderive"])
        return
    if p == "argon2" or (pkg is None and lf in {"argon2"} and "argon2" in src.text.lower()):
        if lf in ("hash", "verify", "argon2"):
            add_algo(ctx, src, pos, "Argon2id", "py.r.password", functions=["keyderive"])
        return
    if p == "scrypt" or (pkg is None and lf == "scrypt" and "scrypt" in src.text.lower()):
        add_algo(ctx, src, pos, "scrypt", "py.r.password", functions=["keyderive"])
        return


def _detect_r_tls(ctx: DetectionContext, src, consts: dict[str, str]) -> None:
    masked = src.masked
    text = src.text
    # ssl_verifypeer / ssl.verifypeer / ssl_verifyhost disabled
    _verify_lines: set[int] = set()
    for m in re.finditer(
        r"\b(?:ssl_verifypeer|ssl\.verifypeer|ssl_verifyhost|ssl\.verifyhost)\s*=\s*(?:FALSE|F|0L?|false)\b",
        masked, re.I,
    ):
        _ls = masked.rfind("\n", 0, m.start()) + 1
        _ln = masked.count("\n", 0, _ls) + 1
        if _ln in _verify_lines:
            continue
        _verify_lines.add(_ln)
        ctx.add_finding(
            rule_id="py.r.tls.verify_bypass", title="R TLS verification disabled",
            message="TLS certificate/hostname verification disabled in R HTTP options",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="config-directive", location=make_location(src, m.start()),
            remediation="Do not disable ssl_verifypeer/ssl_verifyhost.",
        )
    # CURLOPT_SSLVERSION_* constants
    _curl_ver = {
        "CURL_SSLVERSION_SSLv2": None, "CURL_SSLVERSION_SSLv3": None,
        "CURL_SSLVERSION_TLSv1": "1.0", "CURL_SSLVERSION_TLSv1_0": "1.0",
        "CURL_SSLVERSION_TLSv1_1": "1.1", "CURL_SSLVERSION_TLSv1_2": "1.2",
        "CURL_SSLVERSION_TLSv1_3": "1.3",
    }
    for m in re.finditer(r"\b(CURL_SSLVERSION_(?:SSLv2|SSLv3|TLSv1(?:_[0-3])?))\b", masked):
        tag = m.group(1)
        _ls = masked.rfind("\n", 0, m.start()) + 1
        _le = masked.find("\n", m.start())
        _line = masked[_ls:_le if _le != -1 else len(masked)]
        # Constant definitions in package sources (CURL_SSLVERSION_TLSv1 <- 1L) are not configs.
        if re.match(rf"\s*{re.escape(tag)}\s*(?:<-|=)", _line):
            continue
        ver = _curl_ver.get(tag)
        weak = ver in ("1.0", "1.1") or tag in ("CURL_SSLVERSION_SSLv2", "CURL_SSLVERSION_SSLv3")
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol=tag),
            rule_id="py.r.tls.weak" if weak else "py.r.tls.protocol",
            message=f"R curl SSL version {tag}", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )
    # sslversion = "TLSv1.2" / "TLSv1" / "SSLv3" / "TLSv1_2"
    for m in re.finditer(r"\bsslversion\s*=\s*([^,)\n]+)", masked):
        raw = m.group(1).strip()
        # masked string contents are blanked; recover literal value around this position if quoted
        val = None
        lit_m = re.search(r"(['\"])([^'\"]+)\1", text[m.start():m.start() + 120])
        if lit_m:
            val = lit_m.group(2)
        else:
            cm = re.fullmatch(r"(CURL_SSLVERSION_[A-Za-z0-9_]+)", raw)
            if cm:
                val = cm.group(1)
            elif raw in ("TRUE", "FALSE", "NULL"):
                val = raw
        if not val:
            continue
        low = val.lower()
        if low.startswith("curl_sslversion_"):
            ver = _curl_ver.get(val)
            weak = ver in ("1.0", "1.1") or val in ("CURL_SSLVERSION_SSLv2", "CURL_SSLVERSION_SSLv3")
        elif low.startswith(("sslv", "tlsv", "tls")):
            norm = low.replace("tlsv", "tls").replace("sslv", "ssl")
            num = norm.replace("tls", "").replace("ssl", "").replace("_", ".").strip(".")
            if num in ("1", "1.0"):
                ver, weak = "1.0", True
            elif num in ("1.1", "11"):
                ver, weak = "1.1", True
            elif num in ("1.2", "12"):
                ver, weak = "1.2", False
            elif num in ("1.3", "13"):
                ver, weak = "1.3", False
            elif low.startswith("ssl"):
                ver, weak = None, True
            else:
                continue
        else:
            continue
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol="sslversion"),
            rule_id="py.r.tls.weak" if weak else "py.r.tls.protocol",
            message=f"R sslversion = {val!r}", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )


def detect_r(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)
    seen_imports: set[str] = set()

    def add_import(pkg: str, pos: int) -> None:
        key = pkg.lower()
        if key not in seen_imports and key in _CRYPTO_PKGS_LOW:
            seen_imports.add(key)
            ctx.add_finding(
                rule_id="py.r.import", message=f"R crypto package import {pkg}",
                category="Library Import", severity="low", confidence="high",
                evidence_kind="import", location=make_location(src, pos, symbol=pkg),
            )

    # library()/require()/requireNamespace() imports
    for m in re.finditer(r"\b(?:library|require|requireNamespace)\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        pm = re.match(r"\s*(?:package\s*=\s*)?['\"]?([A-Za-z][A-Za-z0-9._]*)", args)
        if pm:
            pkg = pm.group(1)
            if pkg.lower() in _CRYPTO_PKGS_LOW:
                add_import(pkg, m.start())

    # Namespaced pkg::fun(...) calls
    for m in re.finditer(r"\b([A-Za-z][A-Za-z0-9.]*)\s*:::?\s*([A-Za-z][A-Za-z0-9._]*)\s*\(", masked):
        pkg, fn = m.group(1), m.group(2)
        if pkg.lower() not in _CRYPTO_PKGS_LOW:
            continue
        add_import(pkg, m.start())
        args, _, _ = call_args(src, m.end() - 1)
        rule = {
            "openssl": "py.r.openssl", "digest": "py.r.digest", "sodium": "py.r.sodium",
            "jose": "py.r.jwt", "jwt": "py.r.jwt", "bcrypt": "py.r.password",
            "argon2": "py.r.password", "scrypt": "py.r.password",
        }.get(pkg.lower(), "py.r.crypto")
        _dispatch(ctx, src, pkg, fn, m.start(), args, consts, rule=rule)

    # Direct unnamespaced calls (skip pkg::fun since negative lookbehind excludes ':').
    _direct_fns = [
        "aes_cbc_encrypt", "aes_cbc_decrypt", "aes_ctr_encrypt", "aes_ctr_decrypt",
        "aes_gcm_encrypt", "aes_gcm_decrypt", "aes_keygen", "aes_keywrap", "aes_keyunwrap",
        "sha1", "sha224", "sha256", "sha384", "sha512", "md5", "md4", "ripemd160",
        "blake2b", "blake2s", "sha2", "sha3", "keccak",
        "rsa_keygen", "rsa_encrypt", "rsa_decrypt", "rsa_sign", "ec_keygen", "ec_dh",
        "ed25519_keygen", "ed25519_sign", "ed25519_verify", "x25519_keygen",
        "x25519_diffie_hellman", "mldsa_keygen", "mlkem_keygen", "dsa_keygen",
        "signature_create", "signature_verify", "hash_sign", "hash_verify", "bcrypt_pbkdf",
        "md_init", "hmac_init", "connectionhashes", "connectionhmac",
        "digest", "hmac", "AES",
        "sha1_digest", "sha1_attr_digest",
        "data_encrypt", "data_decrypt", "data_tag", "data_verify", "auth_encrypt", "auth_decrypt",
        "simple_encrypt", "simple_decrypt", "sig_keygen", "sig_pubkey", "sig_sign", "sig_verify",
        "diffie_hellman", "chacha20", "xchacha20", "salsa20", "xsalsa20",
        "password_store", "password_verify", "shorthash", "argon2", "scrypt", "hash",
        "keygen", "pubkey",
        "jwt_encode_hmac", "jwt_decode_hmac", "jwe_encrypt", "jwt_encrypt", "jwt_decrypt",
        "jwt_sign", "jwt_verify", "jwt_create", "jwt_decode", "jwt_encode",
        "jwt_encode_sig", "jwt_decode_sig",
    ]
    for fn in _direct_fns:
        pat = rf"(?<![:A-Za-z0-9_.]){re.escape(fn)}\s*\("
        for m in re.finditer(pat, masked):
            pkg = None
            lf = fn.lower()
            if lf in ("digest", "hmac", "AES") and "digest" not in src.path.lower() and "digest" not in seen_imports:
                continue
            if lf in ("hash", "keygen", "pubkey", "shorthash") and "sodium" not in seen_imports and "sodium" not in src.path.lower():
                continue
            args, _, _ = call_args(src, m.end() - 1)
            pkg = "sodium" if lf in ("hash", "keygen", "pubkey", "shorthash", "diffie_hellman",
                                     "data_encrypt", "data_decrypt", "data_tag", "data_verify",
                                     "auth_encrypt", "auth_decrypt", "simple_encrypt", "simple_decrypt",
                                     "sig_keygen", "sig_pubkey", "sig_sign", "sig_verify",
                                     "chacha20", "xchacha20", "salsa20", "xsalsa20",
                                     "password_store", "password_verify") and (
                "sodium" in seen_imports or "sodium" in src.path.lower()) else None
            _dispatch(ctx, src, pkg, fn, m.start(), args, consts, rule="py.r.crypto")

    # Function definitions in R crypto library source files
    _def_algs = {
        "shorthash": "SipHash",
        "data_tag": "XSalsa20-Poly1305", "data_verify": "XSalsa20-Poly1305",
        "diffie_hellman": "X25519", "password_store": "scrypt", "password_verify": "scrypt",
        "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512", "md5": "MD5",
        "sha2": "SHA-256", "sha3": "SHA3-256", "blake2b": "BLAKE2b-256", "blake2s": "BLAKE2s-256",
        "aes_cbc_encrypt": "AES-CBC", "aes_cbc_decrypt": "AES-CBC",
        "aes_ctr_encrypt": "AES-CTR", "aes_ctr_decrypt": "AES-CTR",
        "aes_gcm_encrypt": "AES-GCM", "aes_gcm_decrypt": "AES-GCM",
        "rsa_keygen": "RSA", "rsa_encrypt": "RSA", "rsa_decrypt": "RSA",
        "ec_keygen": "ECDSA", "ec_dh": "ECDH", "ed25519_keygen": "Ed25519",
        "ed25519_sign": "Ed25519", "ed25519_verify": "Ed25519",
        "x25519_keygen": "X25519", "x25519_diffie_hellman": "X25519",
        "mldsa_keygen": "ML-DSA-65", "mlkem_keygen": "ML-KEM-768", "dsa_keygen": "DSA",
        "sig_sign": "Ed25519", "sig_verify": "Ed25519", "sig_keygen": "Ed25519",
        "data_encrypt": "XSalsa20-Poly1305", "data_decrypt": "XSalsa20-Poly1305",
        "auth_encrypt": "XSalsa20-Poly1305", "auth_decrypt": "XSalsa20-Poly1305",
        "simple_encrypt": "X25519", "simple_decrypt": "X25519",
        "chacha20": "ChaCha20", "xchacha20": "XChaCha20", "salsa20": "Salsa20", "xsalsa20": "XSalsa20",
        "jwt_encode_hmac": "HMAC-SHA-256", "jwt_decode_hmac": "HMAC-SHA-256",
        "jwe_encrypt": "AES-256-GCM", "jwt_encrypt": "AES-256-GCM",
        "password_store": "scrypt", "password_verify": "scrypt",
        "argon2": "Argon2id", "scrypt": "scrypt",
    }
    for m in re.finditer(r"(?m)^[ \t]*([A-Za-z_.][\w.]*)[ \t]*(?:<-|=)[ \t]*function\b", masked):
        fn = m.group(1)
        lf = fn.lower()
        raw = _def_algs.get(lf)
        if raw is None and lf in ("hash", "keygen", "pubkey") and "sodium" in src.path.lower():
            raw = {"hash": "BLAKE2b-256", "keygen": "X25519", "pubkey": "X25519"}[lf]
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.r.crypto")

    _detect_r_tls(ctx, src, consts)
