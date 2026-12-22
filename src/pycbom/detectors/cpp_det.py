"""C/C++ source detector (OpenSSL, mbedTLS, libsodium, Crypto++, Botan, wolfSSL)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..crypto.tls import parse_group_list, parse_openssl_cipher_list, has_weak_token, parse_tls_cipher_suite, parse_ssh_algorithms
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, call_args, find_int

_LANGS = ("c", "cpp")

_RULES = [
    ("py.c.openssl.digest", "OpenSSL digest", "Hash Function", "info", ["qdarpan:openssl.evp", "sonar:cpp.openssl"]),
    ("py.c.openssl.cipher", "OpenSSL cipher", "Symmetric Encryption", "info", ["qdarpan:openssl.evp"]),
    ("py.c.openssl.mac", "OpenSSL MAC", "Message Authentication Code", "info", ["qdarpan:openssl.evp"]),
    ("py.c.openssl.kdf", "OpenSSL KDF", "Key Derivation Function", "info", ["qdarpan:openssl.evp"]),
    ("py.c.openssl.pkey", "OpenSSL public key operation", "Asymmetric Encryption", "info", ["qdarpan:openssl.evp"]),
    ("py.c.openssl.tls", "OpenSSL TLS configuration", "Protocol", "info", ["qdarpan:openssl.ssl"]),
    ("py.c.openssl.tls.weak", "OpenSSL weak TLS configuration", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.c.openssl.verify_bypass", "OpenSSL verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.c.mbedtls", "mbedTLS API", "Cryptography", "info", ["qdarpan:mbedtls"]),
    ("py.c.libsodium", "libsodium API", "Cryptography", "info", ["qdarpan:libsodium"]),
    ("py.c.cryptopp", "Crypto++ API", "Cryptography", "info", []),
    ("py.c.botan", "Botan API", "Cryptography", "info", []),
    ("py.c.wolfssl", "wolfSSL API", "Cryptography", "info", []),
    ("py.c.weak.random", "C/C++ non-cryptographic randomness", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.c.import", "C/C++ crypto header import", "Library Import", "low", ["cryptoscan:LIB-OPENSSL-001"]),
    ("py.c.algorithm", "C/C++ algorithm implementation or literal", "Cryptography", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language="cpp", category=_cat, severity=_sev, parity_refs=_parity, tags=("c", "cpp"))

_EVP_DIGESTS = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "shake128": "SHAKE128",
    "shake256": "SHAKE256", "blake2b512": "BLAKE2b-512", "blake2s256": "BLAKE2s-256",
    "sm3": "SM3",
}
_EVP_CIPHERS = {
    "des_ede3_cbc": "3DES-CBC", "des_ede3_ecb": "3DES-ECB", "des_ede3_cfb64": "3DES-CFB",
    "des_ede3_ofb": "3DES-OFB", "des_ede_cbc": "3DES-CBC", "des_cbc": "DES-CBC",
    "des_ecb": "DES-ECB", "des_cfb64": "DES-CFB", "des_ofb": "DES-OFB",
    "rc4": "RC4", "rc4_40": "RC4", "rc2_cbc": "RC2-CBC", "rc2_ecb": "RC2-ECB",
    "chacha20": "ChaCha20", "chacha20_poly1305": "ChaCha20-Poly1305",
    "bf_cbc": "Blowfish-CBC", "bf_ecb": "Blowfish-ECB", "bf_cfb64": "Blowfish-CFB",
    "camellia_128_cbc": "Camellia-128-CBC", "camellia_256_cbc": "Camellia-256-CBC",
    "camellia_128_ecb": "Camellia-128-ECB", "camellia_256_ecb": "Camellia-256-ECB",
    "aria_128_cbc": "ARIA-128-CBC", "aria_256_cbc": "ARIA-256-CBC",
    "aria_128_gcm": "ARIA-128-GCM", "aria_256_gcm": "ARIA-256-GCM",
    "sm4_cbc": "SM4-CBC", "sm4_ecb": "SM4-ECB", "sm4_ctr": "SM4-CTR", "sm4_gcm": "SM4-GCM",
    "aes_128_ecb": "AES-128-ECB", "aes_128_cbc": "AES-128-CBC", "aes_128_cfb128": "AES-128-CFB",
    "aes_128_ofb": "AES-128-OFB", "aes_128_ctr": "AES-128-CTR", "aes_128_gcm": "AES-128-GCM",
    "aes_128_ccm": "AES-128-CCM", "aes_128_xts": "AES-128-XTS", "aes_128_wrap": "AES-128-WRAP",
    "aes_128_ocb": "AES-128-OCB",
    "aes_192_ecb": "AES-192-ECB", "aes_192_cbc": "AES-192-CBC", "aes_192_cfb128": "AES-192-CFB",
    "aes_192_ofb": "AES-192-OFB", "aes_192_ctr": "AES-192-CTR", "aes_192_gcm": "AES-192-GCM",
    "aes_192_ccm": "AES-192-CCM", "aes_192_xts": "AES-192-XTS", "aes_192_wrap": "AES-192-WRAP",
    "aes_256_ecb": "AES-256-ECB", "aes_256_cbc": "AES-256-CBC", "aes_256_cfb128": "AES-256-CFB",
    "aes_256_ofb": "AES-256-OFB", "aes_256_ctr": "AES-256-CTR", "aes_256_gcm": "AES-256-GCM",
    "aes_256_ccm": "AES-256-CCM", "aes_256_xts": "AES-256-XTS", "aes_256_wrap": "AES-256-WRAP",
    "aes_256_ocb": "AES-256-OCB",
}
_NID_CURVES = {
    "NID_X9_62_prime256v1": "P-256", "NID_secp256r1": "P-256", "NID_secp384r1": "P-384",
    "NID_secp521r1": "P-521", "NID_secp256k1": "secp256k1", "NID_secp224r1": "P-224",
    "NID_sm2": "SM2",
}
_NID_DIGESTS = {
    "NID_md5": "MD5", "NID_sha1": "SHA-1", "NID_sha224": "SHA-224", "NID_sha256": "SHA-256",
    "NID_sha384": "SHA-384", "NID_sha512": "SHA-512", "NID_sha3_256": "SHA3-256",
    "NID_sha3_512": "SHA3-512",
}
_EVP_PKEY_TYPES = {
    "EVP_PKEY_RSA": "RSA", "EVP_PKEY_RSA_PSS": "RSASSA-PSS", "EVP_PKEY_EC": "ECDSA",
    "EVP_PKEY_ED25519": "Ed25519", "EVP_PKEY_ED448": "Ed448", "EVP_PKEY_X25519": "X25519",
    "EVP_PKEY_X448": "X448", "EVP_PKEY_ML_KEM_512": "ML-KEM-512", "EVP_PKEY_ML_KEM_768": "ML-KEM-768",
    "EVP_PKEY_ML_KEM_1024": "ML-KEM-1024", "EVP_PKEY_ML_DSA_44": "ML-DSA-44",
    "EVP_PKEY_ML_DSA_65": "ML-DSA-65", "EVP_PKEY_ML_DSA_87": "ML-DSA-87",
    "EVP_PKEY_SLH_DSA_SHA2_128S": "SLH-DSA-SHA2-128s", "EVP_PKEY_SLH_DSA_SHA2_256S": "SLH-DSA-SHA2-256s",
    "EVP_PKEY_DH": "DH", "EVP_PKEY_DHX": "DH", "EVP_PKEY_DSA": "DSA",
}


def _valid_alg_literal(v: str | None) -> bool:
    if not v:
        return False
    v = v.strip()
    if not v or len(v) > 64 or any(ch.isspace() for ch in v):
        return False
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+/()\-]*$", v):
        return False
    meta = registry.canonicalize_algorithm(v)
    if meta.get("oid") or meta.get("family") or meta.get("primitive"):
        return True
    if meta.get("name") and meta.get("name") != "unknown" and meta.get("name").lower() != v.lower():
        return True
    return bool(re.match(r"^(?:sha|md\d|blake|shake|aes|des|rc\d|chacha|poly|hmac|cmac|gmac|kmac|aria|camellia|sm\d|seed|bf)", v, re.I))


def _digest_near_text(text: str) -> str | None:
    for pat, name in (("EVP_sha512", "SHA-512"), ("EVP_sha384", "SHA-384"), ("EVP_sha256", "SHA-256"),
                      ("EVP_sha1", "SHA-1"), ("EVP_md5", "MD5"), ("EVP_sha3_256", "SHA3-256")):
        if pat in text:
            return name
    return None


def detect_cpp(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text

    # --- OpenSSL EVP digests ---------------------------------------------------
    for m in re.finditer(r"\bEVP_([a-z0-9_]+)\s*\(", masked):
        tok = m.group(1)
        if tok in _EVP_DIGESTS:
            add_algo(ctx, src, m.start(), _EVP_DIGESTS[tok], "py.c.openssl.digest", functions=["digest"])
        elif tok in _EVP_CIPHERS:
            add_algo(ctx, src, m.start(), _EVP_CIPHERS[tok], "py.c.openssl.cipher", functions=["encrypt", "decrypt"])
    # EVP_* function-pointer names (e.g. OpenSSL cipher tables: EVP_aes_128_ctr)
    _seen_evp_tokens: set[str] = set()
    for m in re.finditer(r"\bEVP_([a-z0-9_]+)\b", masked):
        tok = m.group(1)
        if tok in _seen_evp_tokens:
            continue
        if tok in _EVP_DIGESTS:
            _seen_evp_tokens.add(tok)
            add_algo(ctx, src, m.start(), _EVP_DIGESTS[tok], "py.c.openssl.digest", functions=["digest"])
        elif tok in _EVP_CIPHERS:
            _seen_evp_tokens.add(tok)
            add_algo(ctx, src, m.start(), _EVP_CIPHERS[tok], "py.c.openssl.cipher", functions=["encrypt", "decrypt"])

    for m in re.finditer(r"\bEVP_(?:MD_fetch|get_digestbyname)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            if _valid_alg_literal(lit.value):
                add_algo(ctx, src, m.start(), lit.value, "py.c.openssl.digest", functions=["digest"])
            break
    for m in re.finditer(r"\bEVP_(?:CIPHER_fetch|get_cipherbyname)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            if _valid_alg_literal(lit.value):
                add_algo(ctx, src, m.start(), lit.value, "py.c.openssl.cipher", functions=["encrypt", "decrypt"])
            break
    # EVP_Q_digest(ctx, "SHA256", ...)
    for m in re.finditer(r"\bEVP_Q_digest\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            if _valid_alg_literal(lit.value):
                add_algo(ctx, src, m.start(), lit.value, "py.c.openssl.digest")
            break
    # legacy digest init
    for m in re.finditer(r"\b(MD5|MD4|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_224|SHA512_256)_(?:Init|Update|Final)\s*\(", masked):
        name = m.group(1).replace("_", "/", 1) if m.group(1).startswith("SHA512_") else m.group(1)
        name = {"MD5": "MD5", "MD4": "MD4", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
                "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA512/224": "SHA-512/224", "SHA512/256": "SHA-512/256"}.get(name, name)
        add_algo(ctx, src, m.start(), name, "py.c.openssl.digest", functions=["digest"])
    for m in re.finditer(r"\bAES_(set_encrypt_key|set_decrypt_key|encrypt|decrypt|cbc_encrypt|ecb_encrypt|gcm_encrypt|gcm_decrypt|cfb128_encrypt|ctr128_encrypt|ofb128_encrypt)\s*\(", masked):
        add_algo(ctx, src, m.start(), "AES", "py.c.openssl.cipher", functions=["encrypt", "decrypt"])
    # legacy DES / RC4
    for m in re.finditer(r"\b(?:DES_ecb_encrypt|DES_ncbc_encrypt|DES_cfb64_encrypt|DES_set_key|DES_ede3_cbc_encrypt)\s*\(", masked):
        add_algo(ctx, src, m.start(), "3DES" if "ede3" in m.group(0) else "DES", "py.c.openssl.cipher")
    for m in re.finditer(r"\bRC4\s*\(", masked):
        add_algo(ctx, src, m.start(), "RC4", "py.c.openssl.cipher")

    # MACs
    for m in re.finditer(r"\bHMAC\s*\(|\bHMAC_Init_ex\s*\(", masked):
        win = text[m.start():m.start() + 400]
        dig = _digest_near_text(win)
        add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.c.openssl.mac", digest=dig, functions=["tag"])
    for m in re.finditer(r"\bEVP_MAC_fetch\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            v = lit.value
            if "hmac" in v.lower():
                add_algo(ctx, src, m.start(), "HMAC", "py.c.openssl.mac")
            elif "cmac" in v.lower():
                add_algo(ctx, src, m.start(), "CMAC", "py.c.openssl.mac")
            elif "gmac" in v.lower():
                add_algo(ctx, src, m.start(), "GMAC", "py.c.openssl.mac")
            elif "poly1305" in v.lower():
                add_algo(ctx, src, m.start(), "Poly1305", "py.c.openssl.mac")
            elif "kmac" in v.lower():
                add_algo(ctx, src, m.start(), "KMAC", "py.c.openssl.mac")
            break

    # KDFs
    for m in re.finditer(r"\bPKCS5_PBKDF2_HMAC(?:_SHA1)?\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        dig = _digest_near_text(args) or ("SHA-1" if "SHA1" in m.group(0) else None)
        add_algo(ctx, src, m.start(), "PBKDF2", "py.c.openssl.kdf", digest=dig, functions=["keyderive"])
    for m in re.finditer(r"\bEVP_PKEY_CTX_new_id\s*\(\s*(EVP_PKEY_[A-Z0-9_]+)\s*,", masked):
        token = m.group(1)
        raw = _EVP_PKEY_TYPES.get(token)
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.c.openssl.pkey",
                     functions=["keygen"] if raw in ("RSA", "DSA", "DH", "ECDSA") or raw.startswith(("ML-", "SLH-")) else None)
    for m in re.finditer(r"\b(EVP_PKEY_(?:HKDF|SSL1_PRF|TLS1_PRF|SCRYPT))\b", masked):
        raw = {"EVP_PKEY_HKDF": "HKDF", "EVP_PKEY_SCRYPT": "scrypt"}.get(m.group(1), None)
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.c.openssl.kdf", functions=["keyderive"])
    for m in re.finditer(r"\bEVP_KDF_fetch\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            v = lit.value.upper()
            raw = {"HKDF": "HKDF", "PBKDF2": "PBKDF2", "SCRYPT": "scrypt", "ARGON2ID": "Argon2id",
                   "ARGON2I": "Argon2i", "TLS1-PRF": "TLS1-PRF"}.get(v, None)
            if raw:
                add_algo(ctx, src, m.start(), raw, "py.c.openssl.kdf", functions=["keyderive"])
            break

    # RSA / EC / EdDSA / X25519 / PQC tokens
    for m in re.finditer(r"\b(RSA_generate_key_ex|RSA_generate_key_fips|EVP_RSA_gen|RSA_new)\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        bits = None
        if m.group(1) in ("RSA_generate_key_ex", "RSA_generate_key_fips"):
            bits = find_int(args, [r"(?<!\d)(\d{3,4})(?!\d)"])
        elif m.group(1) == "EVP_RSA_gen":
            bits = find_int(args, [r"(?<!\d)(\d{3,4})(?!\d)"])
        win = text[m.start():m.start() + 350]
        if bits is None:
            bits = find_int(win, [r"bits\s*=\s*(\d{3,4})", r"EVP_PKEY_CTX_set_rsa_keygen_bits\s*\([^,]+,\s*(\d{3,4})"])
        add_algo(ctx, src, m.start(), "RSA", "py.c.openssl.pkey", key_size=bits,
                 functions=["keygen"] if "new" not in m.group(1) else None)
    for m in re.finditer(r"\bRSA_public_encrypt\s*\(([^;]*?)\)", masked, re.S):
        args = m.group(1)
        if "RSA_PKCS1_OAEP_PADDING" in args:
            add_algo(ctx, src, m.start(), "RSAES-OAEP", "py.c.openssl.pkey", padding="oaep")
        else:
            add_algo(ctx, src, m.start(), "RSAES-PKCS1-v1_5", "py.c.openssl.pkey", padding="pkcs1v15")
    for m in re.finditer(r"\bRSA_sign\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        dig = _digest_from_nid(args) or _digest_near_text(args)
        add_algo(ctx, src, m.start(), f"RSASSA-PKCS1-v1_5-{dig}" if dig else "RSASSA-PKCS1-v1_5",
                 "py.c.openssl.pkey", digest=dig, functions=["sign"])
    for m in re.finditer(r"\b(?:EC_KEY_new_by_curve_name|EC_GROUP_new_by_curve_name)\s*\(\s*([A-Za-z0-9_]+)\s*\)", masked):
        curve = _NID_CURVES.get(m.group(1))
        add_algo(ctx, src, m.start(), "ECDSA", "py.c.openssl.pkey", curve=curve, functions=["keygen"])
    for m in re.finditer(r"\bECDSA_(?:sign|do_sign|verify)\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        dig = _digest_from_nid(args)
        add_algo(ctx, src, m.start(), f"ECDSA-{dig}" if dig else "ECDSA", "py.c.openssl.pkey",
                 digest=dig, functions=["sign", "verify"])
    for m in re.finditer(r"\bECDH_compute_key\b", masked):
        add_algo(ctx, src, m.start(), "ECDH", "py.c.openssl.pkey", functions=["keyderive"])
    for token, raw in _EVP_PKEY_TYPES.items():
        for m in re.finditer(rf"\b{token}\b", masked):
            if token in ("EVP_PKEY_RSA", "EVP_PKEY_EC") and re.search(r"EVP_PKEY_CTX_new_id", masked[max(0, m.start() - 80):m.start()]):
                continue  # handled above
            if token in ("EVP_PKEY_X25519", "EVP_PKEY_X448", "EVP_PKEY_ED25519", "EVP_PKEY_ED448") or token.startswith(("EVP_PKEY_ML_", "EVP_PKEY_SLH_")):
                add_algo(ctx, src, m.start(), raw, "py.c.openssl.pkey")
            break
    # digest tokens NID_sha256 anywhere
    for token, dig in _NID_DIGESTS.items():
        for m in re.finditer(rf"\b{token}\b", masked):
            add_algo(ctx, src, m.start(), dig, "py.c.openssl.digest")
            break
    for m in re.finditer(r"\bRAND_bytes\b|\bRAND_priv_bytes\b", masked):
        pass  # CSPRNG strong

    # OpenSSL TLS configuration
    for m in re.finditer(r"\b(?:TLS_method|TLS_client_method|TLS_server_method|SSLv23_method|TLSv1_method|TLSv1_1_method|TLSv1_2_method|TLSv1_3_method)\s*\(", masked):
        meth = m.group(0).split("(")[0]
        ver = {"TLSv1_method": "1.0", "TLSv1_1_method": "1.1", "TLSv1_2_method": "1.2", "TLSv1_3_method": "1.3"}.get(meth)
        weak = meth in ("TLSv1_method", "TLSv1_1_method")
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol=meth),
            rule_id="py.c.openssl.tls.weak" if weak else "py.c.openssl.tls",
            message=f"OpenSSL TLS method {meth}", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )
    for m in re.finditer(r"\bSSL_CTX_set_(?:min|max)_proto_version\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        vm = re.search(r"TLS1(?:_([0-3]))?_VERSION", args)
        if vm:
            ver = {"0": "1.0", "1": "1.1", "2": "1.2", "3": "1.3", None: "1.0"}[vm.group(1)]
            weak = ver in ("1.0", "1.1")
            ctx.add_protocol(
                "tls", version=ver, location=make_location(src, m.start()),
                rule_id="py.c.openssl.tls.weak" if weak else "py.c.openssl.tls",
                message=f"OpenSSL min/max protocol TLS {ver}", severity="medium" if weak else "info",
                evidence_kind="protocol-config",
            )
    for m in re.finditer(r"\bSSL_CTX_set_cipher_list\s*\(|\bSSL_CTX_set_ciphersuites\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        weak = False
        for lit in src.literals_between(start, end):
            suites = parse_openssl_cipher_list(lit.value)
            weak = weak or has_weak_token(lit.value)
            for suite in suites:
                for part in suite.get("parts", []):
                    add_algo(ctx, src, start, part, "py.c.openssl.tls")
        ctx.add_protocol(
            "tls", location=make_location(src, m.start(), symbol="SSL_CTX_set_cipher_list"),
            rule_id="py.c.openssl.tls.weak" if weak else "py.c.openssl.tls",
            message=f"OpenSSL cipher list configuration", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )
        break
    for m in re.finditer(r"\bSSL_CTX_set1_groups_list\s*\(\s*[^,]+,\s*", masked):
        args, start, end = call_args(src, masked.find("(", m.start()) if "(" in m.group(0) else m.end() - 1)
        for lit in src.literals_between(start, end + 200):
            for group in parse_group_list(lit.value):
                if group.get("combiner"):
                    add_algo(ctx, src, m.start(), "combiner", "py.c.openssl.tls", functions=["keyderive"])
                for part in group.get("parts", []):
                    add_algo(ctx, src, m.start(), part, "py.c.openssl.tls", curve=group.get("curve"))
            break
    for m in re.finditer(r"\bSSL_VERIFY_NONE\b|\bSSL_CTX_set_verify\s*\([^;]*SSL_VERIFY_NONE|SSL_CTX_set_security_level\s*\(\s*\w+\s*,\s*0\s*\)", masked):
        ctx.add_finding(
            rule_id="py.c.openssl.verify_bypass", message="OpenSSL certificate verification disabled or security level 0",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="call", location=make_location(src, m.start()),
        )
    for m in re.finditer(r"\bSSL_CTX_set_options\s*\([^;]*SSL_OP_NO_(?:SSLv3|TLSv1|TLSv1_1)\b", masked):
        pass

    # --- mbedTLS ----------------------------------------------------------------
    for m in re.finditer(r"\bmbedtls_(aes_[a-z0-9_]+|des_[a-z0-9_]+|gcm_[a-z0-9_]+|ccm_[a-z0-9_]+|chachapoly_[a-z0-9_]+|rsa_[a-z0-9_]+|ecdsa_[a-z0-9_]+|ecdh_[a-z0-9_]+|pkcs5_pbkdf2_hmac|hkdf[a-z0-9_]*|md5|sha1|sha256|sha512|ssl_[a-z0-9_]+)\s*\(", masked):
        fn = m.group(1)
        raw = None
        mode = None
        if fn.startswith("aes_"):
            raw = "AES"
            for md in ("cbc", "cfb", "ctr", "gcm"):
                if md in fn:
                    mode = md
        elif fn.startswith("des_"):
            raw = "DES"
        elif fn.startswith("gcm_"):
            raw, mode = "AES", "gcm"
        elif fn.startswith("ccm_"):
            raw, mode = "AES", "ccm"
        elif fn.startswith("chachapoly"):
            raw = "ChaCha20-Poly1305"
        elif fn.startswith("rsa_"):
            raw = "RSA"
        elif fn.startswith("ecdsa_"):
            raw = "ECDSA"
        elif fn.startswith("ecdh_"):
            raw = "ECDH"
        elif fn == "pkcs5_pbkdf2_hmac":
            raw = "PBKDF2"
        elif fn.startswith("hkdf"):
            raw = "HKDF"
        elif fn in ("md5", "sha1", "sha256", "sha512"):
            raw = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}[fn]
        elif fn.startswith("ssl_"):
            continue  # handled below
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.c.mbedtls", mode=mode,
                     functions=["keygen"] if fn.startswith("rsa_gen") else None)
    for m in re.finditer(r"\bMBEDTLS_MD_(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b", masked):
        add_algo(ctx, src, m.start(), {"MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
                                       "SHA384": "SHA-384", "SHA512": "SHA-512"}[m.group(1)], "py.c.mbedtls")
    for m in re.finditer(r"\bMBEDTLS_SSL_MINOR_VERSION_(1|2|3)\b", masked):
        ver = {"1": "1.0", "2": "1.1", "3": "1.2"}[m.group(1)]
        weak = ver in ("1.0", "1.1")
        ctx.add_protocol("tls", version=ver, location=make_location(src, m.start()),
                         rule_id="py.c.openssl.tls.weak" if weak else "py.c.mbedtls",
                         severity="medium" if weak else "info", evidence_kind="protocol-config")

    # --- libsodium --------------------------------------------------------------
    sodium_map = [
        ("crypto_secretbox_", "XSalsa20-Poly1305"),
        ("crypto_aead_aes256gcm_", "AES-256-GCM"),
        ("crypto_aead_xchacha20poly1305_ietf_", "XChaCha20-Poly1305"),
        ("crypto_aead_xchacha20poly1305_", "XChaCha20-Poly1305"),
        ("crypto_aead_chacha20poly1305_", "ChaCha20-Poly1305"),
        ("crypto_sign_ed25519_", "Ed25519"),
        ("crypto_sign_ed448_", "Ed448"),
        ("crypto_sign_", "Ed25519"),
        ("crypto_scalarmult", "X25519"),
        ("crypto_kx_", "X25519"),
        ("crypto_box_", "X25519"),
        ("crypto_pwhash", "Argon2id"),
        ("crypto_generichash", "BLAKE2b-256"),
        ("crypto_auth", "HMAC-SHA-512"),
        ("crypto_kdf_derive_from_key", "BLAKE2b-256"),
    ]
    for prefix, raw in sodium_map:
        for m in re.finditer(rf"\b{prefix}[A-Za-z0-9_]*\s*\(", masked):
            add_algo(ctx, src, m.start(), raw, "py.c.libsodium")
            break
    # libsodium library internals and extended API surface
    _p = str(getattr(src, "path", "")).lower()
    if ("libsodium" in _p or "sodium/" in text.lower() or "sodium.h" in text.lower()
            or any(tok in masked for tok in ("crypto_aead_", "crypto_pwhash", "crypto_stream_",
                                              "crypto_pqsign", "crypto_kem_", "crypto_kdf_", "crypto_hash_"))):
        sodium_extra = [
            (r"crypto_aead_aegis128l|aegis128l", "AEGIS", None),
            (r"crypto_aead_aegis256|aegis256", "AEGIS", None),
            (r"crypto_aead_aes256gcm", "AES-256-GCM", ["encrypt", "decrypt"]),
            (r"crypto_aead_chacha20poly1305", "ChaCha20-Poly1305", ["encrypt", "decrypt"]),
            (r"crypto_aead_xchacha20poly1305|crypto_secretbox_xchacha20poly1305|"
             r"crypto_secretstream_xchacha20poly1305|crypto_box_curve25519xchacha20poly1305", "XChaCha20-Poly1305", ["encrypt", "decrypt"]),
            (r"crypto_stream_xchacha20", "XChaCha20", None),
            (r"crypto_stream_chacha20|crypto_core_hchacha20", "ChaCha20", None),
            (r"crypto_stream_xsalsa20|crypto_core_hsalsa20|crypto_secretbox_xsalsa20poly1305|"
             r"crypto_box_curve25519xsalsa20poly1305", "XSalsa20", None),
            (r"crypto_stream_salsa20|crypto_core_salsa", "Salsa20", None),
            (r"crypto_hash_sha3256|crypto_hash_sha3", "SHA3-256", ["digest"]),
            (r"crypto_hash_sha3512", "SHA3-512", ["digest"]),
            (r"crypto_hash_sha256", "SHA-256", ["digest"]),
            (r"crypto_hash_sha512256|crypto_hash_sha512_256", "SHA-512/256", ["digest"]),
            (r"crypto_hash_sha512", "SHA-512", ["digest"]),
            (r"crypto_xof_shake128|shake128", "SHAKE128", ["digest"]),
            (r"crypto_xof_shake256|shake256", "SHAKE256", ["digest"]),
            (r"crypto_generichash_blake2b|crypto_kdf_blake2b|blake2b", "BLAKE2b-256", ["digest"]),
            (r"crypto_auth_hmacsha256", "HMAC-SHA-256", ["tag"]),
            (r"crypto_auth_hmacsha512256", "HMAC-SHA-512/256", ["tag"]),
            (r"crypto_auth_hmacsha512", "HMAC-SHA-512", ["tag"]),
            (r"crypto_kdf_hkdf", "HKDF", ["keyderive"]),
            (r"crypto_pwhash_argon2id|crypto_pwhash_argon2", "Argon2id", ["keyderive"]),
            (r"crypto_pwhash_argon2i", "Argon2i", ["keyderive"]),
            (r"crypto_pwhash_scrypt", "scrypt", ["keyderive"]),
            (r"pbkdf2", "PBKDF2", ["keyderive"]),
            (r"crypto_pwhash", "Argon2id", ["keyderive"]),
            (r"crypto_kem_mlkem768", "ML-KEM-768", ["keygen"]),
            (r"crypto_pqsign_mldsa44", "ML-DSA-44", ["sign", "verify"]),
            (r"crypto_pqsign_slhdsa_sha2128s|pqsign_slhdsa_sha2128s", "SLH-DSA-SHA2-128s", ["sign", "verify"]),
            (r"crypto_kem_xwing", "combiner", ["keyderive"]),
            (r"crypto_sign_ed25519|crypto_core_ed25519", "Ed25519", None),
            (r"crypto_scalarmult_curve25519|crypto_kx", "X25519", ["keyderive"]),
            (r"crypto_onetimeauth_poly1305", "Poly1305", ["tag"]),
            (r"crypto_shorthash_siphash24", "SipHash-2-4", ["tag"]),
        ]
        seen_sodium: set[str] = set()
        for pat, raw, fns in sodium_extra:
            if raw in seen_sodium:
                continue
            sm = re.search(pat, masked, re.I)
            if not sm:
                continue
            seen_sodium.add(raw)
            kw = {}
            if fns:
                kw["functions"] = fns
            add_algo(ctx, src, sm.start(), raw, "py.c.libsodium", **kw)
            if raw == "XChaCha20-Poly1305" and "crypto_box_curve25519xchacha20poly1305" in sm.group(0).lower():
                add_algo(ctx, src, sm.start(), "X25519", "py.c.libsodium", functions=["keyderive"])
            if raw == "XSalsa20" and ("crypto_secretbox_xsalsa20poly1305" in sm.group(0).lower() or "crypto_box_curve25519xsalsa20poly1305" in sm.group(0).lower()):
                add_algo(ctx, src, sm.start(), "XSalsa20-Poly1305", "py.c.libsodium", functions=["encrypt", "decrypt"])
            if raw == "combiner":
                add_algo(ctx, src, sm.start(), "X25519", "py.c.libsodium", functions=["keyderive"])
                add_algo(ctx, src, sm.start(), "ML-KEM-768", "py.c.libsodium", functions=["keygen"])

    # --- libtomcrypt library internals ---------------------------------------
    _p = str(getattr(src, "path", "")).lower()
    if "libtomcrypt" in _p or "tomcrypt" in _p or "tomcrypt.h" in text or "LibTomCrypt" in text or "TOMMY_" in text or "ltc_" in masked:
        tomcrypt_map = {
            "blake2b": "BLAKE2b-256", "blake2s": "BLAKE2s-256", "blake3": "BLAKE3",
            "rc4": "RC4", "arcfour": "RC4", "blowfish": "Blowfish", "twofish": "Twofish",
            "serpent": "Serpent", "safer": "SAFER", "rc2": "RC2", "rc5": "RC5", "rc6": "RC6",
            "camellia": "Camellia", "aria": "ARIA", "sm4": "SM4", "seed": "SEED", "kseed": "SEED",
            "idea": "IDEA", "cast5": "CAST5", "xtea": "XTEA", "tea": "TEA", "kasumi": "KASUMI",
            "khazad": "Khazad", "anubis": "Anubis", "noekeon": "Noekeon", "skipjack": "Skipjack",
            "gost": "GOST", "salsa20": "Salsa20", "xsalsa20": "XSalsa20", "chacha20": "ChaCha20",
            "xchacha20": "XChaCha20", "poly1305": "Poly1305", "gcm": "AES-GCM", "ccm": "AES-CCM",
            "ocb": "AES-OCB", "eax": "AES-EAX", "xts": "AES-XTS", "hkdf": "HKDF", "pbkdf2": "PBKDF2",
            "scrypt": "scrypt", "argon2": "Argon2id", "whirlpool": "Whirlpool", "tiger": "Tiger",
            "ripemd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "ripemd256": "RIPEMD-256",
            "ripemd320": "RIPEMD-320", "md2": "MD2", "md4": "MD4", "md5": "MD5",
            "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512", "sha3": "SHA3-256",
            "shake128": "SHAKE128", "shake256": "SHAKE256", "rsa": "RSA", "dsa": "DSA",
            "ecdsa": "ECDSA", "ecdh": "ECDH", "dh": "DH", "ed25519": "Ed25519", "ed448": "Ed448",
            "x25519": "X25519", "x448": "X448",
        }
        seen_ltc: set[str] = set()
        for tok, raw in tomcrypt_map.items():
            if raw in seen_ltc:
                continue
            tm = re.search(rf"\b{re.escape(tok)}\w*", masked, re.I)
            if not tm:
                continue
            seen_ltc.add(raw)
            fn = ["digest"] if raw in ("BLAKE2b-256", "BLAKE2s-256", "BLAKE3", "Whirlpool", "Tiger",
                                      "RIPEMD-128", "RIPEMD-160", "RIPEMD-256", "RIPEMD-320",
                                      "MD2", "MD4", "MD5", "SHA-1", "SHA-256", "SHA-512",
                                      "SHA3-256", "SHAKE128", "SHAKE256") else None
            add_algo(ctx, src, tm.start(), raw, "py.c.algorithm", functions=fn)

    # --- Crypto++ ----------------------------------------------------------------
    cryptopp_map = {
        "AES": "AES", "DES": "DES", "DES_EDE3": "3DES", "RC4": "RC4", "Blowfish": "Blowfish",
        "Twofish": "Twofish", "Camellia": "Camellia", "ChaCha20": "ChaCha20",
        "ChaCha20Poly1305": "ChaCha20-Poly1305", "Salsa20": "Salsa20", "SHA1": "SHA-1",
        "SHA256": "SHA-256", "SHA512": "SHA-512", "SHA3_256": "SHA3-256", "MD5": "MD5",
        "BLAKE2b": "BLAKE2b-256", "HMAC": "HMAC", "CMAC": "CMAC", "Poly1305": "Poly1305",
        "HKDF": "HKDF", "PBKDF2": "PBKDF2", "Scrypt": "scrypt", "Argon2": "Argon2",
    }
    for tok, raw in cryptopp_map.items():
        for m in re.finditer(rf"\bCryptoPP\s*::\s*{tok}\b", masked):
            add_algo(ctx, src, m.start(), raw, "py.c.cryptopp")
            break
    for m in re.finditer(r"\b(?:CryptoPP\s*::\s*)?(GCM|CBC_Mode|ECB_Mode|CTR_Mode|CFB_Mode|OFB_Mode)\s*<\s*(?:CryptoPP\s*::\s*)?(AES|DES_EDE3|Blowfish|Camellia|Twofish|SM4)\s*>", masked):
        mode = m.group(1).replace("_Mode", "").lower()
        alg = {"AES": "AES", "DES_EDE3": "3DES", "Blowfish": "Blowfish", "Camellia": "Camellia",
               "Twofish": "Twofish", "SM4": "SM4"}[m.group(2)]
        add_algo(ctx, src, m.start(), alg, "py.c.cryptopp", mode=mode)
    for m in re.finditer(r"\bCryptoPP\s*::\s*(RSA|ECIES|ECDSA|GDSA)\b", masked):
        raw = {"RSA": "RSA", "ECIES": "ECIES", "ECDSA": "ECDSA", "GDSA": "DSA"}[m.group(1)]
        add_algo(ctx, src, m.start(), raw, "py.c.cryptopp")
    for m in re.finditer(r"\bCryptoPP\s*::\s*(AutoSeededRandomPool|RandomPool|OS_GenerateRandomBlock)\b", masked):
        if m.group(1) == "RandomPool":
            ctx.add_finding(
                rule_id="py.c.weak.random", message="Crypto++ RandomPool is not auto-seeded",
                category="Random Number Generation", severity="low", confidence="medium",
                evidence_kind="call", location=make_location(src, m.start()),
            )

    # Crypto++ classes used unqualified inside namespace CryptoPP / library sources
    cryptcpp_ctx = ("CryptoPP" in text or "CRYPTOPP" in text or "cryptlib.h" in text
                    or "Crypto++" in text or "cryptopp" in str(getattr(src, "path", "")).lower())
    if cryptcpp_ctx:
        cryptopp_unqualified = {
            "AES": "AES", "DES": "DES", "DES_EDE2": "3DES", "DES_EDE3": "3DES",
            "RC2": "RC2", "RC4": "RC4", "RC5": "RC5", "RC6": "RC6",
            "Blowfish": "Blowfish", "Twofish": "Twofish", "Camellia": "Camellia",
            "Serpent": "Serpent", "SM4": "SM4", "SEED": "SEED", "IDEA": "IDEA",
            "CAST128": "CAST5", "CAST256": "CAST5", "ARIA": "ARIA", "Threefish": "Threefish",
            "SHACAL2": "SHACAL2", "MARS": "MARS", "XTEA": "XTEA", "HC128": "HC128",
            "HC256": "HC256", "Rabbit": "Rabbit", "Salsa20": "Salsa20", "XSalsa20": "XSalsa20",
            "ChaCha20": "ChaCha20", "ChaCha20Poly1305": "ChaCha20-Poly1305",
            "Panama": "Panama", "Sosemanuk": "Sosemanuk", "GOST": "GOST",
            "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA1": "SHA-1",
            "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
            "SHA512_224": "SHA-512/224", "SHA512_256": "SHA-512/256",
            "SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
            "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "Keccak": "Keccak",
            "BLAKE2b": "BLAKE2b-256", "BLAKE2s": "BLAKE2s-256",
            "RIPEMD128": "RIPEMD-128", "RIPEMD160": "RIPEMD-160", "RIPEMD256": "RIPEMD-256",
            "RIPEMD320": "RIPEMD-320", "Whirlpool": "Whirlpool", "Tiger": "Tiger",
            "HAVAL": "HAVAL", "SM3": "SM3",
            "HMAC": "HMAC", "CMAC": "CMAC", "CBC_MAC": "CBC-MAC", "GMAC": "GMAC",
            "Poly1305": "Poly1305", "KMAC": "KMAC", "HKDF": "HKDF", "PBKDF2": "PBKDF2",
            "Scrypt": "scrypt", "Argon2": "Argon2id", "Argon2id": "Argon2id", "Argon2i": "Argon2i",
            "RSA": "RSA", "ECDSA": "ECDSA", "ECIES": "ECIES", "DH": "DH", "DSA": "DSA",
            "ElGamal": "ElGamal", "Ed25519": "Ed25519", "X25519": "X25519",
        }
        for tok, raw in cryptopp_unqualified.items():
            for m in re.finditer(rf"\b{re.escape(tok)}\b", masked):
                fn = ["digest"] if raw in ("MD2", "MD4", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384",
                                           "SHA-512", "SHA-512/224", "SHA-512/256", "SHA3-224", "SHA3-256",
                                           "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256", "Keccak",
                                           "BLAKE2b-256", "BLAKE2s-256", "RIPEMD-128", "RIPEMD-160",
                                           "RIPEMD-256", "RIPEMD-320", "Whirlpool", "Tiger", "HAVAL", "SM3") else None
                add_algo(ctx, src, m.start(), raw, "py.c.cryptopp", functions=fn)
                break

    # Strong algorithm string literals / identifiers in C/C++ (PQC names, Poly1305)
    for lit in src.literals:
        v = lit.value.strip()
        for mm in re.finditer(r"\b(?:ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87))\b", v):
            add_algo(ctx, src, lit.start, mm.group(0), "py.c.algorithm")
        for mm in re.finditer(r"\bSLH-DSA-(SHA2|SHAKE)-(128|192|256)([fs])\b", v, re.I):
            raw = f"SLH-DSA-{mm.group(1).upper()}-{mm.group(2)}{mm.group(3).lower()}"
            add_algo(ctx, src, lit.start, raw, "py.c.algorithm")
    for m in re.finditer(r"\b[Pp]oly1305[\w]*", masked):
        add_algo(ctx, src, m.start(), "Poly1305", "py.c.algorithm", functions=["tag"])
        break
    # Strong digest identifiers: BLAKE2/BLAKE3 (Crypto++/SEAL/Botan/libtomcrypt...)
    for m in re.finditer(r"\b(blake2b|blake2s|blake3)\b", masked, re.I):
        tok = m.group(1).lower()
        raw = {"blake2b": "BLAKE2b-256", "blake2s": "BLAKE2s-256", "blake3": "BLAKE3"}[tok]
        add_algo(ctx, src, m.start(), raw, "py.c.algorithm", functions=["digest"])
        break

    # --- mbedTLS config macros, TLS cipher suites and PSA identifiers ---------
    mbedtls_macros = {
        "MBEDTLS_SSL_PROTO_TLS1_2": ("protocol", "1.2"),
        "MBEDTLS_SSL_PROTO_TLS1_3": ("protocol", "1.3"),
        "MBEDTLS_SSL_PROTO_TLS1_1": ("protocol", "1.1"),
        "MBEDTLS_SSL_PROTO_TLS1": ("protocol", "1.0"),
        "MBEDTLS_SSL_PROTO_SSL3": ("protocol", None),
        "MBEDTLS_AES_C": ("algo", "AES"),
        "MBEDTLS_GCM_C": ("algo", "AES-GCM"),
        "MBEDTLS_CCM_C": ("algo", "AES-CCM"),
        "MBEDTLS_CHACHA20_C": ("algo", "ChaCha20"),
        "MBEDTLS_POLY1305_C": ("algo", "Poly1305"),
        "MBEDTLS_CHACHAPOLY_C": ("algo", "ChaCha20-Poly1305"),
        "MBEDTLS_CAMELLIA_C": ("algo", "Camellia"),
        "MBEDTLS_ARIA_C": ("algo", "ARIA"),
        "MBEDTLS_DES_C": ("algo", "DES"),
        "MBEDTLS_RC4_C": ("algo", "RC4"),
        "MBEDTLS_BLOWFISH_C": ("algo", "Blowfish"),
        "MBEDTLS_XTEA_C": ("algo", "XTEA"),
        "MBEDTLS_SM4_C": ("algo", "SM4"),
        "MBEDTLS_MD5_C": ("algo", "MD5"),
        "MBEDTLS_MD4_C": ("algo", "MD4"),
        "MBEDTLS_SHA1_C": ("algo", "SHA-1"),
        "MBEDTLS_SHA224_C": ("algo", "SHA-224"),
        "MBEDTLS_SHA256_C": ("algo", "SHA-256"),
        "MBEDTLS_SHA384_C": ("algo", "SHA-384"),
        "MBEDTLS_SHA512_C": ("algo", "SHA-512"),
        "MBEDTLS_SHA3_C": ("algo", "SHA3-256"),
        "MBEDTLS_RIPEMD160_C": ("algo", "RIPEMD-160"),
        "MBEDTLS_RSA_C": ("algo", "RSA"),
        "MBEDTLS_PKCS1_V15": ("algo", "RSASSA-PKCS1-v1_5"),
        "MBEDTLS_PKCS1_V21": ("algo", "RSAES-OAEP"),
        "MBEDTLS_ECDSA_C": ("algo", "ECDSA"),
        "MBEDTLS_ECDH_C": ("algo", "ECDH"),
        "MBEDTLS_ECP_C": ("algo", "ECDSA"),
        "MBEDTLS_DHM_C": ("algo", "DH"),
        "MBEDTLS_DHE_C": ("algo", "DH"),
        "MBEDTLS_HKDF_C": ("algo", "HKDF"),
        "MBEDTLS_PBKDF2_C": ("algo", "PBKDF2"),
        "MBEDTLS_PKCS5_C": ("algo", "PBKDF2"),
        "MBEDTLS_ECP_DP_SECP256R1_ENABLED": ("algo_curve", ("ECDH", "P-256")),
        "MBEDTLS_ECP_DP_SECP384R1_ENABLED": ("algo_curve", ("ECDH", "P-384")),
        "MBEDTLS_ECP_DP_SECP521R1_ENABLED": ("algo_curve", ("ECDH", "P-521")),
        "MBEDTLS_ECP_DP_CURVE25519_ENABLED": ("algo", "X25519"),
        "MBEDTLS_ECP_DP_CURVE448_ENABLED": ("algo", "X448"),
    }
    for macro, (mkind, mval) in mbedtls_macros.items():
        mm = re.search(rf"\b{macro}\b", masked)
        if not mm:
            continue
        if mkind == "protocol":
            ctx.add_protocol(
                "tls", version=mval, location=make_location(src, mm.start(), symbol=macro),
                rule_id="py.c.mbedtls", message=f"mbedTLS TLS protocol {macro}",
                evidence_kind="protocol-config",
            )
        elif mkind == "algo_curve":
            raw, crv = mval
            add_algo(ctx, src, mm.start(), raw, "py.c.mbedtls", curve=crv)
        else:
            add_algo(ctx, src, mm.start(), mval, "py.c.mbedtls")
    _seen_mbed_cs: set[str] = set()
    for m in re.finditer(r"\bMBEDTLS_TLS(?:1_3)?_[A-Z0-9_]+\b", masked):
        tok = m.group(0)
        if tok in _seen_mbed_cs:
            continue
        _seen_mbed_cs.add(tok)
        suite = parse_tls_cipher_suite(tok)
        for part in suite.get("parts", []):
            add_algo(ctx, src, m.start(), part, "py.c.mbedtls",
                     functions=["keyderive"] if part in ("ECDH", "DH", "X25519") else None)
        if suite.get("version") and suite["version"] in ("1.2", "1.3"):
            ctx.add_protocol(
                "tls", version=suite["version"], location=make_location(src, m.start(), symbol=tok),
                rule_id="py.c.mbedtls", message=f"mbedTLS cipher suite {tok}",
                evidence_kind="protocol-config",
            )

    # --- PQC identifiers (OpenSSH KEX_KEM_MLKEM*/MLDSA*, other C code) --------
    _seen_pqc: set[str] = set()
    for m in re.finditer(r"\b(?:KEX_)?KEM_(MLKEM|MLDSA)(\d+)[A-Za-z0-9_]*\b|\b(MLKEM|MLDSA)(\d{2,4})\b", masked):
        pfx = (m.group(1) or m.group(3) or "").upper()
        num = m.group(2) or m.group(4)
        raw = f"ML-KEM-{num}" if "KEM" in pfx else f"ML-DSA-{num}"
        if raw not in _seen_pqc:
            _seen_pqc.add(raw)
            add_algo(ctx, src, m.start(), raw, "py.c.algorithm",
                     functions=["keygen"] if raw.startswith("ML-KEM") else ["sign", "verify"])
        if "X25519" in m.group(0) and "X25519" not in _seen_pqc:
            _seen_pqc.add("X25519")
            add_algo(ctx, src, m.start(), "X25519", "py.c.algorithm", functions=["keyderive"])
        if "ECDH" in m.group(0) and "ECDH" not in _seen_pqc:
            _seen_pqc.add("ECDH")
            add_algo(ctx, src, m.start(), "ECDH", "py.c.algorithm", functions=["keyderive"])
        if (raw.startswith("ML-KEM") and "X25519" in m.group(0)) or (raw.startswith("ML-KEM") and "ECDH" in m.group(0)):
            if "combiner" not in _seen_pqc:
                _seen_pqc.add("combiner")
                add_algo(ctx, src, m.start(), "combiner", "py.c.algorithm", functions=["keyderive"])

    # --- SSH / TLS algorithm string literals in C/C++ source ------------------
    _seen_lit_algos: set[str] = set()
    _ssh_tok_re = re.compile(
        r"(?:aes(?:128|192|256)-(?:cbc|ctr|gcm)|chacha20-poly1305|hmac-sha|ecdsa-sha2-|"
        r"ssh-ed25519|ssh-mldsa|rsa-sha2-|curve25519-sha256|diffie-hellman-group|"
        r"mlkem(?:512|768|1024)|sntrup761x25519|3des-cbc|des-cbc)", re.I)
    for lit in src.literals:
        v = lit.value.strip()
        if not v or len(v) > 512:
            continue
        if "TLS_" in v and "_WITH_" in v:
            for token in re.findall(r"TLS_[A-Z0-9_]+_WITH_[A-Z0-9_]+", v):
                for part in parse_tls_cipher_suite(token).get("parts", []):
                    key = (part, lit.start)
                    if key in _seen_lit_algos:
                        continue
                    _seen_lit_algos.add(key)
                    add_algo(ctx, src, lit.start, part, "py.c.algorithm")
        if _ssh_tok_re.search(v) and ("," in v or v.lower().split("@")[0].count("-") >= 1):
            for kind, name in parse_ssh_algorithms(v):
                if name in ("P-256", "P-384", "P-521") and kind in ("kex", "hostkey"):
                    raw = "ECDH" if kind == "kex" else "ECDSA"
                    key = (raw + ":" + name, lit.start)
                    if key in _seen_lit_algos:
                        continue
                    _seen_lit_algos.add(key)
                    add_algo(ctx, src, lit.start, raw, "py.c.algorithm", curve=name,
                             functions=["keyderive"] if kind == "kex" else None)
                else:
                    key = (name, lit.start)
                    if key in _seen_lit_algos:
                        continue
                    _seen_lit_algos.add(key)
                    add_algo(ctx, src, lit.start, name, "py.c.algorithm",
                             functions=["keyderive"] if kind == "kex" else None)

    # Algorithm selector literals assigned to alg/algorithm variables
    # (e.g. PROXY protocol v2 signature algorithm "RSA").
    for lit in src.literals:
        v = lit.value.strip()
        if not v or len(v) > 40:
            continue
        before = text[max(0, lit.start - 100):lit.start]
        if not re.search(r"\b[A-Za-z0-9_]*(?:alg|algo|algorithm)[A-Za-z0-9_]*\s*=\s*(?:\([^)]*\)\s*)?(?:\*\s*)?$",
                         before, re.I):
            continue
        meta = registry.canonicalize_algorithm(v)
        if meta.get("name") and meta.get("name") != "unknown" and (
            meta.get("oid") or meta.get("family") or meta.get("primitive")
            or meta.get("name") in ("RSA", "ECDSA", "DSA", "Ed25519", "X25519")
        ):
            add_algo(ctx, src, lit.start, None, "py.c.algorithm", meta=meta)

    # Strong digest identifiers (SHA-3 / SHAKE) in C/C++ code
    for m in re.finditer(r"\b(sha3_256|sha3_512|sha3_224|sha3_384|shake128|shake256)\b", masked, re.I):
        tok = m.group(1).lower()
        raw = {"sha3_256": "SHA3-256", "sha3_512": "SHA3-512", "sha3_224": "SHA3-224",
               "sha3_384": "SHA3-384", "shake128": "SHAKE128", "shake256": "SHAKE256"}[tok]
        add_algo(ctx, src, m.start(), raw, "py.c.algorithm", functions=["digest"])

    # --- Botan library internals (unqualified classes inside namespace Botan) --
    botan_ctx = ("Botan" in text or "BOTAN" in text or "src/lib/" in str(getattr(src, "path", "")).replace("\\", "/"))
    if botan_ctx:
        botan_unqualified = {
            "AES_128": "AES-128", "AES_192": "AES-192", "AES_256": "AES-256",
            "AES_128_GCM": "AES-128-GCM", "AES_192_GCM": "AES-192-GCM", "AES_256_GCM": "AES-256-GCM",
            "AES_128_CBC": "AES-128-CBC", "AES_256_CBC": "AES-256-CBC",
            "SHA_1": "SHA-1", "SHA_224": "SHA-224", "SHA_256": "SHA-256", "SHA_384": "SHA-384", "SHA_512": "SHA-512",
            "SHA_3_224": "SHA3-224", "SHA_3_256": "SHA3-256", "SHA_3_384": "SHA3-384", "SHA_3_512": "SHA3-512",
            "SHAKE_128": "SHAKE128", "SHAKE_256": "SHAKE256",
            "BLAKE2b": "BLAKE2b-256", "BLAKE2s": "BLAKE2s-256", "BLAKE2bMAC": "HMAC-BLAKE2b",
            "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "RIPEMD_160": "RIPEMD-160",
            "Whirlpool": "Whirlpool", "SM3": "SM3", "Keccak": "Keccak",
            "HMAC": "HMAC", "CMAC": "CMAC", "GMAC": "GMAC", "Poly1305": "Poly1305",
            "KMAC128": "KMAC128", "KMAC256": "KMAC256",
            "HKDF": "HKDF", "HKDF_Extract": "HKDF", "HKDF_Expand": "HKDF",
            "PBKDF2": "PBKDF2", "Argon2": "Argon2id", "Argon2id": "Argon2id", "Argon2i": "Argon2i",
            "Scrypt": "scrypt", "bcrypt": "bcrypt", "Bcrypt": "bcrypt",
            "RSA": "RSA", "RSA_PublicKey": "RSA", "RSA_PrivateKey": "RSA",
            "ECDSA": "ECDSA", "ECDH": "ECDH", "ECGDSA": "ECDSA", "ECKCDSA": "ECDSA",
            "Ed25519": "Ed25519", "Ed448": "Ed448", "X25519": "X25519", "X448": "X448",
            "Curve25519": "X25519", "DH": "DH", "DSA": "DSA", "ElGamal": "ElGamal",
            "ChaCha20": "ChaCha20", "ChaCha20Poly1305": "ChaCha20-Poly1305",
            "Salsa20": "Salsa20", "XSalsa20": "XSalsa20", "RC4": "RC4", "RC2": "RC2",
            "DES": "DES", "TripleDES": "3DES", "3DES": "3DES", "Blowfish": "Blowfish",
            "Twofish": "Twofish", "Camellia": "Camellia", "ARIA": "ARIA", "SM4": "SM4",
            "SEED": "SEED", "IDEA": "IDEA", "CAST128": "CAST5", "CAST256": "CAST5",
            "Serpent": "Serpent", "XTEA": "XTEA", "Threefish": "Threefish", "SHACAL2": "SHACAL2",
            "MISTY1": "MISTY1", "KASUMI": "KASUMI", "Noekeon": "Noekeon", "Skipjack": "Skipjack",
            "TEA": "TEA", "GOST_28147": "GOST", "MARS": "MARS", "Anubis": "Anubis",
            "ML_KEM_512": "ML-KEM-512", "ML_KEM_768": "ML-KEM-768", "ML_KEM_1024": "ML-KEM-1024",
            "ML_DSA_44": "ML-DSA-44", "ML_DSA_65": "ML-DSA-65", "ML_DSA_87": "ML-DSA-87",
            "SLH_DSA_SHA2_128S": "SLH-DSA-SHA2-128s", "SLH_DSA_SHA2_256S": "SLH-DSA-SHA2-256s",
            "SLH_DSA_SHAKE_128S": "SLH-DSA-SHAKE-128s", "SLH_DSA_SHAKE_256S": "SLH-DSA-SHAKE-256s",
        }
        for tok, raw in botan_unqualified.items():
            bm = re.search(rf"\b{re.escape(tok)}\b", masked)
            if not bm:
                continue
            fn = ["digest"] if raw in ("MD2", "MD4", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384",
                                       "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
                                       "SHAKE128", "SHAKE256", "BLAKE2b-256", "BLAKE2s-256",
                                       "RIPEMD-160", "Whirlpool", "SM3", "Keccak") else None
            add_algo(ctx, src, bm.start(), raw, "py.c.botan", functions=fn)

    # --- Botan --------------------------------------------------------------------
    botan_map = {
        "AES_128": "AES-128", "AES_192": "AES-192", "AES_256": "AES-256",
        "AES_128_GCM": "AES-128-GCM", "AES_256_GCM": "AES-256-GCM",
        "SHA_1": "SHA-1", "SHA_256": "SHA-256", "SHA_384": "SHA-384", "SHA_512": "SHA-512",
        "SHA_3_256": "SHA3-256", "MD5": "MD5", "ChaCha20Poly1305": "ChaCha20-Poly1305",
        "PBKDF2": "PBKDF2", "Argon2": "Argon2id", "Scrypt": "scrypt",
        "RSA_PrivateKey": "RSA", "ECDSA_PrivateKey": "ECDSA", "Ed25519_PrivateKey": "Ed25519",
        "X25519_PrivateKey": "X25519",
    }
    for tok, raw in botan_map.items():
        for m in re.finditer(rf"\bBotan\s*::\s*{tok}\b", masked):
            add_algo(ctx, src, m.start(), raw, "py.c.botan")
            break

    # --- wolfSSL --------------------------------------------------------------------
    for m in re.finditer(r"\b(wolfSSLv23|wolfTLSv1(?:_1|_2|_3)?)_(?:client|server)_method\s*\(", masked):
        meth = m.group(1)
        ver = {"wolfSSLv23": None, "wolfTLSv1": "1.0", "wolfTLSv1_1": "1.1", "wolfTLSv1_2": "1.2", "wolfTLSv1_3": "1.3"}[meth]
        weak = meth in ("wolfTLSv1", "wolfTLSv1_1")
        ctx.add_protocol("tls", version=ver, location=make_location(src, m.start(), symbol=m.group(0)),
                         rule_id="py.c.openssl.tls.weak" if weak else "py.c.wolfssl",
                         severity="medium" if weak else "info", evidence_kind="protocol-config")
    for m in re.finditer(r"\bwc_(Sha256Hash|Sha512Hash|Sha1Hash|Md5Hash|AesSetKey|AesGcmEncrypt|AesCbcEncrypt|RsaMakeKey|ecc_make_key|InitRng)\b", masked):
        raw = {"Sha256Hash": "SHA-256", "Sha512Hash": "SHA-512", "Sha1Hash": "SHA-1", "Md5Hash": "MD5",
               "AesSetKey": "AES", "AesGcmEncrypt": "AES-GCM", "AesCbcEncrypt": "AES-CBC",
               "RsaMakeKey": "RSA", "ecc_make_key": "ECDSA", "InitRng": None}.get(m.group(1))
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.c.wolfssl")

    # General crypto implementation identifiers in C/C++ code (custom or
    # vendored implementations such as secp256k1, nginx ngx_md5, ChaCha20,
    # HKDF). Strings/comments are masked and include paths are ignored.
    _c_scan = re.sub(
        r"^\s*#\s*include\s*[<\"][^>\"]+[>\"]",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        masked, flags=re.M,
    )
    _c_scan = re.sub(
        r"^[ \t]*#[ \t]*undef\b[^\n]*",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        _c_scan, flags=re.M,
    )
    # Header include guards (SHA1_H, _SHA256_HPP_, ...) are not algorithm usage.
    _c_scan = re.sub(
        r"^[ \t]*#[ \t]*(?:ifndef|define)[ \t]+[A-Za-z0-9_]*(?:_H|_HPP|_HH|_H__|_HPP_|__)[ \t]*$",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        _c_scan, flags=re.M,
    )
    _seen_c_generic: set[str] = set()
    _c_generic_re = re.compile(
        r"\b[A-Za-z0-9_]*(?:md5|sha1|sha224|sha256|sha384|sha512|sha3_?224|sha3_?256|sha3_?384|sha3_?512|"
        r"shake_?128|shake_?256|blake2b|blake2s|blake3|chacha20|poly1305|hkdf|pbkdf2|ecdsa|ecdh|"
        r"secp256k1|curve25519|ed25519|x25519)[A-Za-z0-9_]*\b", re.I)
    for m in _c_generic_re.finditer(_c_scan):
        tok = m.group(0)
        low = tok.lower()
        if "gitsha" in low or "curlopt" in low or low.startswith("curl_"):
            continue
        entries: list[tuple[str, dict]] = []
        if "chacha" in low and "poly1305" in low:
            entries.append(("ChaCha20-Poly1305", {"functions": ["encrypt", "decrypt"]}))
            entries.append(("Poly1305", {"functions": ["tag"]}))
        elif "chacha20" in low:
            entries.append(("ChaCha20", {"functions": ["encrypt", "decrypt"]}))
        elif "poly1305" in low:
            entries.append(("Poly1305", {"functions": ["tag"]}))
        elif "secp256k1" in low or "ecdsa" in low:
            entries.append(("ECDSA", {"curve": "secp256k1"} if "secp256k1" in low else {}))
        elif "ecdh" in low:
            entries.append(("ECDH", {"functions": ["keyderive"]}))
        elif "ed25519" in low:
            entries.append(("Ed25519", {"functions": ["sign", "verify"]}))
        elif "x25519" in low or "curve25519" in low:
            entries.append(("X25519", {"functions": ["keyderive"]}))
        elif "hkdf" in low:
            entries.append(("HKDF", {"functions": ["keyderive"]}))
        elif "pbkdf2" in low:
            entries.append(("PBKDF2", {"functions": ["keyderive"]}))
        elif "md5" in low:
            entries.append(("MD5", {"functions": ["digest"]}))
        elif "sha3" in low and ("256" in low or "512" in low or "224" in low or "384" in low):
            bits = "224" if "224" in low else ("256" if "256" in low else ("384" if "384" in low else "512"))
            entries.append((f"SHA3-{bits}", {"functions": ["digest"]}))
        elif "shake" in low:
            entries.append(("SHAKE128" if "128" in low else "SHAKE256", {"functions": ["digest"]}))
        elif "sha1" in low:
            entries.append(("SHA-1", {"functions": ["digest"]}))
        elif "sha224" in low:
            entries.append(("SHA-224", {"functions": ["digest"]}))
        elif "sha256" in low:
            entries.append(("SHA-256", {"functions": ["digest"]}))
        elif "sha384" in low:
            entries.append(("SHA-384", {"functions": ["digest"]}))
        elif "sha512" in low:
            entries.append(("SHA-512", {"functions": ["digest"]}))
        elif "blake2b" in low:
            entries.append(("BLAKE2b-256", {"functions": ["digest"]}))
        elif "blake2s" in low:
            entries.append(("BLAKE2s-256", {"functions": ["digest"]}))
        elif "blake3" in low:
            entries.append(("BLAKE3", {"functions": ["digest"]}))
        for raw, kw in entries:
            key = raw + "|" + ",".join(f"{k}={v}" for k, v in sorted((k, str(v)) for k, v in kw.items()))
            if key in _seen_c_generic:
                continue
            _seen_c_generic.add(key)
            add_algo(ctx, src, m.start(), raw, "py.c.algorithm", **kw)

    # weak rand()
    for m in re.finditer(r"(?<![\w>.:])(?:s?rand|drand48)\s*\(\s*\)", masked):
        # Ignore C++ member declarations such as `I rand() noexcept;` and
        # 3DES/algorithm variables; only bare C library rand()/srand()/drand48.
        line_start = masked.rfind("\n", 0, m.start()) + 1
        line_end = masked.find("\n", m.end())
        line = masked[line_start:line_end if line_end != -1 else len(masked)]
        if re.search(r"\brand\s*\(\s*\)\s*(?:noexcept|const|override|final)\b", line):
            continue
        before = masked[max(0, m.start() - 48):m.start()]
        if re.search(r"\b(?:I|int|long|short|unsigned|signed|void|bool|size_t|uint\w*|int\w*|std::\w+)\s+$", before):
            continue
        ctx.add_finding(
            rule_id="py.c.weak.random", message="C rand()/srand()/drand48 is not cryptographically secure",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
        )

    # include finding
    for m in re.finditer(r"^\s*#\s*include\s*<((?:openssl|mbedtls|sodium|botan|cryptopp|wolfssl)/[^>]+)>", text, re.M):
        ctx.add_finding(
            rule_id="py.c.import", message=f"C/C++ crypto header import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break


def _digest_from_nid(text: str) -> str | None:
    for token, dig in _NID_DIGESTS.items():
        if token in text:
            return dig
    for pat, dig in (("EVP_sha512", "SHA-512"), ("EVP_sha384", "SHA-384"), ("EVP_sha256", "SHA-256"),
                     ("EVP_sha1", "SHA-1"), ("EVP_md5", "MD5")):
        if pat in text:
            return dig
    return None
