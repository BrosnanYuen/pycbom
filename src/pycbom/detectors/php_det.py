"""PHP source detector."""

from __future__ import annotations

import re

from ..crypto import registry
from ..crypto.tls import parse_group_list
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, detect_literal_arg, find_int, first_arg

_LANG = "php"

_RULES = [
    ("py.php.openssl", "PHP openssl_* function", "Cryptography", "info", ["cdxgen:php"]),
    ("py.php.hash", "PHP hash function", "Hash Function", "info", ["cryptoscan:MD5-001", "cryptoscan:SHA2-001"]),
    ("py.php.password", "PHP password hashing", "Key Derivation Function", "info", []),
    ("py.php.sodium", "PHP sodium function", "Cryptography", "info", []),
    ("py.php.mcrypt", "PHP mcrypt function (deprecated)", "Symmetric Encryption", "medium", []),
    ("py.php.library", "PHP crypto library", "Cryptography", "info", []),
    ("py.php.jwt", "PHP JWT library", "Asymmetric Encryption", "info", []),
    ("py.php.random.weak", "PHP weak random function", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.php.tls.verify_bypass", "PHP TLS verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.php.tls", "PHP TLS stream configuration", "Protocol", "info", ["cryptoscan:TLS-002"]),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("php",))

_DIGEST_NAMES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha3-224": "SHA3-224", "sha3-256": "SHA3-256",
    "sha3-384": "SHA3-384", "sha3-512": "SHA3-512", "ripemd160": "RIPEMD-160",
    "whirlpool": "Whirlpool", "sm3": "SM3",
}
_PHP_CIPHER_MAP = {
    "aes-128-cbc": "AES-128-CBC", "aes-192-cbc": "AES-192-CBC", "aes-256-cbc": "AES-256-CBC",
    "aes-128-gcm": "AES-128-GCM", "aes-192-gcm": "AES-192-GCM", "aes-256-gcm": "AES-256-GCM",
    "aes-128-ctr": "AES-128-CTR", "aes-256-ctr": "AES-256-CTR", "aes-128-ecb": "AES-128-ECB",
    "aes-256-ecb": "AES-256-ECB", "aes-128-cfb": "AES-128-CFB", "aes-256-cfb": "AES-256-CFB",
    "aes-128-ofb": "AES-128-OFB", "aes-256-ofb": "AES-256-OFB", "aes-128-ocb": "AES-128-OCB",
    "des-ede3-cbc": "3DES-CBC", "des-ede3": "3DES", "des-cbc": "DES-CBC", "des-ecb": "DES-ECB",
    "bf-cbc": "Blowfish-CBC", "bf-ecb": "Blowfish-ECB", "cast5-cbc": "CAST5-CBC",
    "camellia-128-cbc": "Camellia-128-CBC", "camellia-256-cbc": "Camellia-256-CBC",
    "chacha20": "ChaCha20", "chacha20-poly1305": "ChaCha20-Poly1305", "rc4": "RC4",
    "rc2-cbc": "RC2-CBC", "sm4-cbc": "SM4-CBC",
}
_OPENSSL_ALGO = {
    "OPENSSL_ALGO_MD5": "MD5", "OPENSSL_ALGO_SHA1": "SHA-1", "OPENSSL_ALGO_SHA224": "SHA-224",
    "OPENSSL_ALGO_SHA256": "SHA-256", "OPENSSL_ALGO_SHA384": "SHA-384", "OPENSSL_ALGO_SHA512": "SHA-512",
}


def _php_cipher(name: str | None) -> str | None:
    if not name:
        return None
    low = name.strip().lower()
    if low in _PHP_CIPHER_MAP:
        return _PHP_CIPHER_MAP[low]
    if low.startswith("aes-") or low.startswith("des-") or low.startswith("bf-"):
        return low.upper().replace("BF-", "BLOWFISH-")
    return name


def detect_php(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)

    # openssl_encrypt / decrypt / cipher iv length
    for m in re.finditer(r"\bopenssl_(encrypt|decrypt|cipher_iv_length)\s*\(", masked):
        fn = m.group(1)
        open_pos = m.end() - 1
        # openssl_encrypt(string $data, string $cipher_algo, ...) / openssl_decrypt(...)
        idx = 1 if fn in ("encrypt", "decrypt") else 0
        v = detect_literal_arg(src, open_pos, consts, index=idx)
        raw = _php_cipher(v)
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.php.openssl",
                     functions=["encrypt"] if fn == "encrypt" else (["decrypt"] if fn == "decrypt" else None))
    for m in re.finditer(r"\bopenssl_pkey_new\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        bits = find_int(args, [r"private_key_bits\s*['\"]?\s*=>\s*(\d{3,4})", r"(\d{3,4})"])
        mtype = "RSA"
        if "OPENSSL_KEYTYPE_EC" in args or "OPENSSL_KEYTYPE_EC" in text[m.start():end + 200]:
            mtype = "ECDSA"
        elif "OPENSSL_KEYTYPE_DSA" in args:
            mtype = "DSA"
        elif "OPENSSL_KEYTYPE_DH" in args:
            mtype = "DH"
        add_algo(ctx, src, m.start(), mtype, "py.php.openssl", key_size=bits, functions=["keygen"])
    for m in re.finditer(r"\bopenssl_(sign|verify)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        win = text[m.start():end + 120]
        dig = None
        for tok, d in _OPENSSL_ALGO.items():
            if tok in win:
                dig = d
                break
        if dig:
            add_algo(ctx, src, m.start(), f"RSASSA-PKCS1-v1_5-{dig}", "py.php.openssl", digest=dig,
                     functions=["sign" if m.group(1) == "sign" else "verify"])
        else:
            add_algo(ctx, src, m.start(), "RSA", "py.php.openssl", functions=["sign" if m.group(1) == "sign" else "verify"])
    for m in re.finditer(r"\bopenssl_(public_encrypt|private_decrypt)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        if "OPENSSL_PKCS1_OAEP_PADDING" in args:
            add_algo(ctx, src, m.start(), "RSAES-OAEP", "py.php.openssl", padding="oaep",
                     functions=["encrypt" if "public" in m.group(1) else "decrypt"])
        else:
            add_algo(ctx, src, m.start(), "RSAES-PKCS1-v1_5", "py.php.openssl", padding="pkcs1v15",
                     functions=["encrypt" if "public" in m.group(1) else "decrypt"])
    for m in re.finditer(r"\bopenssl_digest\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        if v and v.lower().replace("-", "") in {k.replace("-", ""): k for k in _DIGEST_NAMES}:
            add_algo(ctx, src, m.start(), _DIGEST_NAMES.get(v.lower(), v), "py.php.openssl", functions=["digest"])
        elif v:
            add_algo(ctx, src, m.start(), v, "py.php.openssl", functions=["digest"])

    # hash / hash_hmac / hash_pbkdf2 / hash_hkdf
    for m in re.finditer(r"(?<![\w>])hash\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        if v and v.lower() in _DIGEST_NAMES:
            add_algo(ctx, src, m.start(), _DIGEST_NAMES[v.lower()], "py.php.hash", functions=["digest"])
    for m in re.finditer(r"\bhash_hmac\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        dig = _DIGEST_NAMES.get((v or "").lower())
        raw = f"HMAC-{dig}" if dig else "HMAC"
        add_algo(ctx, src, m.start(), raw, "py.php.hash", digest=dig, functions=["tag"])
    for m in re.finditer(r"\bhash_pbkdf2\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        dig = _DIGEST_NAMES.get((v or "").lower())
        add_algo(ctx, src, m.start(), "PBKDF2", "py.php.hash", digest=dig, functions=["keyderive"])
    for m in re.finditer(r"\bhash_hkdf\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        dig = _DIGEST_NAMES.get((v or "").lower())
        add_algo(ctx, src, m.start(), "HKDF", "py.php.hash", digest=dig, functions=["keyderive"])
    for m in re.finditer(r"\b(md5|md5_file|sha1|sha1_file)\s*\(", masked):
        add_algo(ctx, src, m.start(), {"md5": "MD5", "md5_file": "MD5", "sha1": "SHA-1", "sha1_file": "SHA-1"}[m.group(1)],
                 "py.php.hash", functions=["digest"])

    # password_hash / crypt
    for m in re.finditer(r"\bpassword_hash\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        raw = "bcrypt"
        if "PASSWORD_ARGON2ID" in args:
            raw = "Argon2id"
        elif "PASSWORD_ARGON2I" in args:
            raw = "Argon2i"
        elif "PASSWORD_BCRYPT" in args or "PASSWORD_DEFAULT" in args:
            raw = "bcrypt"
        add_algo(ctx, src, m.start(), raw, "py.php.password", functions=["keyderive"])
    for m in re.finditer(r"(?<![\w>])crypt\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        # scheme often literal $2y$ etc or CRYPT_* constant
        raw = None
        if "CRYPT_BLOWFISH" in args or "$2y$" in args or "$2a$" in args:
            raw = "bcrypt"
        elif "CRYPT_SHA256" in args:
            raw = "SHA-256"
        elif "CRYPT_SHA512" in args:
            raw = "SHA-512"
        elif "CRYPT_MD5" in args:
            raw = "MD5"
        elif "CRYPT_STD_DES" in args:
            raw = "DES"
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.php.password", functions=["keyderive"])

    # sodium_*
    sodium_map = [
        ("sodium_crypto_secretbox", "XSalsa20-Poly1305"),
        ("sodium_crypto_stream_chacha20", "ChaCha20"),
        ("sodium_crypto_stream_xchacha20", "XChaCha20"),
        ("sodium_crypto_stream_salsa20", "Salsa20"),
        ("sodium_crypto_aead_aes256gcm", "AES-256-GCM"),
        ("sodium_crypto_aead_xchacha20poly1305_ietf", "XChaCha20-Poly1305"),
        ("sodium_crypto_aead_chacha20poly1305_ietf", "ChaCha20-Poly1305"),
        ("sodium_crypto_aead_chacha20poly1305", "ChaCha20-Poly1305"),
        ("sodium_crypto_sign_ed25519", "Ed25519"),
        ("sodium_crypto_sign_ed448", "Ed448"),
        ("sodium_crypto_sign", "Ed25519"),
        ("sodium_crypto_scalarmult", "X25519"),
        ("sodium_crypto_kx", "X25519"),
        ("sodium_crypto_box", "X25519"),
        ("sodium_crypto_pwhash", "Argon2id"),
        ("sodium_crypto_generichash", "BLAKE2b-256"),
        ("sodium_crypto_kdf", "BLAKE2b-256"),
        ("sodium_crypto_auth", "HMAC-SHA-512"),
    ]
    for prefix, raw in sodium_map:
        for m in re.finditer(rf"\b{prefix}[A-Za-z0-9_]*\s*\(", masked):
            add_algo(ctx, src, m.start(), raw, "py.php.sodium")
            break

    # mcrypt (deprecated)
    mcrypt_map = {"rijndael-128": "AES-128", "rijndael-192": "AES-192", "rijndael-256": "AES-256",
                  "des": "DES", "tripledes": "3DES", "blowfish": "Blowfish", "arcfour": "RC4",
                  "twofish": "Twofish", "cast-256": "CAST5", "serpent": "Serpent", "xtea": "XTEA"}
    for m in re.finditer(r"\bmcrypt_(encrypt|decrypt|module_open)\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        raw = mcrypt_map.get((v or "").lower(), v)
        if raw:
            meta = registry.canonicalize_algorithm(raw)
            if meta.get("name") == "unknown":
                meta["name"] = raw
            add_algo(ctx, src, m.start(), None, "py.php.mcrypt", meta=meta,
                     severity="medium", properties={"pycbom:deprecated": "mcrypt"})

    # weak random
    for m in re.finditer(r"(?<![\w>])(rand|mt_rand|mt_srand|srand|uniqid|lcg_value)\s*\(", masked):
        before_call = masked[max(0, m.start() - 40):m.start()]
        if re.search(r"\bfunction\s+(?:&\s*)?$", before_call):
            continue
        ctx.add_finding(
            rule_id="py.php.random.weak", message=f"PHP {m.group(1)}() is not cryptographically secure",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use random_bytes() or random_int().",
        )

    # stream context TLS / curl
    for m in re.finditer(r"\bstream_context_create\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        if re.search(r"verify_peer\s*['\"]?\s*=>\s*false|verify_peer_name\s*['\"]?\s*=>\s*false", args):
            ctx.add_finding(
                rule_id="py.php.tls.verify_bypass", message="PHP stream SSL context disables peer verification",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="call", location=make_location(src, m.start()),
            )
        for vm in re.finditer(r"STREAM_CRYPTO_METHOD_(SSL|TLS)(?:_CLIENT|_SERVER)?(?:_(v1|v1_1|v1_2|v1_3))?", args):
            weak = vm.group(1) == "SSL" or vm.group(2) in ("v1", "v1_1")
            ver = {"v1": "1.0", "v1_1": "1.1", "v1_2": "1.2", "v1_3": "1.3"}.get(vm.group(2))
            ctx.add_protocol("tls", version=ver, location=make_location(src, m.start(), symbol=vm.group(0)),
                             rule_id="py.php.tls", message=f"PHP crypto_method {vm.group(0)}",
                             severity="medium" if weak else "info", evidence_kind="protocol-config")
    for m in re.finditer(r"\bcurl_setopt\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        if re.search(r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*0\b", args, re.I):
            ctx.add_finding(
                rule_id="py.php.tls.verify_bypass", message="PHP cURL disables TLS verification",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="call", location=make_location(src, m.start()),
            )
        sm = re.search(r"CURLOPT_SSLVERSION\s*,\s*(CURL_SSLVERSION_[A-Z0-9_]+)", args)
        if sm:
            tag = sm.group(1)
            weak = any(x in tag for x in ("SSLv2", "SSLv3", "TLSv1_0", "TLSv1_1"))
            ver = "1.0" if tag.endswith("TLSv1") else ("1.1" if "1_1" in tag else ("1.2" if "1_2" in tag else ("1.3" if "1_3" in tag else None)))
            ctx.add_protocol("tls", version=ver, location=make_location(src, m.start(), symbol=tag),
                             rule_id="py.php.tls", message=f"PHP cURL SSL version {tag}",
                             severity="medium" if weak else "info", evidence_kind="protocol-config")

    # global TLS constants / protocol version literals in PHP code
    for m in re.finditer(r"\bSTREAM_CRYPTO_METHOD_(SSL|TLS)(?:_CLIENT|_SERVER)?(?:_(v1|v1_1|v1_2|v1_3))?\b|\bCURL_SSLVERSION_(?:SSLv2|SSLv3|TLSv1(?:_0|_1|_2|_3)?|DEFAULT|LAST)\b", masked):
        tag = m.group(0)
        ver = None
        if m.group(1) == "TLS" and m.group(2):
            ver = {"v1": "1.0", "v1_1": "1.1", "v1_2": "1.2", "v1_3": "1.3"}.get(m.group(2))
        elif "TLSv1_0" in tag:
            ver = "1.0"
        elif "TLSv1_1" in tag:
            ver = "1.1"
        elif "TLSv1_2" in tag:
            ver = "1.2"
        elif "TLSv1_3" in tag:
            ver = "1.3"
        elif "TLSv1" in tag:
            ver = "1.0"
        weak = tag in ("STREAM_CRYPTO_METHOD_SSL", "STREAM_CRYPTO_METHOD_SSL_CLIENT", "STREAM_CRYPTO_METHOD_SSL_SERVER") or ver in ("1.0", "1.1") or "SSLv" in tag
        ctx.add_protocol("tls", version=ver, location=make_location(src, m.start(), symbol=tag),
                         rule_id="py.php.tls", message=f"PHP TLS protocol constant {tag}",
                         severity="medium" if weak else "info", evidence_kind="protocol-config")

    # Algorithm literals used in PHP arrays / constants / TLS maps (e.g. DigestAuth table, TlsGroups)
    for lit in src.literals:
        raw = lit.value.strip()
        if not raw or len(raw) > 48:
            continue
        low = raw.lower()
        before = text[max(0, lit.start - 12):lit.start]
        after = text[lit.end:lit.end + 12]
        code_ctx = any(x in before for x in ("=>", "=", "(", ",")) or any(x in after for x in ("=>", "="))
        if not code_ctx:
            continue
        # TLS version string literals (tlsv1, tlsv1.0, tlsv10, tlsv1_2, sslv3, ...)
        vm = re.fullmatch(r"(tls|ssl)v?(\d(?:[._]\d)?|\d{2})", low)
        if vm:
            if low.startswith("ssl"):
                ver = None
                weak = True
            else:
                raw_num = vm.group(2)
                compact_num = raw_num.replace(".", "").replace("_", "")
                if compact_num == "1":
                    ver = "1.0"
                elif compact_num in ("10", "11", "12", "13"):
                    ver = f"{compact_num[0]}.{compact_num[1]}"
                elif raw_num in ("1.0", "1.1", "1.2", "1.3"):
                    ver = raw_num
                else:
                    ver = None
                weak = ver in ("1.0", "1.1")
            ctx.add_protocol("tls", version=ver, location=make_location(src, lit.start, symbol=raw),
                             rule_id="py.php.tls", message=f"PHP TLS version literal {raw!r}",
                             severity="medium" if weak else "info", evidence_kind="protocol-config")
            continue
        dk = low.replace("-", "").replace("_", "")
        if dk in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512256", "sha3224", "sha3256", "sha3384", "sha3512"):
            named = {"md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
                     "sha512": "SHA-512", "sha512256": "SHA-512/256", "sha3224": "SHA3-224", "sha3256": "SHA3-256",
                     "sha3384": "SHA3-384", "sha3512": "SHA3-512"}[dk]
            add_algo(ctx, src, lit.start, named, "py.php.hash", functions=["digest"])
            continue
        if re.fullmatch(r"ml[-_]?kem[-_]?(512|768|1024)", low):
            bits = re.search(r"(512|768|1024)", low).group(1)
            add_algo(ctx, src, lit.start, f"ML-KEM-{bits}", "py.php.library", functions=["keygen"])
            continue
        if re.fullmatch(r"(ml[-_]?dsa[-_]?)?(44|65|87)", low) and ("ml" in low):
            bits = re.search(r"(44|65|87)", low).group(1)
            add_algo(ctx, src, lit.start, f"ML-DSA-{bits}", "py.php.library", functions=["sign", "verify"])
            continue
        if low in ("bcrypt", "bcrypt2y", "argon2", "argon2id", "argon2i", "scrypt"):
            raw = {"bcrypt2y": "bcrypt"}.get(low, raw)
            add_algo(ctx, src, lit.start, raw, "py.php.password", functions=["keyderive"])
            continue
        # Full cipher-method names (e.g. config values such as "aes-256-gcm").
        if re.fullmatch(r"(?:aes-\d{3}-(?:cbc|gcm|ctr|ecb|cfb|ofb|ocb)|des-ede3(?:-cbc)?|des-cbc|"
                        r"bf-(?:cbc|ecb)|cast5-cbc|camellia-\d{3}-cbc|chacha20(?:-poly1305)?|"
                        r"rc2-cbc|sm4-cbc)", low):
            mapped = _php_cipher(raw)
            add_algo(ctx, src, lit.start, mapped, "py.php.library",
                     functions=["encrypt", "decrypt"])
            continue
        # Bare ambiguous names ("des", "aes", "rc4") must have a crypto context
        # (avoid localization strings such as Catalan 'des').
        if low in ("aes", "tripledes", "3des", "rc4", "chacha20", "twofish", "camellia", "sm4", "serpent"):
            key_ctx = re.search(r"(?:cipher|algo|method|hash|digest|tls|crypto)[\w'\"]*\s*[=:>]\s*$", before, re.I)
            if not key_ctx:
                continue
            add_algo(ctx, src, lit.start, {"tripledes": "3DES"}.get(low, raw), "py.php.library")
            continue
        # TLS group / curve names (secp256r1, x25519, X25519MLKEM768, ...)
        if low.startswith(("secp", "x25519", "x448", "p-256", "p-384", "p-521", "prime256", "mlkem", "secp")):
            groups = parse_group_list(raw)
            for g in groups:
                for part in g.get("parts", []):
                    add_algo(ctx, src, lit.start, part, "py.php.library",
                             curve=g.get("curve"), functions=["keyderive"])
                if g.get("combiner"):
                    add_algo(ctx, src, lit.start, "combiner", "py.php.library", functions=["keyderive"])

    # crypto implementation classes (e.g. phpseclib source files)
    php_class_tokens = [
        ("chacha20poly1305", "ChaCha20-Poly1305"), ("xchacha20", "XChaCha20"), ("chacha20", "ChaCha20"),
        ("shake128", "SHAKE128"), ("shake256", "SHAKE256"), ("sha3", "SHA3-256"),
        ("mlkem", "ML-KEM-768"), ("mldsa", "ML-DSA-44"),
        ("tripledes", "3DES"), ("blowfish", "Blowfish"),
        ("twofish", "Twofish"), ("poly1305", "Poly1305"), ("salsa20", "Salsa20"),
        ("ed25519", "Ed25519"), ("ed448", "Ed448"), ("x25519", "X25519"), ("x448", "X448"),
        ("sha512", "SHA-512"), ("sha256", "SHA-256"), ("sha384", "SHA-384"), ("sha1", "SHA-1"),
        ("md5", "MD5"), ("argon2", "Argon2id"), ("bcrypt", "bcrypt"), ("scrypt", "scrypt"),
        ("pbkdf2", "PBKDF2"), ("aes", "AES"), ("des", "DES"), ("rc2", "RC2"), ("rc4", "RC4"),
        ("rsa", "RSA"), ("ecdsa", "ECDSA"), ("curve25519", "X25519"), ("dh", "DH"),
    ]
    for m in re.finditer(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
        cname = m.group(1)
        low = cname.lower()
        seg = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", cname).lower()
        if not any(tag in low for tag in ("cipher", "hash", "crypto", "rsa", "ecdsa", "des", "aes",
                                          "rc2", "rc4", "salsa", "chacha", "poly", "curve", "dh", "blow",
                                          "twofish", "argon", "bcrypt", "pwhash", "pbkdf", "scrypt")):
            continue
        for tok, raw in php_class_tokens:
            if tok in low:
                if tok in ("des", "dh", "rsa", "aes", "rc2", "rc4", "sm4", "x448", "md5") and not re.search(
                        rf"(?:^|_){re.escape(tok)}(?:_|$)", seg):
                    continue
                fn = ["digest"] if raw in ("MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512") else (
                    ["tag"] if raw == "Poly1305" else None)
                add_algo(ctx, src, m.start(), raw, "py.php.library", functions=fn)
                if raw == "ChaCha20-Poly1305":
                    add_algo(ctx, src, m.start(), "Poly1305", "py.php.library", functions=["tag"])
                break

    # SHAKE extendable-output functions (sodium_compat/keccak implementations)
    for sm in re.finditer(r"\b(shake128|shake256)\b", masked, re.I):
        raw = sm.group(1).upper()
        add_algo(ctx, src, sm.start(), raw, "py.php.library", functions=["digest"])
    # JOSE algorithm labels used by PHP JWT/JWE libraries (web-token/jwt-framework etc.)
    from ..crypto.registry import expand_jose_label

    _php_jose_re = re.compile(
        r"\b(?:A(?:128|192|256)(?:GCMKW|GCM|KW|CBC-HS(?:256|384|512))|"
        r"PBES2-HS(?:256|384|512)\+A(?:128|192|256)KW|ECDH-ES(?:\+A(?:128|192|256)KW)?)\b",
        re.I,
    )
    _php_seen_jose: set[str] = set()
    for m in _php_jose_re.finditer(masked):
        lab = m.group(0).upper()
        if not lab.startswith("ECDH-ES") and not re.match(r"^(?:A\d{3}|PBES2-HS)", lab):
            continue
        if lab in _php_seen_jose:
            continue
        _php_seen_jose.add(lab)
        for meta in expand_jose_label(lab):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.php.jwt", meta=meta,
                         functions=["encrypt", "decrypt"])
    for lit in src.literals:
        v = lit.value.strip().upper()
        if re.fullmatch(r"A(?:128|192|256)(?:GCMKW|GCM|KW|CBC-HS(?:256|384|512))", v) or re.fullmatch(
            r"PBES2-HS(?:256|384|512)\+A(?:128|192|256)KW", v
        ):
            if v in _php_seen_jose:
                continue
            _php_seen_jose.add(v)
            for meta in expand_jose_label(v):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, lit.start, None, "py.php.jwt", meta=meta,
                             functions=["encrypt", "decrypt"])

    # Poly1305 identifier used by Salsa20/ChaCha20 implementations (phpseclib etc.)
    pm = re.search(r"\b[Pp]oly1305\w*", masked)
    if pm:
        add_algo(ctx, src, pm.start(), "Poly1305", "py.php.library", functions=["tag"])

    # phpseclib / library classes
    if "phpseclib" in text:
        for m in re.finditer(r"\b(AES|RSA|DES|TripleDES|Blowfish|Twofish|RC4|EC)\s*::\s*(?:newInstance|createKey|create|load)\s*\(", masked):
            raw = {"AES": "AES", "RSA": "RSA", "DES": "DES", "TripleDES": "3DES", "Blowfish": "Blowfish",
                   "Twofish": "Twofish", "RC4": "RC4", "EC": "ECDSA"}[m.group(1)]
            add_algo(ctx, src, m.start(), raw, "py.php.library", functions=["keygen"] if m.group(1) in ("RSA", "EC") else None)
    if "defuse" in text.lower() or "Crypto::encrypt" in text or "Crypto::decrypt" in text:
        for m in re.finditer(r"\bCrypto\s*::\s*(encrypt|decrypt)\s*\(", masked):
            add_algo(ctx, src, m.start(), "AES-256-CBC", "py.php.library", properties={"pycbom:scheme": "defuse/php-encryption"})
            add_algo(ctx, src, m.start(), "HMAC-SHA-256", "py.php.library", properties={"pycbom:scheme": "defuse/php-encryption"})
    for m in re.finditer(r"\b(?:Crypt|Hash)\s*::\s*(encryptString|decryptString|encrypt|decrypt|make|check)\s*\(", masked):
        if "encrypt" in m.group(1) or "decrypt" in m.group(1):
            add_algo(ctx, src, m.start(), "AES-256-CBC", "py.php.library", properties={"pycbom:scheme": "Laravel encrypter"})
            add_algo(ctx, src, m.start(), "HMAC-SHA-256", "py.php.library", properties={"pycbom:scheme": "Laravel encrypter"})
        elif m.group(1) in ("make", "check"):
            add_algo(ctx, src, m.start(), "bcrypt", "py.php.library", functions=["keyderive"])

    # firebase/php-jwt and lcobucci JWT
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\bJWT\s*::\s*(encode|decode)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        labels: list[str] = []
        for lm in re.finditer(r"['\"](HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)['\"]", args):
            labels.append(lm.group(1))
        if not labels and m.group(1) == "encode":
            labels = ["HS256"]
        for lab in dict.fromkeys(labels):
            for meta in expand_jose_label(lab):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, m.start(), None, "py.php.jwt", meta=meta,
                             functions=["sign"] if m.group(1) == "encode" else ["verify"])
    for m in re.finditer(r"(?:Hmac|Rsa|Ecdsa)\\Sha(256|384|512)\b", masked):
        prefix = "H" if "Hmac" in m.group(0) else ("R" if "Rsa" in m.group(0) else "E")
        label = f"{prefix}S{m.group(1)}"
        for meta in expand_jose_label(label):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.php.jwt", meta=meta, functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:Typed|Eddsa|Hmac|Rsa|Ecdsa)\\Signer\b|\bSigner\\(?:Hmac|Rsa|Ecdsa)\\Sha(256|384|512)", masked):
        pass
