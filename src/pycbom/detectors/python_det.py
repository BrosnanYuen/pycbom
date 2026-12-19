"""Python source detector."""

from __future__ import annotations

import re
from typing import Any

from ..crypto import registry
from ..crypto.tls import parse_openssl_cipher_list
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, detect_literal_arg, first_arg, find_int

_LANG = "python"

# --- rule registration ------------------------------------------------------

_RULES = [
    ("py.python.hashlib", "Python hashlib digest", "Hash Function", "info", ["cryptoscan:MD5-001", "cryptoscan:SHA1-001", "cryptoscan:SHA2-001", "cryptoscan:HASH-SHA3-001", "cryptoscan:HASH-SHAKE-001", "cryptoscan:HASH-BLAKE2-001", "cryptoscan:HASH-BLAKE3-001"]),
    ("py.python.hmac", "Python hmac", "Message Authentication Code", "info", ["cryptoscan:MAC-HMAC-SHA2-001", "cryptoscan:MAC-HMAC-SHA1-001", "cryptoscan:MAC-HMAC-MD5-001"]),
    ("py.python.hashlib.kdf", "Python hashlib KDF", "Key Derivation Function", "info", ["cryptoscan:KDF-PBKDF2-001", "cryptoscan:KDF-SCRYPT-001"]),
    ("py.python.cryptography", "pyca cryptography primitive", "Cryptography", "info", ["sonar:python.pyca", "cdxgen:python"]),
    ("py.python.pycryptodome", "pycryptodome primitive", "Cryptography", "info", ["sonar:python.pycryptodome"]),
    ("py.python.nacl", "PyNaCl primitive", "Cryptography", "info", ["cdxgen:python"]),
    ("py.python.passlib", "passlib password hashing", "Key Derivation Function", "info", []),
    ("py.python.argon2", "Argon2 password hashing", "Key Derivation Function", "info", ["cryptoscan:KDF-ARGON2-001"]),
    ("py.python.bcrypt", "bcrypt password hashing", "Key Derivation Function", "info", ["cryptoscan:KDF-BCRYPT-001"]),
    ("py.python.jwt", "Python JWT signing/verification", "Asymmetric Encryption", "info", ["cdxgen:js.jose"]),
    ("py.python.paramiko", "Paramiko SSH/crypto", "Cryptography", "info", []),
    ("py.python.ssl.protocol", "Python ssl TLS protocol configuration", "Protocol", "info", ["cryptoscan:TLS-001", "cryptoscan:TLS-002"]),
    ("py.python.ssl.verify_bypass", "Python TLS certificate validation disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.python.random.weak", "Non-cryptographic random module", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.python.subprocess.openssl", "OpenSSL command via subprocess", "Cryptography", "info", ["cryptoscan:LIB-OPENSSL-001"]),
    ("py.python.import", "Python crypto library import", "Library Import", "low", ["cryptoscan:LIB-PY-001"]),
    ("py.python.paramiko.autoadd", "Paramiko automatic host key policy", "Configuration", "medium", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.python.pqc", "Post-quantum cryptography usage", "Post-Quantum Cryptography", "info", ["cryptoscan:PQC-MLKEM-001", "cryptoscan:PQC-MLDSA-001", "cryptoscan:PQC-SLHDSA-001", "cryptoscan:PQC-XMSS-001", "cryptoscan:PQC-LMS-001", "cryptoscan:HYBRID-001"]),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(
        _rid, _title, language=_LANG, category=_cat, severity=_sev,
        parity_refs=_parity, tags=("python",),
    )


_HASHLIB_ALIASES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
    "shake_128": "SHAKE128", "shake_256": "SHAKE256", "blake2b": "BLAKE2b-256",
    "blake2s": "BLAKE2s-256",
}

_CRYPTO_HASH_CLASSES = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
    "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "BLAKE2b": "BLAKE2b-256",
    "BLAKE2s": "BLAKE2s-256", "SM3": "SM3",
}

_PYCRYPTODOME_CIPHERS = {
    "AES": "AES", "DES": "DES", "DES3": "3DES", "ARC2": "RC2", "ARC4": "RC4",
    "Blowfish": "Blowfish", "CAST": "CAST5", "ChaCha20": "ChaCha20",
    "ChaCha20_Poly1305": "ChaCha20-Poly1305", "PKCS1_OAEP": "RSAES-OAEP",
    "PKCS1_v1_5": "RSAES-PKCS1-v1_5", "Salsa20": "Salsa20",
    "AES128": "AES", "AES256": "AES",
}


def detect_python(ctx: DetectionContext, src) -> None:
    masked = src.masked
    consts = const_strings(src)
    has_hashlib = "hashlib" in masked
    has_cryptography = "cryptography" in src.text or "hazmat" in masked

    # hashlib.<algo>(...) and hashlib.new("alg")
    for m in re.finditer(r"\bhashlib\s*\.\s*([A-Za-z0-9_]+)\s*\(", masked):
        fn = m.group(1)
        open_pos = m.end() - 1
        if fn in _HASHLIB_ALIASES:
            add_algo(ctx, src, m.start(), _HASHLIB_ALIASES[fn], "py.python.hashlib",
                     functions=["digest"], symbol=f"hashlib.{fn}")
        elif fn == "new":
            val = detect_literal_arg(src, open_pos, consts)
            if val:
                add_algo(ctx, src, m.start(), val, "py.python.hashlib", functions=["digest"],
                         symbol=f"hashlib.new({val!r})")
        elif fn == "pbkdf2_hmac":
            args, _, _ = call_args(src, open_pos)
            dig = arg_value(first_arg(args, 0), consts) or "SHA-1"
            add_algo(ctx, src, m.start(), "PBKDF2", "py.python.hashlib.kdf",
                     digest=dig, functions=["keyderive"], symbol="hashlib.pbkdf2_hmac")
        elif fn == "scrypt":
            add_algo(ctx, src, m.start(), "scrypt", "py.python.hashlib.kdf",
                     functions=["keyderive"], symbol="hashlib.scrypt")
        elif fn == "file_digest":
            pass

    # hashlib.<algo> references used as callables/attributes (e.g. hashlib.sha512 = ...)
    for m in re.finditer(r"\bhashlib\s*\.\s*([A-Za-z0-9_]+)\b", masked):
        fn = m.group(1)
        if fn in _HASHLIB_ALIASES:
            add_algo(ctx, src, m.start(), _HASHLIB_ALIASES[fn], "py.python.hashlib",
                     functions=["digest"], symbol=f"hashlib.{fn}")

    # hashlib alias imports: from hashlib import md5; md5(...)
    if has_hashlib:
        _hash_imports: dict[str, str] = {}
        _pbkdf2_imports: set[str] = set()
        for m_imp in re.finditer(r"from\s+hashlib\s+import\s+([^\n]+)", masked):
            for _part in m_imp.group(1).split(","):
                _part = _part.strip()
                if not _part:
                    continue
                if " as " in _part:
                    _orig, _local = [x.strip() for x in _part.split(" as ", 1)]
                else:
                    _orig = _local = _part
                if _orig in _HASHLIB_ALIASES:
                    _hash_imports[_local] = _HASHLIB_ALIASES[_orig]
                elif _orig == "pbkdf2_hmac":
                    _pbkdf2_imports.add(_local)
        for _local, _raw in _hash_imports.items():
            for call in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\(", masked):
                add_algo(ctx, src, call.start(), _raw, "py.python.hashlib",
                         functions=["digest"], symbol=f"{_local}()")
        for _local in sorted(_pbkdf2_imports):
            for call in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\(", masked):
                _args, _, _ = call_args(src, call.end() - 1)
                _dig = arg_value(first_arg(_args, 0), consts) or "SHA-1"
                add_algo(ctx, src, call.start(), "PBKDF2", "py.python.hashlib.kdf",
                         digest=_dig, functions=["keyderive"], symbol=f"{_local}()")
        m_imp2 = re.search(r"import\s+hashlib\s+as\s+([A-Za-z_]\w*)", masked)
        if m_imp2:
            alias = m_imp2.group(1)
            for m in re.finditer(rf"\b{re.escape(alias)}\s*\.\s*([A-Za-z0-9_]+)\s*\(", masked):
                fn = m.group(1)
                if fn in _HASHLIB_ALIASES:
                    add_algo(ctx, src, m.start(), _HASHLIB_ALIASES[fn], "py.python.hashlib",
                             functions=["digest"])

    # hmac.new(key, msg, digestmod=hashlib.sha256) or hmac.new(key, msg, 'sha256')
    for m in re.finditer(r"\bhmac\s*\.\s*(?:new|digest)\s*\(", masked):
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        dig = None
        dm = re.search(r"\b(?:hashlib\.)?(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512|shake_128|shake_256|blake2b|blake2s)\b", args)
        if dm:
            dig = _HASHLIB_ALIASES.get(dm.group(1))
        if dig is None:
            parts = [p.strip() for p in re.split(r",(?![^()]*\))", args)]
            for p in parts[2:]:
                v = arg_value(p, consts)
                if v and ("sha" in v.lower() or "md5" in v.lower()):
                    dig = v if v.upper().startswith(("SHA", "MD5")) else v.upper()
        name = "HMAC" if not dig else f"HMAC-{dig}"
        add_algo(ctx, src, m.start(), name, "py.python.hmac", functions=["tag"],
                 digest=dig, symbol="hmac.new")

    # --- ssl / TLS ---------------------------------------------------------
    for m in re.finditer(r"\bssl\s*\.\s*SSLContext\s*\(", masked):
        open_pos = m.end() - 1
        args, _, _ = call_args(src, open_pos)
        ver = None
        if "PROTOCOL_TLSv1_1" in args:
            ver = "1.1"
        elif "PROTOCOL_TLSv1" in args and "PROTOCOL_TLSv1_" not in args:
            ver = "1.0"
        elif "PROTOCOL_TLSv1_2" in args or "PROTOCOL_TLS_CLIENT" in args or "PROTOCOL_TLS_SERVER" in args or "PROTOCOL_TLS" in args:
            ver = "1.2"
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol="ssl.SSLContext"),
            rule_id="py.python.ssl.protocol",
            message=f"Python ssl.SSLContext configured{f' with TLS {ver}' if ver else ''}",
            severity="medium" if ver in ("1.0", "1.1") else "info",
            evidence_kind="protocol-config",
            remediation="Use TLS 1.2+ (prefer TLS 1.3) and ssl.create_default_context()." if ver in ("1.0", "1.1") else None,
        )
    for m in re.finditer(r"\bverify_mode\s*=\s*ssl\s*\.\s*CERT_NONE\b|\bcheck_hostname\s*=\s*False\b|\bssl\s*\.\s*CERT_NONE\b", masked):
        ctx.add_finding(
            rule_id="py.python.ssl.verify_bypass",
            message="TLS certificate verification disabled in Python ssl/requests",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="call", location=make_location(src, m.start(), symbol="ssl.CERT_NONE"),
            remediation="Do not disable certificate verification.",
            references=("https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",),
        )
    for m in re.finditer(r"\b(?:requests|httpx|session|client|s)\s*\.\s*(?:get|post|put|delete|patch|request|head|Session)\s*\(", masked):
        open_pos = m.end() - 1
        args, _, _ = call_args(src, open_pos)
        if re.search(r"\bverify\s*=\s*False\b", args):
            ctx.add_finding(
                rule_id="py.python.ssl.verify_bypass", message="requests/httpx call disables TLS verification",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="call", location=make_location(src, m.start()),
            )
    for m in re.finditer(r"\bssl\s*\.\s*(TLSVersion\s*\.\s*)?(TLSv1(?:_[123])?|SSLv3)\b", masked):
        ver = m.group(2)
        if ver in ("SSLv3",):
            add_ver = "unknown"
        else:
            add_ver = {"TLSv1": "1.0", "TLSv1_1": "1.1", "TLSv1_2": "1.2", "TLSv1_3": "1.3"}.get(ver, None)
        if add_ver:
            ctx.add_protocol(
                "tls", version=add_ver, location=make_location(src, m.start(), symbol=m.group(0)),
                rule_id="py.python.ssl.protocol",
                message=f"TLS version {add_ver} referenced in Python code",
                severity="medium" if add_ver in ("1.0", "1.1") else "info",
                evidence_kind="protocol-config",
            )

    # TLS cipher suite/lists in Python source (ssl.SSLContext.set_ciphers
    # arguments and explicit cipher-list literals such as mitmproxy defaults).
    # Reject prose/help strings that merely mention an algorithm name.
    def _looks_like_cipher_literal(value: str) -> bool:
        if not value or len(value) > 2048 or "\n" in value or "-----BEGIN" in value:
            return False
        if not re.search(r"(?:TLS_|SSL_|ECDHE|DHE|ECDH|AES\d|CHACHA20|RC4|3DES|DES_CBC|CAMELLIA|ARIA)", value):
            return False
        tokens = [t for t in re.split(r"[:,\s]+", value.strip()) if t]
        if not tokens:
            return False
        suite_marker = False
        for tok in tokens:
            core = tok.lstrip("!-+@")
            up = core.upper()
            if not core:
                continue
            if up in ("HIGH", "MEDIUM", "LOW", "DEFAULT", "ALL", "COMPLEMENTOFDEFAULT",
                      "COMPLEMENTOFALL", "STRENGTH") or up.startswith("SECLEVEL="):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.+\-/=]+", core):
                return False
            if re.fullmatch(r"(?:TLS|SSL)_[A-Z0-9_]+", up):
                suite_marker = True
                continue
            if re.match(r"^(?:ECDHE|DHE|ECDH|SRP|PSK|AES|ARIA|CAMELLIA|CHACHA20|3DES|DES|RC4|RSA)", up) \
                    and re.search(r"[-_+]", core) and re.search(r"\d", core):
                suite_marker = True
                continue
            if re.fullmatch(r"(?:AES|ARIA|CAMELLIA)(?:128|192|256)", up):
                continue
            return False
        return suite_marker

    _seen_py_cipher: set[tuple[int, str]] = set()

    def _add_py_cipher_literal(lit_start: int, value: str) -> None:
        for suite in parse_openssl_cipher_list(value):
            for part in suite.get("parts", []):
                if not part or (lit_start, part) in _seen_py_cipher:
                    continue
                _seen_py_cipher.add((lit_start, part))
                add_algo(ctx, src, lit_start, part, "py.python.ssl.protocol",
                         functions=["keyderive"] if part in ("ECDH", "DH", "X25519") else None)

    # Explicit set_ciphers("…") arguments are always cipher lists.
    for m in re.finditer(r"\.\s*set_ciphers\s*\(", masked):
        _args, _start, _end = call_args(src, m.end() - 1)
        for lit in src.literals_between(_start, _end):
            v = lit.value.strip()
            if v and v.lower() != "none":
                _add_py_cipher_literal(lit.start, v)
    for lit in src.literals:
        v = lit.value.strip()
        if _looks_like_cipher_literal(v):
            _add_py_cipher_literal(lit.start, v)

    # --- cryptography / pyca -----------------------------------------------
    if has_cryptography or "AESGCM" in masked or "Fernet" in masked:
        for m in re.finditer(r"\b(?:hashes\s*\.\s*)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_224|SHA3_256|SHA3_384|SHA3_512|SHAKE128|SHAKE256|BLAKE2b|BLAKE2s|SM3)\s*\(", masked):
            cls = m.group(1)
            if cls in _CRYPTO_HASH_CLASSES:
                add_algo(ctx, src, m.start(), _CRYPTO_HASH_CLASSES[cls], "py.python.cryptography",
                         functions=["digest"], symbol=cls, evidence_kind="call")
        # rsa.generate_private_key(key_size=2048)
        for m in re.finditer(r"\brsa\s*\.\s*generate_private_key\s*\(", masked):
            args, _, _ = call_args(src, m.end() - 1)
            # resolve key_size variable from constants / function defaults
            km = re.search(r"key_size\s*=\s*([A-Za-z_]\w*|\d+)", args)
            bits = None
            if km:
                v = km.group(1)
                bits = int(v) if v.isdigit() else (int(consts[v]) if consts.get(v, "").isdigit() else None)
            if bits is None:
                bits = find_int(args, [r"\bkey_size\s*=\s*(\d{3,5})\b", r"(?<!\d)(\d{3,4})(?!\d)"])
            add_algo(ctx, src, m.start(), "RSA", "py.python.cryptography", key_size=bits,
                     functions=["keygen"], symbol="rsa.generate_private_key")
        for m in re.finditer(r"\brsa\s*\.\s*RSAPublicNumbers\s*\(|\brsa\s*\.\s*RSAPrivateNumbers\s*\(", masked):
            args, _, _ = call_args(src, m.end() - 1)
            bits = find_int(args, [r"(\d{3,4})"])
            add_algo(ctx, src, m.start(), "RSA", "py.python.cryptography", key_size=bits, symbol="rsa numbers")
        for m in re.finditer(r"\bdsa\s*\.\s*generate_private_key\s*\(", masked):
            args, _, _ = call_args(src, m.end() - 1)
            bits = find_int(args, [r"key_size\s*=\s*(\d+)", r"(\d{3,4})"])
            add_algo(ctx, src, m.start(), "DSA", "py.python.cryptography", key_size=bits, functions=["keygen"])
        for m in re.finditer(r"\bec\s*\.\s*generate_private_key\s*\(", masked):
            args, _, _ = call_args(src, m.end() - 1)
            cm = re.search(r"\b(?:ec\s*\.\s*)?(SECP256R1|SECP384R1|SECP521R1|SECP224R1|SECP256K1|SECP192R1|Curve25519|Curve448)\b", args)
            curve = None
            if cm:
                curve = {"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
                         "SECP224R1": "P-224", "SECP256K1": "secp256k1", "SECP192R1": "P-192",
                         "Curve25519": "X25519", "Curve448": "X448"}.get(cm.group(1))
            add_algo(ctx, src, m.start(), "ECDSA", "py.python.cryptography", curve=curve,
                     functions=["keygen"], symbol="ec.generate_private_key")
        # ECDH class / ec.ECDH usage (key agreement)
        ecdh_m = re.search(r"\b(?:ec\s*\.\s*)?ECDH\b", masked)
        if ecdh_m:
            add_algo(ctx, src, ecdh_m.start(), "ECDH", "py.python.cryptography",
                     functions=["keyderive"], symbol="ECDH")
        for m in re.finditer(r"\bec\s*\.\s*ECDSA\s*\(", masked):
            args, _, _ = call_args(src, m.end() - 1)
            dm = re.search(r"\bhashes\s*\.\s*(SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|MD5)\s*\(", args)
            dig = _CRYPTO_HASH_CLASSES.get(dm.group(1)) if dm else None
            name = f"ECDSA-{dig}" if dig else "ECDSA"
            add_algo(ctx, src, m.start(), name, "py.python.cryptography", digest=dig,
                     functions=["sign", "verify"], symbol="ec.ECDSA")
        for cls_name, meta_name in (
            ("Ed25519PrivateKey", "Ed25519"), ("Ed448PrivateKey", "Ed448"),
            ("X25519PrivateKey", "X25519"), ("X448PrivateKey", "X448"),
        ):
            for m in re.finditer(rf"\b{cls_name}\s*\.\s*(\w+)\s*\(", masked):
                add_algo(ctx, src, m.start(), meta_name, "py.python.cryptography",
                         functions=["keygen"] if m.group(1) in ("generate", "from_private_bytes") else ["sign", "verify"])
        for m in re.finditer(r"\b(?:padding\s*\.\s*)?(OAEP|PSS|PKCS1v15)\s*\(", masked):
            kind = m.group(1)
            if kind == "OAEP":
                add_algo(ctx, src, m.start(), "RSAES-OAEP", "py.python.cryptography",
                         functions=["encrypt", "decrypt"], padding="oaep", symbol="padding.OAEP")
            elif kind == "PSS":
                add_algo(ctx, src, m.start(), "RSASSA-PSS", "py.python.cryptography",
                         functions=["sign", "verify"], padding="other")
            else:
                add_algo(ctx, src, m.start(), "RSAES-PKCS1-v1_5", "py.python.cryptography",
                         padding="pkcs1v15", functions=["encrypt", "decrypt"])
        # ciphers: Cipher(algorithms.AES(key), modes.GCM(iv))
        for m in re.finditer(r"\balgorithms\s*\.\s*(AES|AES128|AES256|TripleDES|ARC4|Blowfish|Camellia|CAST5|IDEA|SEED|SM4|ChaCha20)\s*\(", masked):
            cls = m.group(1)
            open_pos = m.end() - 1
            args, start, end = call_args(src, open_pos)
            # look ahead for modes.MODE in the enclosing Cipher(...) call
            tail = src.masked[end:end + 200]
            mm = re.search(r"\bmodes\s*\.\s*(CBC|GCM|ECB|CTR|OFB|CFB|CFB8|CCM|GCMWithTag)\b", tail)
            mode = mm.group(1).lower() if mm else None
            raw = {
                "AES": "AES", "AES128": "AES-128", "AES256": "AES-256", "TripleDES": "3DES",
                "ARC4": "RC4", "Blowfish": "Blowfish", "Camellia": "Camellia", "CAST5": "CAST5",
                "IDEA": "IDEA", "SEED": "SEED", "SM4": "SM4", "ChaCha20": "ChaCha20",
            }.get(cls, cls)
            keysize = None
            if cls == "AES128":
                keysize = 128
            elif cls == "AES256":
                keysize = 256
            ksm = re.search(r"len\s*\(\s*([^)]*key[^)]*)\)", args)
            add_algo(ctx, src, m.start(), raw, "py.python.cryptography", key_size=keysize, mode=mode,
                     symbol=f"algorithms.{cls}")
            if mode in ("gcm", "ccm"):
                # register AEAD variant identity too (AES-GCM is separate from AES)
                add_algo(ctx, src, m.start(), raw, "py.python.cryptography", key_size=keysize, mode=mode,
                         functions=["encrypt", "decrypt"], symbol=f"algorithms.{cls} + modes.{mode.upper()}")
        for m in re.finditer(r"\baead\s*\.\s*(AESGCM|AESCCM|AESGCMSIV|AESOCB3|AESSIV|ChaCha20Poly1305)\s*\(", masked):
            cls = m.group(1)
            open_pos = m.end() - 1
            # key size from same file's generate_key(bit_length=N) call near cls
            key_bits = None
            gm = re.search(rf"{cls}\s*\.\s*generate_key\s*\(([^)]*)\)", src.text)
            if gm:
                key_bits = find_int(gm.group(1), [r"bit_length\s*=\s*(\d+)", r"(\d{{3,4}})"])
            if cls == "AESGCM":
                add_algo(ctx, src, m.start(), "AES", "py.python.cryptography", key_size=key_bits,
                         mode="gcm", functions=["encrypt", "decrypt"], symbol="AESGCM")
            elif cls == "AESCCM":
                add_algo(ctx, src, m.start(), "AES", "py.python.cryptography", key_size=key_bits,
                         mode="ccm", functions=["encrypt", "decrypt"], symbol="AESCCM")
            elif cls == "ChaCha20Poly1305":
                add_algo(ctx, src, m.start(), "ChaCha20-Poly1305", "py.python.cryptography",
                         functions=["encrypt", "decrypt"], symbol="ChaCha20Poly1305")
            else:
                add_algo(ctx, src, m.start(), "AES", "py.python.cryptography", key_size=key_bits,
                         functions=["encrypt", "decrypt"], symbol=cls)
        for cls in ("AESGCM", "AESCCM", "AESGCMSIV", "AESOCB3", "AESSIV", "ChaCha20Poly1305"):
            for m in re.finditer(rf"\b{cls}\b", masked):
                line_start = masked.rfind("\n", 0, m.start()) + 1
                line_prefix = masked[line_start:m.start()]
                if re.match(r"\s*(?:from|import)\s", line_prefix):
                    continue
                # find bit length in a nearby generate_key call or constructor
                win = src.text[max(0, m.start() - 120):m.end() + 200]
                kb = find_int(win, [r"bit_length\s*=\s*(\d{2,4})"])
                if cls == "ChaCha20Poly1305":
                    add_algo(ctx, src, m.start(), "ChaCha20-Poly1305", "py.python.cryptography",
                             functions=["encrypt", "decrypt"], symbol=cls)
                elif cls in ("AESGCM", "AESCCM"):
                    mode = "gcm" if cls == "AESGCM" else "ccm"
                    add_algo(ctx, src, m.start(), "AES", "py.python.cryptography", key_size=kb, mode=mode,
                             functions=["encrypt", "decrypt"], symbol=cls)
                else:
                    add_algo(ctx, src, m.start(), "AES", "py.python.cryptography", key_size=kb,
                             functions=["encrypt", "decrypt"], symbol=cls, properties={"pycbom:scheme": cls})
        for cls, name in (
            ("HKDF", "HKDF"), ("HKDFExpand", "HKDF"), ("PBKDF2HMAC", "PBKDF2"),
            ("Scrypt", "scrypt"), ("KBKDFHMAC", "KBKDF"), ("KBKDFCMAC", "KBKDF"),
            ("ConcatKDFHash", "ConcatKDF"), ("ConcatKDFHMAC", "ConcatKDF"), ("X963KDF", "X963KDF"),
        ):
            for m in re.finditer(rf"\b{cls}\s*\(", masked):
                args, _, _ = call_args(src, m.end() - 1)
                dm = re.search(r"\b(?:hashes\s*\.\s*)?(SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|MD5)\s*\(", args)
                dig = _CRYPTO_HASH_CLASSES.get(dm.group(1)) if dm else None
                add_algo(ctx, src, m.start(), name, "py.python.cryptography", digest=dig,
                         functions=["keyderive"], symbol=cls)
        for cls, name, prim in (
            ("HMAC", "HMAC", "mac"), ("CMAC", "CMAC", "mac"), ("Poly1305", "Poly1305", "mac"),
        ):
            for m in re.finditer(rf"\b{cls}\s*\(", masked):
                args, _, _ = call_args(src, m.end() - 1)
                dm = re.search(r"\b(?:hashes\s*\.\s*)?(SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|MD5)\s*\(", args)
                dig = _CRYPTO_HASH_CLASSES.get(dm.group(1)) if dm else None
                raw = f"HMAC-{dig}" if cls == "HMAC" and dig else name
                add_algo(ctx, src, m.start(), raw, "py.python.cryptography", digest=dig, symbol=cls)
        for m in re.finditer(r"\bFernet\s*\(", masked):
            # Fernet = AES-128-CBC + HMAC-SHA256
            add_algo(ctx, src, m.start(), "AES-128-CBC", "py.python.cryptography",
                     functions=["encrypt", "decrypt"], properties={"pycbom:scheme": "Fernet"})
            add_algo(ctx, src, m.start(), "HMAC-SHA-256", "py.python.cryptography",
                     properties={"pycbom:scheme": "Fernet"})
        for m in re.finditer(r"\b(?:x509\s*\.\s*)?(?:load_pem_x509_certificate|load_der_x509_certificate|CertificateBuilder|CertificateSigningRequestBuilder)\s*\(", masked):
            pass
        for m in re.finditer(r"\b(?:twofactor\s*\.\s*)?(TOTP|HOTP)\s*\(", masked):
            add_algo(ctx, src, m.start(), "HMAC-SHA-1", "py.python.cryptography",
                     functions=["tag", "verify"], properties={"pycbom:scheme": m.group(1)})

    # --- pycryptodome -------------------------------------------------------
    _PYCRYPTODOME_HASH_MAP = {
        "MD5": "MD5", "MD4": "MD4", "MD2": "MD2", "SHA1": "SHA-1", "SHA224": "SHA-224",
        "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
        "SHA3_224": "SHA3-224", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384",
        "SHA3_512": "SHA3-512", "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256",
        "BLAKE2b": "BLAKE2b-256", "BLAKE2s": "BLAKE2s-256", "RIPEMD160": "RIPEMD-160",
    }

    def _pycrypto_digest(args: str) -> str | None:
        dm = re.search(r"\b(MD5|MD4|MD2|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_512)\b", args)
        if dm:
            return _PYCRYPTODOME_HASH_MAP.get(dm.group(1))
        dm = re.search(r"\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha384|sha512)\b", args)
        if dm:
            return _HASHLIB_ALIASES.get(dm.group(1))
        return None

    # alias imports: from Crypto.Cipher import AES, DES as D; AES.new(...)
    for im in re.finditer(r"from\s+(?:Crypto|Cryptodome)\s*\.\s*Cipher\s+import\s+([^\n]+)", masked):
        for _part in im.group(1).split(","):
            _part = _part.strip()
            if not _part or _part.startswith("("):
                continue
            if " as " in _part:
                orig, local = [x.strip() for x in _part.split(" as ", 1)]
            else:
                orig = local = _part
            if orig not in _PYCRYPTODOME_CIPHERS:
                continue
            for cm in re.finditer(rf"(?<![\w.])(?:{re.escape(local)})\s*\.\s*new\s*\(", masked):
                args, _, _ = call_args(src, cm.end() - 1)
                mm = re.search(r"\bMODE_([A-Z0-9_]+)\b", args)
                mode = None
                if mm:
                    mv = mm.group(1).lower()
                    mode = {"gcm": "gcm", "cbc": "cbc", "ecb": "ecb", "ctr": "ctr", "cfb": "cfb", "ofb": "ofb", "ccm": "ccm"}.get(mv)
                raw = _PYCRYPTODOME_CIPHERS.get(orig, orig)
                add_algo(ctx, src, cm.start(), raw, "py.python.pycryptodome", mode=mode, symbol=f"{local}.new")
    # direct Hash / KDF imports: from Cryptodome.Hash import HMAC, SHA1; HMAC.new(...)
    _cryptodome_hash_aliases: dict[str, str] = {}
    _cryptodome_hmac_aliases: set[str] = set()
    _cryptodome_cmac_aliases: set[str] = set()
    for im in re.finditer(r"from\s+(?:Crypto|Cryptodome)\s*\.\s*Hash\s+import\s+([^\n]+)", masked):
        for _part in im.group(1).split(","):
            _part = _part.strip()
            if not _part:
                continue
            if " as " in _part:
                orig, local = [x.strip() for x in _part.split(" as ", 1)]
            else:
                orig = local = _part
            if orig in _PYCRYPTODOME_HASH_MAP:
                _cryptodome_hash_aliases[local] = _PYCRYPTODOME_HASH_MAP[orig]
            elif orig == "HMAC":
                _cryptodome_hmac_aliases.add(local)
            elif orig == "CMAC":
                _cryptodome_cmac_aliases.add(local)
    for _local, _raw in _cryptodome_hash_aliases.items():
        for cm in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\.\s*new\s*\(", masked):
            add_algo(ctx, src, cm.start(), _raw, "py.python.pycryptodome", functions=["digest"],
                     symbol=f"{_local}.new")
    for _local in sorted(_cryptodome_hmac_aliases):
        for cm in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\.\s*new\s*\(", masked):
            _args, _, _ = call_args(src, cm.end() - 1)
            _dig = _pycrypto_digest(_args)
            add_algo(ctx, src, cm.start(), f"HMAC-{_dig}" if _dig else "HMAC",
                     "py.python.hmac", digest=_dig, functions=["tag"], symbol=f"{_local}.new")
    for _local in sorted(_cryptodome_cmac_aliases):
        for cm in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\.\s*new\s*\(", masked):
            add_algo(ctx, src, cm.start(), "CMAC", "py.python.pycryptodome", functions=["tag"],
                     symbol=f"{_local}.new")
    _cryptodome_kdf_aliases: dict[str, str] = {}
    for im in re.finditer(r"from\s+(?:Crypto|Cryptodome)\s*\.\s*Protocol\s*\.\s*KDF\s+import\s+([^\n]+)", masked):
        for _part in im.group(1).split(","):
            _part = _part.strip()
            if not _part:
                continue
            if " as " in _part:
                orig, local = [x.strip() for x in _part.split(" as ", 1)]
            else:
                orig = local = _part
            if orig in ("PBKDF2", "HKDF", "scrypt"):
                _cryptodome_kdf_aliases[local] = orig
    for _local, _orig in _cryptodome_kdf_aliases.items():
        for cm in re.finditer(rf"(?<![\w.]){re.escape(_local)}\s*\(", masked):
            _args, _, _ = call_args(src, cm.end() - 1)
            _dig = _pycrypto_digest(_args)
            if _orig == "PBKDF2" and not _dig:
                _dig = "SHA-1"
            add_algo(ctx, src, cm.start(), _orig, "py.python.pycryptodome",
                     digest=_dig, functions=["keyderive"], symbol=f"{_local}()")
    # Custom AES-CMAC helpers (e.g. impacket.crypto.AES_CMAC)
    for m in re.finditer(r"\b(?:[A-Za-z_][\w]*\s*\.\s*)?(?:AES_CMAC(?:_PRF_128)?|CMAC_PRF_128)\s*\(", masked):
        add_algo(ctx, src, m.start(), "CMAC", "py.python.pycryptodome", functions=["tag"])
    if "Crypto" in masked or "Cryptodome" in masked:
        for m in re.finditer(r"\b(?:Crypto|Cryptodome)\s*\.\s*Cipher\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*new\s*\(", masked):
            cls = m.group(1)
            raw = _PYCRYPTODOME_CIPHERS.get(cls, cls)
            args, _, _ = call_args(src, m.end() - 1)
            mm = re.search(r"\bMODE_([A-Z0-9_]+)\b", args)
            mode = None
            if mm:
                mv = mm.group(1).lower()
                mode = {"gcm": "gcm", "cbc": "cbc", "ecb": "ecb", "ctr": "ctr", "cfb": "cfb", "ofb": "ofb", "ccm": "ccm", "eax": "other", "siv": "other", "ocb": "other"}.get(mv, None)
            add_algo(ctx, src, m.start(), raw, "py.python.pycryptodome", mode=mode, symbol=f"Crypto.Cipher.{cls}")
        for m in re.finditer(r"\b(?:Crypto|Cryptodome)\s*\.\s*Hash\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*new\s*\(", masked):
            cls = m.group(1)
            nm = {
                "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
                "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3_224": "SHA3-224",
                "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
                "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "BLAKE2b": "BLAKE2b-256",
                "BLAKE2s": "BLAKE2s-256", "RIPEMD160": "RIPEMD-160", "HMAC": "HMAC",
                "KMAC128": "KMAC128", "KMAC256": "KMAC256", "CMAC": "CMAC", "Poly1305": "Poly1305",
            }.get(cls, cls)
            add_algo(ctx, src, m.start(), nm, "py.python.pycryptodome", functions=["digest"], symbol=f"Crypto.Hash.{cls}")
        for m in re.finditer(r"\b(?:Crypto|Cryptodome)\s*\.\s*(?:PublicKey\s*\.\s*)?(RSA|DSA|ECC|ElGamal)\s*\.\s*(generate|importKey|import_key)\s*\(", masked):
            algo = m.group(1)
            args, _, _ = call_args(src, m.end() - 1)
            bits = find_int(args, [r"(\d{3,4})"])
            curve = None
            cm = re.search(r"curve\s*=\s*['\"]([^'\"]+)['\"]", args) or re.search(r"['\"](P-256|P-384|P-521|secp256k1|Ed25519)['\"]", args)
            if cm:
                curve = cm.group(1)
            raw = {"RSA": "RSA", "DSA": "DSA", "ECC": "ECDSA", "ElGamal": "ElGamal"}.get(algo, algo)
            add_algo(ctx, src, m.start(), raw, "py.python.pycryptodome", key_size=bits, curve=curve,
                     functions=["keygen"], symbol=f"Crypto.PublicKey.{algo}")
        for m in re.finditer(r"\b(?:Crypto|Cryptodome)\s*\.\s*Protocol\s*\.\s*KDF\s*\.\s*(PBKDF2|HKDF|scrypt)\s*\(", masked):
            kdf = m.group(1)
            args, _, _ = call_args(src, m.end() - 1)
            dm = re.search(r"\b(?:SHA1|SHA256|SHA512|SHA384|MD5)\b", args)
            dig = {"SHA1": "SHA-1", "SHA256": "SHA-256", "SHA512": "SHA-512", "SHA384": "SHA-384", "MD5": "MD5"}.get(dm.group(0)) if dm else None
            add_algo(ctx, src, m.start(), kdf, "py.python.pycryptodome", digest=dig, functions=["keyderive"])
        for m in re.finditer(r"\b(?:Crypto|Cryptodome)\s*\.\s*Signature\s*\.\s*(pkcs1_15|pss|DSS|eddsa)\s*\(", masked):
            kind = m.group(1)
            raw = {"pkcs1_15": "RSASSA-PKCS1-v1_5", "pss": "RSASSA-PSS", "DSS": "DSA", "eddsa": "Ed25519"}[kind]
            add_algo(ctx, src, m.start(), raw, "py.python.pycryptodome", functions=["sign", "verify"])

    # Custom/backport Diffie-Hellman classes (e.g. PKINIT MODP/EllipticCurveDiffieHellman)
    for m in re.finditer(r"\b(?:class\s+DiffieHellman\b|DiffieHellman\s*\()", masked):
        add_algo(ctx, src, m.start(), "DH", "py.python.cryptography", functions=["keyderive"])
    for m in re.finditer(r"\bEllipticCurveDiffieHellman\b", masked):
        add_algo(ctx, src, m.start(), "ECDH", "py.python.cryptography", functions=["keyderive"])

    # --- nacl ----------------------------------------------------------------
    for m in re.finditer(r"\bnacl\s*\.\s*(secret|public|signing|hash|bindings|utils)\s*\.\s*([A-Za-z_]\w*)", masked):
        mod, name = m.group(1), m.group(2)
        if mod == "secret" and "SecretBox" in name:
            add_algo(ctx, src, m.start(), "XSalsa20-Poly1305", "py.python.nacl")
        elif mod == "public" and name in ("Box", "PrivateKey", "PublicKey", "SealedBox"):
            add_algo(ctx, src, m.start(), "X25519", "py.python.nacl")
        elif mod == "signing" and ("SigningKey" in name or "VerifyKey" in name):
            add_algo(ctx, src, m.start(), "Ed25519", "py.python.nacl")
        elif mod == "hash" and "sha256" in name:
            add_algo(ctx, src, m.start(), "SHA-256", "py.python.nacl")
        elif mod == "hash" and "blake2b" in name:
            add_algo(ctx, src, m.start(), "BLAKE2b-256", "py.python.nacl")

    # --- passlib / bcrypt ----------------------------------------------------
    for m in re.finditer(r"\bCryptContext\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        for scheme in ("pbkdf2_sha256", "pbkdf2_sha512", "bcrypt", "argon2", "argon2id", "scrypt", "sha256_crypt", "sha512_crypt", "md5_crypt", "des_crypt", "pbkdf2"):
            if scheme in args:
                raw = {
                    "pbkdf2_sha256": "PBKDF2-SHA-256", "pbkdf2_sha512": "PBKDF2-SHA-512",
                    "bcrypt": "bcrypt", "argon2": "Argon2", "argon2id": "Argon2id",
                    "scrypt": "scrypt", "sha256_crypt": "SHA-256", "sha512_crypt": "SHA-512",
                    "md5_crypt": "MD5", "des_crypt": "DES", "pbkdf2": "PBKDF2",
                }[scheme]
                add_algo(ctx, src, m.start(), raw, "py.python.passlib", functions=["keyderive"])
    for m in re.finditer(r"\bbcrypt\s*\.\s*(hashpw|hash|gensalt|checkpw|verify)\s*\(", masked):
        add_algo(ctx, src, m.start(), "bcrypt", "py.python.bcrypt", functions=["keyderive"])
    for m in re.finditer(r"\bargon2\s*\.\s*(?:low_level\s*\.\s*[A-Za-z0-9_]+|PasswordHasher|Parameters|extract_parameters|exceptions\b)", masked):
        add_algo(ctx, src, m.start(), "Argon2id", "py.python.argon2", functions=["keyderive"])

    # --- JWT -----------------------------------------------------------------
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\b(?:jwt|pyjwt)\s*\.\s*(encode|encode_complete|decode|decode_complete|sign|verify)\s*\(", masked):
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        labels: list[str] = []
        am = re.search(r"algorithm\s*=\s*['\"]([A-Za-z0-9_-]+)['\"]", args)
        if am:
            labels.append(am.group(1))
        for lm in re.finditer(r"algorithms\s*=\s*[\[\{(]([^\]\})]*)[\]\})]", args):
            for sm in re.finditer(r"['\"]([A-Za-z0-9_-]+)['\"]", lm.group(1)):
                labels.append(sm.group(1))
        for lit in src.literals_between(start, end):
            if lit.value.upper() in registry._jose():
                labels.append(lit.value)
        if not labels and m.group(1) in ("encode", "encode_complete", "sign"):
            labels = ["HS256"]
        for lab in dict.fromkeys(labels):
            if lab.upper() not in registry._jose():
                continue
            for meta in expand_jose_label(lab):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, m.start(), None, "py.python.jwt", meta=meta,
                             functions=["sign", "verify"] if m.group(1) in ("encode", "encode_complete", "sign") else ["verify"])

    # --- paramiko -------------------------------------------------------------
    for m in re.finditer(r"\bparamiko\s*\.\s*(?:client\s*\.\s*)?AutoAddPolicy\s*\(", masked):
        ctx.add_finding(
            rule_id="py.python.paramiko.autoadd", message="Paramiko AutoAddPolicy accepts unknown SSH host keys",
            category="Configuration", severity="medium", confidence="high",
            evidence_kind="call", location=make_location(src, m.start()),
        )
    for m in re.finditer(r"\b(?:paramiko\s*\.\s*)?(RSAKey|ECDSAKey|Ed25519Key)\s*\.\s*generate\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        bits = find_int(args, [r"bits\s*=\s*(\d+)", r"(\d{3,4})"])
        raw = {"RSAKey": "RSA", "ECDSAKey": "ECDSA", "Ed25519Key": "Ed25519"}[m.group(1)]
        add_algo(ctx, src, m.start(), raw, "py.python.paramiko", key_size=bits, functions=["keygen"])

    # --- weak random ---------------------------------------------------------
    for m in re.finditer(r"(?<!System)(?<!\w)random\s*\.\s*(random|randint|randrange|getrandbits|choice|choices|shuffle|sample|uniform)\s*\(", masked):
        ctx.add_finding(
            rule_id="py.python.random.weak",
            message="Non-cryptographic random module used for random values",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use `secrets` or `os.urandom` for security-sensitive randomness.",
            references=("https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",),
        )

    # --- imports (low-value library import findings) -------------------------
    for m in re.finditer(r"^\s*(?:import|from)\s+((?:cryptography|Crypto|Cryptodome|nacl|bcrypt|passlib|jwt|jose|paramiko|hmac|hashlib|ssl|OpenSSL|pyDes|rsa|ecdsa)\b[^\n]*)", masked, re.M):
        pass  # handled via detection above; explicit import findings disabled by default to reduce noise

    # --- PQC libraries (liboqs, circl, LMS/XMSS helpers) ----------------------
    from .source_pqc import normalize_pqc_alias

    for m in re.finditer(r"\b(?:oqs|liboqs)\s*\.\s*(?:KeyEncapsulation|Signature|KeyEncapsulationMechanism|Sig)\s*\(", masked):
        open_pos = m.end() - 1
        val = detect_literal_arg(src, open_pos, consts)
        if val:
            name = normalize_pqc_alias(val)
            add_algo(ctx, src, m.start(), name, "py.python.pqc", functions=["keygen"],
                     symbol=f"oqs({val})")
    for m in re.finditer(r"\b(mlkem|mlkem512|mlkem768|mlkem1024|mldsa|mldsa44|mldsa65|mldsa87)\s*\.\s*([A-Za-z_]\w*)\s*\(", masked):
        mod = m.group(1).lower()
        raw = {"mlkem": "ML-KEM-768", "mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768", "mlkem1024": "ML-KEM-1024",
               "mldsa": "ML-DSA-65", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}[mod]
        add_algo(ctx, src, m.start(), raw, "py.python.pqc", functions=["keygen"])
    for m in re.finditer(r"\b(?:generate_)?lms_(?:keypair|sign|verify|key_gen)\s*\(", masked):
        add_algo(ctx, src, m.start(), "LMS", "py.python.pqc", functions=["keygen"])
    for m in re.finditer(r"\bxmss_[A-Za-z0-9_]+\s*\(", masked):
        add_algo(ctx, src, m.start(), "XMSS", "py.python.pqc", functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:generate_)?(?:hss|lmots)_[A-Za-z0-9_]+\s*\(", masked):
        add_algo(ctx, src, m.start(), "LMS", "py.python.pqc", functions=["keygen"])

    # --- subprocess openssl ---------------------------------------------------
    for m in re.finditer(r"\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen|getoutput)\s*\(", masked):
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        for lit in src.literals_between(start, end):
            if "openssl" in lit.value:
                from .shell_det import detect_shell_text

                detect_shell_text(ctx, src, lit.start, lit.value, rule_suffix="subprocess")
