"""Java source detector (JCA/JSSE, BouncyCastle, JWT, common libraries)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..crypto.tls import parse_tls_cipher_suite, has_weak_token
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, detect_literal_arg, find_int, first_arg, split_top_level

_LANG = "java"

_RULES = [
    ("py.java.jca.cipher", "Java Cipher.getInstance", "Symmetric Encryption", "info", ["cryptoscan:LIB-JAVA-001", "qdarpan:jca.cipher.getinstance", "sonar:java.jca.cipher.getinstance"]),
    ("py.java.jca.messagedigest", "Java MessageDigest.getInstance", "Hash Function", "info", ["cryptoscan:LIB-JAVA-001", "sonar:java.jca.messagedigest"]),
    ("py.java.jca.signature", "Java Signature.getInstance", "Asymmetric Encryption", "info", ["qdarpan:jca.signature.getinstance", "sonar:java.jca.signature"]),
    ("py.java.jca.keypairgenerator", "Java KeyPairGenerator.getInstance", "Asymmetric Encryption", "info", ["sonar:java.jca.keypairgenerator"]),
    ("py.java.jca.keygenerator", "Java KeyGenerator.getInstance", "Symmetric Encryption", "info", ["sonar:java.jca.keygenerator"]),
    ("py.java.jca.keyagreement", "Java KeyAgreement.getInstance", "Asymmetric Encryption", "info", ["sonar:java.jca.keyagreement"]),
    ("py.java.jca.mac", "Java Mac.getInstance", "Message Authentication Code", "info", ["sonar:java.jca.mac"]),
    ("py.java.jca.secretkeyfactory", "Java SecretKeyFactory.getInstance", "Key Derivation Function", "info", ["sonar:java.jca.secretkeyfactory"]),
    ("py.java.jca.sslcontext", "Java SSLContext.getInstance", "Protocol", "info", ["sonar:java.tls.sslsocket"]),
    ("py.java.jca.keystore", "Java KeyStore.getInstance", "Key material", "info", ["sonar:java.jca.keystore"]),
    ("py.java.tls.weak", "Java weak TLS protocol configuration", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.java.tls.verify_bypass", "Java TLS certificate/hostname verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.java.weak.random", "Java non-cryptographic randomness", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.java.bouncycastle", "BouncyCastle lightweight API", "Cryptography", "info", ["sonar:java.bc-lightweight"]),
    ("py.java.jwt", "Java JWT/JOSE library", "Asymmetric Encryption", "info", ["sonar:java.jwt"]),
    ("py.java.digestutils", "Commons Codec / Guava digest helper", "Hash Function", "info", []),
    ("py.java.passwordencoder", "Spring Security password encoder", "Key Derivation Function", "info", []),
    ("py.java.import", "Java crypto import", "Library Import", "low", ["cryptoscan:LIB-JAVA-001"]),
    ("py.java.class.algorithm", "Java crypto implementation class/constant", "Cryptography", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("java",))

_BC_ENGINES = {
    "AESEngine": ("AES", "block-cipher"), "AESWrapEngine": ("AES-WRAP", "key-wrap"),
    "DESEngine": ("DES", "block-cipher"), "DESedeEngine": ("3DES", "block-cipher"),
    "BlowfishEngine": ("Blowfish", "block-cipher"), "TwofishEngine": ("Twofish", "block-cipher"),
    "ChaCha7539Engine": ("ChaCha20", "stream-cipher"), "Salsa20Engine": ("Salsa20", "stream-cipher"),
    "RC4Engine": ("RC4", "stream-cipher"), "RC2Engine": ("RC2", "block-cipher"),
    "CamelliaEngine": ("Camellia", "block-cipher"), "SM4Engine": ("SM4", "block-cipher"),
    "SEEDEngine": ("SEED", "block-cipher"), "CAST5Engine": ("CAST5", "block-cipher"),
    "IDEAEngine": ("IDEA", "block-cipher"),
}
_BC_DIGESTS = {
    "SHA1Digest": "SHA-1", "SHA224Digest": "SHA-224", "SHA256Digest": "SHA-256",
    "SHA384Digest": "SHA-384", "SHA512Digest": "SHA-512", "SHA3Digest": "SHA3-256",
    "MD5Digest": "MD5", "SHAKEDigest": "SHAKE128", "Blake2bDigest": "BLAKE2b-256",
    "Blake2sDigest": "BLAKE2s-256", "SM3Digest": "SM3", "RIPEMD160Digest": "RIPEMD-160",
    "WhirlpoolDigest": "Whirlpool",
}


def detect_java(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)
    int_consts = {m.group(1): int(m.group(2)) for m in re.finditer(
        r"\b([A-Z][A-Z0-9_]{2,})\s*=\s*(\d{3,5})\b", text
    )}
    is_bc = "bouncycastle" in text.lower()

    # --- JCA factories -------------------------------------------------------
    for m in re.finditer(
        r"\b(Cipher|MessageDigest|Signature|KeyPairGenerator|KeyGenerator|KeyAgreement|Mac|SecretKeyFactory|SSLContext|KeyStore|AlgorithmParameters|KeyFactory)\s*\.\s*getInstance\s*\(",
        masked,
    ):
        cls = m.group(1)
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        alg = arg_value(first_arg(args), consts) or detect_literal_arg(src, open_pos, consts)
        tail = text[end:min(len(text), end + 320)]
        if not alg:
            continue
        if cls == "Cipher":
            add_algo(ctx, src, m.start(), alg, "py.java.jca.cipher",
                     functions=["encrypt", "decrypt"], symbol=f"Cipher.getInstance({alg!r})")
        elif cls == "MessageDigest":
            add_algo(ctx, src, m.start(), alg, "py.java.jca.messagedigest",
                     functions=["digest"], symbol=f"MessageDigest.getInstance({alg!r})")
        elif cls == "Signature":
            add_algo(ctx, src, m.start(), alg, "py.java.jca.signature",
                     functions=["sign", "verify"], symbol=f"Signature.getInstance({alg!r})")
        elif cls == "KeyPairGenerator":
            window = text[end:min(len(text), end + 360)]
            bits = find_int(window, [
                r"\.initialize\s*\(\s*(\d{3,4})\b",
                r"(?:RSA|DSA)KeyGenParameterSpec\s*\(\s*(\d{3,4})\b",
            ])
            if bits is None:
                spec_m = re.search(r"(?:RSA|DSA)KeyGenParameterSpec\s*\(([^)]*)\)", window)
                if spec_m:
                    for ident in re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", spec_m.group(1)):
                        if ident in int_consts:
                            bits = int_consts[ident]
                            break
            if bits is None:
                init_m = re.search(r"\.initialize\s*\(([^)]*)\)", window)
                if init_m:
                    for ident in re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", init_m.group(1)):
                        if ident in int_consts:
                            bits = int_consts[ident]
                            break
            if bits is not None and alg.upper() in ("RSA", "DSA", "DH") and bits < 512:
                bits = None
            cm = re.search(r"ECGenParameterSpec\s*\(\s*[\"']([^\"']+)[\"']", window) or re.search(
                r"StandardCharsets|secp256r1|NistP256|ECNamedCurveTable|getByName\s*\(\s*[\"']([^\"']+)",
                window,
            )
            curve = cm.group(1) if cm else None
            if curve is None:
                cm2 = re.search(r"ECGenParameterSpec\s*\(\s*([A-Z][A-Z0-9_]+)\s*\)", window)
                if cm2 and consts.get(cm2.group(1)):
                    curve = consts[cm2.group(1)]
            add_algo(ctx, src, m.start(), alg, "py.java.jca.keypairgenerator", key_size=bits,
                     curve=curve, functions=["keygen"], symbol=f"KeyPairGenerator.getInstance({alg!r})")
        elif cls == "KeyGenerator":
            bits = find_int(tail, [r"\.init\s*\(\s*(\d{2,4})\s*\)", r"(\d{3,4})"])
            alg_norm = alg
            if alg.upper() == "AES":
                alg_norm = "AES"
            elif "DESEDE" in alg.upper():
                alg_norm = "3DES"
            add_algo(ctx, src, m.start(), alg_norm, "py.java.jca.keygenerator", key_size=bits,
                     functions=["keygen"], symbol=f"KeyGenerator.getInstance({alg!r})")
        elif cls == "KeyAgreement":
            add_algo(ctx, src, m.start(), alg, "py.java.jca.keyagreement",
                     functions=["keyderive"], symbol=f"KeyAgreement.getInstance({alg!r})")
        elif cls == "Mac":
            add_algo(ctx, src, m.start(), alg, "py.java.jca.mac",
                     functions=["tag"], symbol=f"Mac.getInstance({alg!r})")
        elif cls == "SecretKeyFactory":
            if alg.upper().startswith("PBKDF2"):
                dig = registry._canonical_digest_from_name(alg)
                add_algo(ctx, src, m.start(), "PBKDF2", "py.java.jca.secretkeyfactory",
                         digest=dig, functions=["keyderive"])
            elif alg.upper().startswith("PBE"):
                add_algo(ctx, src, m.start(), "PBKDF2", "py.java.jca.secretkeyfactory",
                         functions=["keyderive"], properties={"pycbom:jcaAlgorithm": alg})
            else:
                add_algo(ctx, src, m.start(), alg, "py.java.jca.secretkeyfactory")
        elif cls == "SSLContext":
            ver = None
            low = alg.lower()
            if "tlsv1.3" in low or "tlsv13" in low:
                ver = "1.3"
            elif "tlsv1.2" in low or "tlsv12" in low:
                ver = "1.2"
            elif "tlsv1.1" in low:
                ver = "1.1"
            elif low in ("tlsv1", "sslv3"):
                ver = "1.0" if low == "tlsv1" else "unknown"
            weak = ver in ("1.0", "1.1", "unknown")
            ctx.add_protocol(
                "tls", version=ver if ver and ver != "unknown" else None,
                location=make_location(src, m.start(), symbol=f"SSLContext.getInstance({alg!r})"),
                rule_id="py.java.tls.weak" if weak else "py.java.jca.sslcontext",
                message=f"SSLContext.getInstance({alg!r})",
                severity="medium" if weak else "info",
                evidence_kind="protocol-config",
            )
        elif cls == "KeyStore":
            ctx.add_finding(
                rule_id="py.java.jca.keystore", title="Java KeyStore usage",
                message=f"KeyStore.getInstance({alg!r})",
                category="Key material", severity="info", confidence="high",
                evidence_kind="call", location=make_location(src, m.start()),
            )
        elif cls == "KeyFactory":
            add_algo(ctx, src, m.start(), alg, "py.java.class.algorithm",
                     symbol=f"KeyFactory.getInstance({alg!r})")

    # --- SecretKeySpec / Android KeyProperties / Auth0 Algorithm / BCrypt ---
    for m in re.finditer(r"\bSecretKeySpec\s*\(", masked):
        _args, _start, _end = call_args(src, m.end() - 1)
        _parts = split_top_level(_args)
        if len(_parts) >= 2:
            _val = arg_value(_parts[1], consts)
            if _val:
                _meta = registry.canonicalize_algorithm(_val)
                if _meta.get("name") and _meta.get("name") != "unknown":
                    _fn = ["tag"] if _meta.get("primitive") == "mac" else ["encrypt", "decrypt"]
                    add_algo(ctx, src, m.start(), None, "py.java.jca.cipher", meta=_meta,
                             functions=_fn, symbol=f"SecretKeySpec({_val!r})")
    _ANDROID_KEY_ALG = {
        "AES": "AES", "RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "3DES": "3DES",
        "TRIPLEDES": "3DES", "HMAC_MD5": "HMAC-MD5", "HMAC_SHA1": "HMAC-SHA-1",
        "HMAC_SHA224": "HMAC-SHA-224", "HMAC_SHA256": "HMAC-SHA-256",
        "HMAC_SHA384": "HMAC-SHA-384", "HMAC_SHA512": "HMAC-SHA-512",
    }
    for m in re.finditer(r"\bKeyProperties\s*\.\s*KEY_ALGORITHM_([A-Z0-9_]+)\b", masked):
        raw = _ANDROID_KEY_ALG.get(m.group(1))
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.java.class.algorithm",
                     functions=["keygen"], symbol=f"KeyProperties.KEY_ALGORITHM_{m.group(1)}")
    for m in re.finditer(r"\b(?:DigestAlgorithm|HashAlgorithm)\s*\.\s*(MD5|SHA_?1|SHA_?224|SHA_?256|SHA_?384|SHA_?512)\b", masked):
        tok = m.group(1).replace("_", "")
        dig = {"MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
               "SHA384": "SHA-384", "SHA512": "SHA-512"}.get(tok)
        if dig:
            add_algo(ctx, src, m.start(), dig, "py.java.class.algorithm", functions=["digest"])
    for m in re.finditer(r"\bSignatureAlgorithm\s*\.\s*(RSA|ECDSA|Ed25519|Ed448|DSA)\b", masked):
        add_algo(ctx, src, m.start(), m.group(1), "py.java.class.algorithm", functions=["sign", "verify"])
    for m in re.finditer(r"\bTlsVersion\s*\.\s*(TLS_1_[0-3])\b", masked):
        ver = m.group(1)[-3:].replace("_", ".")
        weak = ver in ("1.0", "1.1")
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol=f"TlsVersion.{m.group(1)}"),
            rule_id="py.java.tls.weak" if weak else "py.java.jca.sslcontext",
            message=f"TLS version {ver} referenced", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )
    for m in re.finditer(r"\bCipherSuite\s*\.\s*(TLS_[A-Z0-9_]+)\b", masked):
        suite = parse_tls_cipher_suite(m.group(1))
        for part in suite.get("parts", []):
            add_algo(ctx, src, m.start(), part, "py.java.class.algorithm",
                     functions=["keyderive"] if part in ("ECDH", "DH", "X25519") else None)
        if suite.get("weak"):
            ctx.add_finding(
                rule_id="py.java.tls.weak", title="Weak TLS cipher suite",
                message=f"TLS cipher suite {m.group(1)} uses weak cryptography",
                category="Protocol", severity="medium", confidence="high",
                evidence_kind="call", location=make_location(src, m.start(), symbol=m.group(1)),
            )
    for m in re.finditer(r"\bAlgorithm\s*\.\s*(HMAC256|HMAC384|HMAC512|RSA256|RSA384|RSA512|ECDSA256|ECDSA384|ECDSA512|ECDSA521|RSA|ECDSA|HMAC|EdDSA|ed25519)\b", masked):
        tok = m.group(1)
        table = {
            "HMAC256": "HMAC-SHA-256", "HMAC384": "HMAC-SHA-384", "HMAC512": "HMAC-SHA-512",
            "RSA256": "RSASSA-PKCS1-v1_5-SHA-256", "RSA384": "RSASSA-PKCS1-v1_5-SHA-384",
            "RSA512": "RSASSA-PKCS1-v1_5-SHA-512",
            "ECDSA256": "ECDSA-SHA-256", "ECDSA384": "ECDSA-SHA-384",
            "ECDSA512": "ECDSA-SHA-512", "ECDSA521": "ECDSA-SHA-512",
            "RSA": "RSA", "ECDSA": "ECDSA", "HMAC": "HMAC", "EdDSA": "Ed25519", "ed25519": "Ed25519",
        }
        raw = table.get(tok)
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.java.jwt", functions=["sign", "verify"],
                     symbol=f"Algorithm.{tok}")
    for m in re.finditer(r"\b(?:org\.springframework\.security\.crypto\.password\.)?MessageDigestPasswordEncoder\s*\(", masked):
        _args, _, _ = call_args(src, m.end() - 1)
        _val = arg_value(first_arg(_args), consts) or detect_literal_arg(src, m.end() - 1, consts)
        _dig = registry._canonical_digest_from_name(_val or "")
        if _dig:
            add_algo(ctx, src, m.start(), _dig, "py.java.passwordencoder", functions=["digest"])
    for m in re.finditer(r"\bBCrypt\s*\.\s*(?:hashpw|gensalt|checkpw|hash)\s*\(", masked):
        add_algo(ctx, src, m.start(), "bcrypt", "py.java.passwordencoder", functions=["keyderive"])
    for m in re.finditer(r"\bStandardPasswordEncoder\b", masked):
        add_algo(ctx, src, m.start(), "SHA-256", "py.java.passwordencoder", functions=["digest"])

    # --- TLS protocol/cipher configuration -----------------------------------
    for m in re.finditer(r"\bsetEnabledProtocols\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        protos = re.findall(r"[\"'](TLSv1(?:\.\d)?|SSLv3|TLSv1_\d)[\"']", args)
        for p in protos:
            ver = {"TLSv1": "1.0", "TLSv1.1": "1.1", "TLSv1.2": "1.2", "TLSv1.3": "1.3"}.get(p)
            weak = p in ("TLSv1", "TLSv1.1", "SSLv3")
            ctx.add_protocol(
                "tls", version=ver, location=make_location(src, m.start(), symbol="setEnabledProtocols"),
                rule_id="py.java.tls.weak" if weak else "py.java.jca.sslcontext",
                message=f"Java TLS enabled protocol: {p}", severity="medium" if weak else "info",
                evidence_kind="protocol-config",
            )
    for m in re.finditer(r"\bsetEnabledCipherSuites\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        for lit in src.literals_between(start, end):
            if lit.value.startswith("TLS_"):
                suite = parse_tls_cipher_suite(lit.value)
                add_algo(ctx, src, m.start(), lit.value, "py.java.tls.weak" if suite.get("weak") else "py.java.jca.cipher",
                         severity="medium" if suite.get("weak") else "info")
    for m in re.finditer(r"\bHttpsURLConnection\s*\.\s*setDefaultHostnameVerifier\s*\(", masked) or []:
        pass
    _verify_seen_lines: set[int] = set()
    for m in re.finditer(
        r"\bsetDefaultHostnameVerifier\s*\([^;]*?(?:->\s*true|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER)|"
        r"\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|TrustAllX509TrustManager)\b|"
        r"\bsetDefaultHostnameVerifier\s*\(\s*\)",
        masked,
    ):
        ls = masked.rfind("\n", 0, m.start()) + 1
        le = masked.find("\n", m.start())
        if le == -1:
            le = len(masked)
        line = masked[ls:le]
        before = masked[ls:m.start()]
        lineno = masked.count("\n", 0, ls) + 1
        # imports/package lines and declarations of the insecure verifier class
        # itself describe or implement an API, not a TLS configuration override.
        if re.match(r"\s*(?:import|package)\s", line):
            continue
        if re.search(r"\b(?:class|interface|enum)\s+\w*\s*$", before):
            continue
        if re.search(r"\bstatic\s+final\s+[A-Za-z0-9_.<>]+\s+INSTANCE\s*=", before):
            continue
        if re.search(r"\bstatic\s+final\s+[A-Za-z0-9_.<>]+\s+INSTANCE\s*=", line):
            continue
        if lineno in _verify_seen_lines:
            continue
        _verify_seen_lines.add(lineno)
        ctx.add_finding(
            rule_id="py.java.tls.verify_bypass",
            message="Java hostname/certificate verification disabled",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use the default hostname verifier and trust manager.",
        )

    # --- weak RNG ------------------------------------------------------------
    for m in re.finditer(r"\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\s*\.\s*random\s*\(|\bjava\.util\.Random\b", masked):
        _ls = masked.rfind("\n", 0, m.start()) + 1
        _le = masked.find("\n", m.start())
        _line = masked[_ls:_le if _le != -1 else len(masked)]
        if re.match(r"\s*(?:import|package)\s", _line):
            continue
        ctx.add_finding(
            rule_id="py.java.weak.random", message="Non-cryptographic Java randomness (java.util.Random / Math.random)",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use java.security.SecureRandom.",
        )

    # --- SecureRandom -> PRNG (CBOMkit Java parity) ---------------------------
    _sr = None
    for _m in re.finditer(r"\b(?:java\.security\.)?SecureRandom\b", masked):
        _ls = masked.rfind("\n", 0, _m.start()) + 1
        _line = masked[_ls:masked.find("\n", _m.start()) if masked.find("\n", _m.start()) != -1 else len(masked)]
        if re.match(r"\s*(?:import|package)\s", _line):
            continue
        _sr = _m
        break
    if _sr:
        add_algo(ctx, src, _sr.start(), None, "py.java.class.algorithm",
                 meta={"name": "PRNG", "primitive": "drbg", "oid": None, "family": None,
                       "parameterSetIdentifier": None, "mode": None, "padding": None,
                       "ellipticCurve": None, "digest": None, "key_size": None},
                 functions=["generate"], symbol="SecureRandom")

    # --- BouncyCastle ---------------------------------------------------------
    if is_bc:
        for cls, (name, prim) in _BC_ENGINES.items():
            for m in re.finditer(rf"\b{cls}\b", masked):
                meta = registry.canonicalize_algorithm(name)
                meta["primitive"] = prim
                add_algo(ctx, src, m.start(), None, "py.java.bouncycastle", meta=meta)
        for cls, dig in _BC_DIGESTS.items():
            for m in re.finditer(rf"\b{cls}\b", masked):
                add_algo(ctx, src, m.start(), dig, "py.java.bouncycastle", functions=["digest"])
        for m in re.finditer(r"\bHMac\s*\(\s*new\s+([A-Za-z0-9]+Digest)\s*\(", masked):
            dig = _BC_DIGESTS.get(m.group(1))
            add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.java.bouncycastle", digest=dig)
        for m in re.finditer(r"\b(CMac|GMac|Poly1305|KMAC)\b", masked):
            raw = {"CMac": "CMAC", "GMac": "GMAC", "Poly1305": "Poly1305", "KMAC": "KMAC"}[m.group(1)]
            add_algo(ctx, src, m.start(), raw, "py.java.bouncycastle")
        for cls in ("ECDSASigner", "RSADigestSigner", "Ed25519Signer", "Ed448Signer", "SM2Signer",
                    "MLDSASigner", "SLHDSASigner", "XMSSSigner", "DSASigner"):
            for m in re.finditer(rf"\b{cls}\b", masked):
                raw = {
                    "ECDSASigner": "ECDSA", "RSADigestSigner": "RSASSA-PKCS1-v1_5",
                    "Ed25519Signer": "Ed25519", "Ed448Signer": "Ed448", "SM2Signer": "SM2",
                    "MLDSASigner": "ML-DSA-65", "SLHDSASigner": "SLH-DSA-SHA2-128s",
                    "XMSSSigner": "XMSS", "DSASigner": "DSA",
                }[cls]
                add_algo(ctx, src, m.start(), raw, "py.java.bouncycastle", functions=["sign", "verify"])
        for m in re.finditer(r"\bRSADigestSigner\s*\(\s*new\s+([A-Za-z0-9]+Digest)\s*\(", masked):
            dig = _BC_DIGESTS.get(m.group(1))
            if dig:
                add_algo(ctx, src, m.start(), f"RSASSA-PKCS1-v1_5-{dig}", "py.java.bouncycastle", digest=dig)
        for cls, raw in (
            ("RSAKeyPairGenerator", "RSA"), ("ECKeyPairGenerator", "ECDSA"), ("Ed25519KeyPairGenerator", "Ed25519"),
            ("Ed448KeyPairGenerator", "Ed448"), ("DHKeyPairGenerator", "DH"), ("X25519KeyPairGenerator", "X25519"),
            ("MLKEMKeyPairGenerator", "ML-KEM-768"), ("MLDSAKeyPairGenerator", "ML-DSA-65"),
        ):
            for m in re.finditer(rf"\b{cls}\b", masked):
                add_algo(ctx, src, m.start(), raw, "py.java.bouncycastle", functions=["keygen"])
        for cls, raw in (
            ("HKDFBytesGenerator", "HKDF"), ("KDF2BytesGenerator", "KDF2"), ("ConcatKDFBytesGenerator", "ConcatKDF"),
            ("PKCS5S2ParametersGenerator", "PBKDF2"), ("SCrypt", "scrypt"), ("Argon2BytesGenerator", "Argon2id"),
            ("BCrypt", "bcrypt"),
        ):
            for m in re.finditer(rf"\b{cls}\b", masked):
                add_algo(ctx, src, m.start(), raw, "py.java.bouncycastle", functions=["keyderive"])
        for cls, raw in (("ECDHBasicAgreement", "ECDH"), ("DHBasicAgreement", "DH"), ("ECDHCBasicAgreement", "ECDH")):
            for m in re.finditer(rf"\b{cls}\b", masked):
                add_algo(ctx, src, m.start(), raw, "py.java.bouncycastle", functions=["keyderive"])

    # --- JWT/JOSE -------------------------------------------------------------
    from ..crypto.registry import expand_jose_label

    jose_prefixes = ("Jwts.SIG", "SignatureAlgorithm", "Algorithm", "JWSAlgorithm", "JWEAlgorithm",
                     "JWEEncryptionMethod", "JWSAlgorithms", "JWEAlgorithms", "KeyAlgorithm")
    for m in re.finditer(r"\b(?:Jwts\s*\.\s*SIG|SignatureAlgorithm|Algorithm|JWSAlgorithm|JWEAlgorithm|JWEEncryptionMethod|KeyAlgorithm)\s*\.\s*([A-Za-z0-9_]+)", masked):
        label = m.group(1).replace("_", "-")
        if label.upper() in ("NONE",):
            continue
        for meta in expand_jose_label(label):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.java.jwt", meta=meta,
                         functions=["sign", "verify"], symbol=f"JWT alg {label}")
    for m in re.finditer(r"\b(MACSigner|RSASSASigner|ECDSASigner|Ed25519Signer|EdDSASigner|DirectEncrypter|AESEncrypter)\b", masked):
        # try next token JWSAlgorithm
        pass
    for m in re.finditer(r"\bnew\s+String\s*\[\s*\]\s*\{([^}]*)\}", masked):
        for lit in re.finditer(r"\"(TLS_[A-Z0-9_]+)\"", m.group(1)):
            add_algo(ctx, src, m.start(), lit.group(1), "py.java.jca.cipher")

    # --- DigestUtils / Guava ---------------------------------------------------
    for m in re.finditer(r"\bDigestUtils\s*\.\s*(\w+)\s*\(", masked):
        fn = m.group(1).lower()
        dig = None
        if "md5" in fn:
            dig = "MD5"
        elif "sha1" in fn:
            dig = "SHA-1"
        elif "sha256" in fn:
            dig = "SHA-256"
        elif "sha384" in fn:
            dig = "SHA-384"
        elif "sha512" in fn:
            dig = "SHA-512"
        if dig:
            add_algo(ctx, src, m.start(), dig, "py.java.digestutils", functions=["digest"])
    for m in re.finditer(r"\bHashing\s*\.\s*(md5|sha1|sha256|sha512)\s*\(", masked):
        dig = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}[m.group(1)]
        add_algo(ctx, src, m.start(), dig, "py.java.digestutils", functions=["digest"])
    for m in re.finditer(r"\bDigestMethod\s*\.\s*(SHA1|SHA256|SHA384|SHA512)\b", masked):
        add_algo(ctx, src, m.start(), m.group(1), "py.java.digestutils", functions=["digest"])

    # --- Spring Security password encoders -----------------------------------
    for m in re.finditer(r"\b(BCryptPasswordEncoder|Pbkdf2PasswordEncoder|SCryptPasswordEncoder|Argon2PasswordEncoder)\b", masked):
        _ls = masked.rfind("\n", 0, m.start()) + 1
        _le = masked.find("\n", m.start())
        _line = masked[_ls:_le if _le != -1 else len(masked)]
        if re.match(r"\s*(?:import|package)\s", _line):
            continue
        raw = {
            "BCryptPasswordEncoder": "bcrypt", "Pbkdf2PasswordEncoder": "PBKDF2",
            "SCryptPasswordEncoder": "scrypt", "Argon2PasswordEncoder": "Argon2id",
        }[m.group(1)]
        add_algo(ctx, src, m.start(), raw, "py.java.passwordencoder", functions=["keyderive"])

    # --- crypto implementation classes and ALGORITHM constants ---------------
    _CLASS_TOKENS = [
        ("sha3512", "SHA3-512"), ("sha3256", "SHA3-256"), ("sha1", "SHA-1"),
        ("sha224", "SHA-224"), ("sha256", "SHA-256"), ("sha384", "SHA-384"), ("sha512", "SHA-512"),
        ("md5", "MD5"), ("md4", "MD4"), ("md2", "MD2"),
        ("blowfish", "Blowfish"), ("bcrypt", "bcrypt"), ("argon2", "Argon2id"),
        ("scrypt", "scrypt"), ("pbkdf2", "PBKDF2"), ("aes", "AES"),
        ("tripledes", "3DES"), ("desede", "3DES"), ("3des", "3DES"), ("des", "DES"),
        ("chacha20", "ChaCha20"), ("rc4", "RC4"), ("rc2", "RC2"), ("twofish", "Twofish"),
        ("camellia", "Camellia"), ("sm4", "SM4"), ("seed", "SEED"), ("idea", "IDEA"),
        ("ed25519", "Ed25519"), ("ed448", "Ed448"), ("x25519", "X25519"), ("x448", "X448"),
        ("mlkem", "ML-KEM-768"), ("mldsa", "ML-DSA-65"), ("sphincs", "SLH-DSA-SHA2-128s"),
        ("rsa", "RSA"), ("ecdsa", "ECDSA"), ("dsa", "DSA"),
    ]
    for m in re.finditer(r"\b(?:class|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", masked):
        cname = m.group(1)
        low = cname.lower()
        if re.search(r"(?:Test|Tests|Spec|Specification|IT|Kt)$", cname):
            continue
        if not any(tag in low for tag in ("hash", "cipher", "digest", "mac", "encrypt", "decrypt", "crypto", "algo", "provider")) and low not in (
            "aes", "des", "desede", "blowfish", "aria", "camellia", "idea", "seed", "rc2", "rc4",
            "twofish", "cast5", "sm4", "chacha20", "serpent", "xtea", "tea", "skipjack", "noekeon",
        ):
            continue
        # NTLM/custom HMAC implementation classes such as HMACMD5 / HMACSHA256.
        if "hmac" in low:
            _hmac_handled = False
            for _tag, _dig in (("sha3512", "SHA3-512"), ("sha3256", "SHA3-256"), ("sha512", "SHA-512"),
                               ("sha384", "SHA-384"), ("sha256", "SHA-256"), ("sha224", "SHA-224"),
                               ("sha1", "SHA-1"), ("md5", "MD5")):
                if _tag in low:
                    add_algo(ctx, src, m.start(), f"HMAC-{_dig}", "py.java.class.algorithm",
                             digest=_dig, functions=["tag"])
                    _hmac_handled = True
                    break
            if _hmac_handled:
                continue
        for tok, raw in _CLASS_TOKENS:
            if tok in low:
                # avoid "des" matching "descriptor"/"mode" etc: require boundary-ish substring
                if tok == "des" and not re.search(r"(?:^|[^a-z])des(?:$|[^a-z])", low):
                    continue
                if tok == "aes" and "aes" not in low:
                    continue
                fn = ["digest"] if raw in ("MD5", "MD4", "MD2", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "SM3") else None
                add_algo(ctx, src, m.start(), raw, "py.java.class.algorithm", functions=fn)
                break
    for lit in src.literals:
        v = lit.value.strip()
        if not v or len(v) > 64 or any(ch.isspace() for ch in v):
            continue
        before = text[max(0, lit.start - 140):lit.start]
        if not re.search(r"\b[A-Za-z0-9_]*(?:ALGORITHM|ALGO|CIPHER|TRANSFORMATION|HASH|DIGEST)[A-Za-z0-9_]*\s*=\s*$", before):
            continue
        meta = registry.canonicalize_algorithm(v)
        if meta.get("name") and meta.get("name") != "unknown" and (meta.get("oid") or meta.get("family") or meta.get("primitive")):
            fn = ["digest"] if meta.get("primitive") == "hash" else None
            add_algo(ctx, src, lit.start, None, "py.java.class.algorithm", meta=meta, functions=fn)

    # --- SHA3 enum constants and SASL DIGEST-MD5 mechanism references -------
    for m in re.finditer(r"\bSHA3_(224|256|384|512)\b", masked):
        add_algo(ctx, src, m.start(), f"SHA3-{m.group(1)}", "py.java.class.algorithm",
                 functions=["digest"])
    for lit in src.literals:
        v = lit.value.strip()
        if re.search(r"\bDIGEST-MD5\b", v, re.I):
            add_algo(ctx, src, lit.start, "MD5", "py.java.class.algorithm", functions=["digest"])
            break

    # --- PQC / hybrid algorithm literals (new JCA named parameter specs) -------
    for lit in src.literals:
        v = lit.value.strip()
        if re.fullmatch(r"ML-KEM-(?:512|768|1024)", v):
            add_algo(ctx, src, lit.start, v, "py.java.class.algorithm", functions=["keygen"])
        elif re.fullmatch(r"ML-DSA-(?:44|65|87)", v):
            add_algo(ctx, src, lit.start, v, "py.java.class.algorithm", functions=["sign", "verify"])
        elif re.fullmatch(r"SLH-DSA-[A-Za-z0-9-]+", v):
            add_algo(ctx, src, lit.start, v.upper(), "py.java.class.algorithm", functions=["sign", "verify"])
        elif v.upper() in ("X25519MLKEM768", "X25519MLKEM1024", "SECP256R1MLKEM768"):
            if "SECP256R1" in v.upper():
                add_algo(ctx, src, lit.start, "ECDH", "py.java.class.algorithm",
                         curve="P-256", functions=["keyderive"])
            else:
                add_algo(ctx, src, lit.start, "X25519", "py.java.class.algorithm", functions=["keyderive"])
            size = "1024" if "1024" in v else "768"
            add_algo(ctx, src, lit.start, f"ML-KEM-{size}", "py.java.class.algorithm", functions=["keyderive"])
            add_algo(ctx, src, lit.start, "combiner", "py.java.class.algorithm", functions=["keyderive"])
        elif re.fullmatch(r"[A-Za-z0-9-]+(?:/[A-Za-z0-9]+){2}", v):
            meta = registry.canonicalize_algorithm(v)
            if meta.get("family") or meta.get("oid") or meta.get("primitive") or meta.get("mode"):
                add_algo(ctx, src, lit.start, None, "py.java.jca.cipher", meta=meta,
                         functions=["encrypt", "decrypt"])

    # --- algorithm enum constants and TLS cipher-suite literals -------------
    _JAVA_ALG_CONST = {
        "CHACHA20POLY1305": "ChaCha20-Poly1305", "CHACHA20_POLY1305": "ChaCha20-Poly1305",
        "CHACHA20": "ChaCha20", "RC4": "RC4", "ARCFOUR": "RC4",
        "TRIPLE_DES": "3DES", "TRIPLEDES": "3DES", "DESEDE": "3DES", "3DES": "3DES",
        "DES": "DES", "DES_CBC": "DES-CBC", "DES_EDE3_CBC": "3DES-CBC", "DES_EDE_CBC": "3DES-CBC",
        "AES": "AES", "AES_CBC": "AES-CBC", "AES_GCM": "AES-GCM", "AES_CCM": "AES-CCM",
        "AES_128_CBC": "AES-128-CBC", "AES_192_CBC": "AES-192-CBC", "AES_256_CBC": "AES-256-CBC",
        "AES_128_GCM": "AES-128-GCM", "AES_192_GCM": "AES-192-GCM", "AES_256_GCM": "AES-256-GCM",
        "AES_128_CCM": "AES-128-CCM", "AES_256_CCM": "AES-256-CCM",
        "AES_128_ECB": "AES-128-ECB", "AES_256_ECB": "AES-256-ECB",
    }
    for m in re.finditer(r"\b(?:Encryption|CipherSuite|CipherAlgorithm|Cipher)\s*\.\s*([A-Z][A-Z0-9_]+)\b", masked):
        raw = _JAVA_ALG_CONST.get(m.group(1))
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.java.class.algorithm",
                     functions=["encrypt", "decrypt"] if raw not in ("RC4",) or raw == "RC4" else None)
    _seen_java_suite: set[tuple[int, str]] = set()
    for lit in src.literals:
        v = lit.value.strip()
        if not v or len(v) > 128 or any(ch in v for ch in (" ", ":", "/", ",")):
            continue
        v0 = re.sub(r"\+(?:TLS|SSL)[0-9A-Za-z.]+$", "", v)
        # Real cipher-suite names are uppercase tokens containing '_' or '-';
        # reject arbitrary literals/"destroySession" that merely start with a
        # short algorithm prefix such as "DES".
        if v0 != v0.upper() or not any(ch in v0 for ch in ("_", "-")):
            continue
        if not re.match(r"^(?:TLS_|SSL_|EXP-)?(?:ECDHE|DHE|ECDH|DH|EDH|RSA|PSK|SRP|AES|CHACHA|RC4|3DES|DES|CAMELLIA|ARIA|NULL)", v0):
            continue
        suite = parse_tls_cipher_suite(v0)
        parts = suite.get("parts", [])
        if not parts:
            continue
        for part in parts:
            if not part or (lit.start, part) in _seen_java_suite:
                continue
            _seen_java_suite.add((lit.start, part))
            add_algo(ctx, src, lit.start, part, "py.java.class.algorithm",
                     functions=["keyderive"] if part in ("ECDH", "DH", "X25519") else None)

    # --- imports finding ------------------------------------------------------
    for m in re.finditer(r"^\s*import\s+(javax\.crypto|java\.security|org\.bouncycastle|com\.nimbusds|io\.jsonwebtoken|com\.auth0\.jwt)\b", masked, re.M):
        ctx.add_finding(
            rule_id="py.java.import", message=f"Java crypto import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break
