"""C# / .NET source detector (System.Security.Cryptography, JWT, TLS, BCrypt)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, detect_literal_arg, find_int, first_arg

_LANG = "csharp"

_RULES = [
    ("py.csharp.digest", "System.Security.Cryptography hash", "Hash Function", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.cipher", "System.Security.Cryptography symmetric cipher", "Symmetric Encryption", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.hmac", "System.Security.Cryptography HMAC", "Message Authentication Code", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.rsa", "System.Security.Cryptography RSA", "Asymmetric Encryption", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.ecdsa", "System.Security.Cryptography ECDSA/ECDH", "Asymmetric Encryption", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.dsa", "System.Security.Cryptography DSA", "Asymmetric Encryption", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.kdf", "System.Security.Cryptography KDF", "Key Derivation Function", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.bouncycastle", "BouncyCastle C# API", "Cryptography", "info", []),
    ("py.csharp.jwt", "C# JWT library", "Asymmetric Encryption", "info", ["sonar:dotnet.crypto"]),
    ("py.csharp.tls.protocol", ".NET TLS configuration", "Protocol", "info", ["sonar:dotnet.tls"]),
    ("py.csharp.tls.verify_bypass", ".NET TLS certificate validation disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.csharp.weak.random", ".NET non-cryptographic Random", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.csharp.passwordhasher", ".NET password hashing", "Key Derivation Function", "info", []),
    ("py.csharp.import", "C# crypto namespace import", "Library Import", "low", []),
    ("py.csharp.algorithm", "C# cryptographic algorithm literal", "Cryptography", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("csharp",))

_DIGEST_CLASSES = {
    "MD5": "MD5", "MD5CryptoServiceProvider": "MD5", "MD5Managed": "MD5",
    "SHA1": "SHA-1", "SHA1CryptoServiceProvider": "SHA-1", "SHA1Managed": "SHA-1",
    "SHA256": "SHA-256", "SHA256CryptoServiceProvider": "SHA-256", "SHA256Managed": "SHA-256",
    "SHA384": "SHA-384", "SHA384CryptoServiceProvider": "SHA-384",
    "SHA512": "SHA-512", "SHA512CryptoServiceProvider": "SHA-512",
    "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
    "HMACMD5": "HMAC-MD5", "HMACSHA1": "HMAC-SHA-1", "HMACSHA256": "HMAC-SHA-256",
    "HMACSHA384": "HMAC-SHA-384", "HMACSHA512": "HMAC-SHA-512",
}


def detect_csharp(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)

    # --- hash / HMAC classes -----------------------------------------------
    for m in re.finditer(r"\b(" + "|".join(sorted(_DIGEST_CLASSES, key=len, reverse=True)) + r")\b", masked):
        cls = m.group(1)
        tail = text[m.end():m.end() + 25]
        if cls.startswith("HMAC"):
            # skip if part of another identifier handled by \b boundary
            add_algo(ctx, src, m.start(), _DIGEST_CLASSES[cls], "py.csharp.hmac", functions=["tag"])
        else:
            add_algo(ctx, src, m.start(), _DIGEST_CLASSES[cls], "py.csharp.digest", functions=["digest"])

    # --- symmetric ciphers ---------------------------------------------------
    cipher_map = {
        "AesGcm": ("AES", "gcm", "ae"), "AesCcm": ("AES", "ccm", "ae"),
        "ChaCha20Poly1305": ("ChaCha20-Poly1305", None, "ae"),
        "AesManaged": ("AES", None, "block-cipher"), "AesCryptoServiceProvider": ("AES", None, "block-cipher"),
        "RijndaelManaged": ("AES", None, "block-cipher"), "Rijndael": ("AES", None, "block-cipher"),
        "DESCryptoServiceProvider": ("DES", None, "block-cipher"), "DES": ("DES", None, "block-cipher"),
        "TripleDESCryptoServiceProvider": ("3DES", None, "block-cipher"), "TripleDES": ("3DES", None, "block-cipher"),
        "RC2CryptoServiceProvider": ("RC2", None, "block-cipher"), "RC2": ("RC2", None, "block-cipher"),
        "Aes": ("AES", None, "block-cipher"),
    }
    for cls, (raw, default_mode, prim) in cipher_map.items():
        pattern = rf"\b(?:new\s+)?(?:System\.Security\.Cryptography\.)?{cls}\b(?:\s*\.\s*Create\s*\(|\s*\()"
        for m in re.finditer(pattern, masked):
            # look at a window of source for property initializers
            window = text[m.start():m.start() + 400]
            mode = default_mode
            mm = re.search(r"\bMode\s*=\s*CipherMode\.(\w+)", window)
            if mm:
                mv = mm.group(1).lower()
                mode = {"cbc": "cbc", "ecb": "ecb", "ctr": "ctr", "ofb": "ofb", "cfb": "cfb", "gcm": "gcm", "ccm": "ccm"}.get(mv)
            bits = find_int(window, [r"\bKeySize\s*=\s*(\d{2,4})", r"\bBlockSize\s*=\s*(\d{2,4})"])
            pad = None
            pm = re.search(r"\bPadding\s*=\s*PaddingMode\.(\w+)", window)
            if pm:
                pad = {"PKCS7": "pkcs7", "PKCS5": "pkcs5", "None": "raw", "Zeros": "other", "ISO10126": "other", "ANSIX923": "other"}.get(pm.group(1))
            meta = registry.canonicalize_algorithm(raw, key_size=bits, mode=mode, padding=pad)
            if prim:
                meta["primitive"] = prim
            add_algo(ctx, src, m.start(), None, "py.csharp.cipher", meta=meta,
                     functions=["encrypt", "decrypt"])
            break

    # --- RSA -----------------------------------------------------------------
    for m in re.finditer(r"\b(?:new\s+)?(?:RSACryptoServiceProvider|RSAOpenSsl|RSAEncryptionPadding|RSA)\s*(?:\.\s*Create\s*\(|\()", masked):
        window = text[m.start():m.start() + 250]
        bits = find_int(window, [r"\(\s*(\d{3,4})\s*[,)]", r"KeySize\s*=\s*(\d{3,4})"])
        fn = ["keygen"] if "Create" in m.group(0) or "new" in m.group(0) else None
        add_algo(ctx, src, m.start(), "RSA", "py.csharp.rsa", key_size=bits, functions=fn)
    for m in re.finditer(r"\bRSAEncryptionPadding\s*\.\s*(OaepSHA256|OaepSHA1|OaepSHA384|OaepSHA512|Pkcs1)\b", masked):
        kind = m.group(1)
        if kind == "Pkcs1":
            add_algo(ctx, src, m.start(), "RSAES-PKCS1-v1_5", "py.csharp.rsa", padding="pkcs1v15")
        else:
            dig = {"OaepSHA1": "SHA-1", "OaepSHA256": "SHA-256", "OaepSHA384": "SHA-384", "OaepSHA512": "SHA-512"}[kind]
            add_algo(ctx, src, m.start(), f"RSAES-OAEP-{dig}", "py.csharp.rsa", digest=dig, padding="oaep")

    # --- ECDSA / ECDH / DSA ---------------------------------------------------
    for m in re.finditer(r"\b(?:new\s+)?(?:ECDsaCng|ECDsaOpenSsl|ECDsa|ECDiffieHellmanCng|ECDiffieHellmanOpenSsl|ECDiffieHellman)\s*(?:\.\s*Create\s*\(|\()", masked):
        cls = re.search(r"([A-Za-z]+)", m.group(0)).group(1)
        window = text[m.start():m.start() + 250]
        curve = None
        cm = re.search(r"ECCurve\.NamedCurves\.(nistP256|nistP384|nistP521|secp256k1)", window)
        if cm:
            curve = {"nistP256": "P-256", "nistP384": "P-384", "nistP521": "P-521", "secp256k1": "secp256k1"}[cm.group(1)]
        else:
            cm2 = re.search(r"\.Create\s*\(\s*(\d{3})\s*\)", window)
            if cm2:
                curve = {"256": "P-256", "384": "P-384", "521": "P-521"}.get(cm2.group(1))
        raw = "ECDH" if "DiffieHellman" in cls else "ECDSA"
        add_algo(ctx, src, m.start(), raw, "py.csharp.ecdsa", curve=curve, functions=["keygen"])
    for m in re.finditer(r"\b(?:new\s+)?(?:DSACryptoServiceProvider|DSA)\s*(?:\.\s*Create\s*\(|\()", masked):
        window = text[m.start():m.start() + 200]
        bits = find_int(window, [r"\(\s*(\d{3,4})\s*[,)]", r"KeySize\s*=\s*(\d{3,4})"])
        add_algo(ctx, src, m.start(), "DSA", "py.csharp.dsa", key_size=bits, functions=["keygen"])

    # --- KDFs ----------------------------------------------------------------
    for m in re.finditer(r"\b(?:new\s+)?Rfc2898DeriveBytes(?:\s*\.\s*Pbkdf2)?\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        window = text[m.start():end + 120]
        dm = re.search(r"HashAlgorithmName\.(SHA1|SHA256|SHA384|SHA512|MD5)", window)
        dig = {"SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "MD5": "MD5"}.get(dm.group(1)) if dm else None
        add_algo(ctx, src, m.start(), "PBKDF2", "py.csharp.kdf", digest=dig, functions=["keyderive"])
    for m in re.finditer(r"\b(?:new\s+)?PasswordDeriveBytes\s*\(", masked):
        add_algo(ctx, src, m.start(), "PBKDF2", "py.csharp.kdf", functions=["keyderive"])
    for m in re.finditer(r"\b(?:Org\.BouncyCastle\.Crypto\.[A-Za-z.]*|BouncyCastle\.[A-Za-z.]*)?(AesEngine|DesEngine|DesEdeEngine|TwofishEngine|BlowfishEngine|RC4Engine|ChaCha7539Engine)\b", masked):
        raw = {"AesEngine": "AES", "DesEngine": "DES", "DesEdeEngine": "3DES", "TwofishEngine": "Twofish",
               "BlowfishEngine": "Blowfish", "RC4Engine": "RC4", "ChaCha7539Engine": "ChaCha20"}[m.group(1)]
        add_algo(ctx, src, m.start(), raw, "py.csharp.bouncycastle")
    for m in re.finditer(r"\b(SHA256Digest|SHA1Digest|SHA512Digest|MD5Digest|SHA3Digest)\b", masked):
        add_algo(ctx, src, m.start(), {"SHA256Digest": "SHA-256", "SHA1Digest": "SHA-1", "SHA512Digest": "SHA-512",
                                       "MD5Digest": "MD5", "SHA3Digest": "SHA3-256"}[m.group(1)], "py.csharp.bouncycastle")

    # --- DPAPI / OS CSPRNG (CBOMkit parity) ---------------------------------
    for m in re.finditer(r"\b(?:ProtectedData|DataProtectionScope|CryptProtectData|CryptUnprotectData)\b", masked):
        add_algo(ctx, src, m.start(), "DPAPI", "py.csharp.algorithm",
                 functions=["encrypt", "decrypt"],
                 meta={"name": "DPAPI", "primitive": "other", "oid": None, "family": None,
                       "parameterSetIdentifier": None, "mode": None, "padding": None,
                       "ellipticCurve": None, "digest": None, "key_size": None,
                       "cryptoFunctions": ["encrypt", "decrypt"]})
        break
    for m in re.finditer(r"\b(?:RNGCryptoServiceProvider|RandomNumberGenerator)\b", masked):
        add_algo(ctx, src, m.start(), "NATIVEPRNG", "py.csharp.algorithm",
                 functions=["generate"],
                 meta={"name": "NATIVEPRNG", "primitive": "drbg", "oid": None, "family": None,
                       "parameterSetIdentifier": None, "mode": None, "padding": None,
                       "ellipticCurve": None, "digest": None, "key_size": None,
                       "cryptoFunctions": ["generate"]})
        break

    # --- Random / CSPRNG -----------------------------------------------------
    for m in re.finditer(r"\bnew\s+(?:System\.)?Random\s*\(", masked):
        ctx.add_finding(
            rule_id="py.csharp.weak.random", message="System.Random is not cryptographically secure",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use RandomNumberGenerator.",
        )

    # --- TLS configuration ----------------------------------------------------
    for m in re.finditer(r"\bSslProtocols\s*\.\s*(Ssl2|Ssl3|Tls|Tls11|Tls12|Tls13|Default|None)\b", masked):
        prot = m.group(1)
        ver = {"Tls": "1.0", "Tls11": "1.1", "Tls12": "1.2", "Tls13": "1.3"}.get(prot)
        weak = prot in ("Ssl2", "Ssl3", "Tls", "Tls11")
        if ver:
            ctx.add_protocol(
                "tls", version=ver, location=make_location(src, m.start(), symbol=f"SslProtocols.{prot}"),
                rule_id="py.csharp.tls.protocol",
                message=f".NET TLS protocol SslProtocols.{prot}", severity="medium" if weak else "info",
                evidence_kind="protocol-config",
            )
    for m in re.finditer(r"\bServicePointManager\s*\.\s*SecurityProtocol\s*=\s*([^;]+);", masked):
        expr = m.group(1)
        if "Ssl3" in expr or "Tls" in expr and "Tls12" not in expr and "Tls13" not in expr:
            ctx.add_protocol(
                "tls", version="1.0", location=make_location(src, m.start(), symbol="SecurityProtocol"),
                rule_id="py.csharp.tls.protocol", message=f"ServicePointManager.SecurityProtocol = {expr.strip()}",
                severity="medium", evidence_kind="protocol-config",
            )
    for m in re.finditer(
        r"\bServerCertificateCustomValidationCallback\s*=\s*[^;]*(?:=>\s*true|delegate\s*\([^)]*\)\s*\{\s*return\s+true)|"
        r"\bServerCertificateValidationCallback\s*\+?=\s*[^;]*=>\s*true|"
        r"\bServerCertificateValidationCallback\s*\+?=\s*delegate\s*\([^)]*\)\s*\{\s*return\s+true",
        masked,
    ):
        ctx.add_finding(
            rule_id="py.csharp.tls.verify_bypass",
            message=".NET TLS certificate validation always returns true",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="call", location=make_location(src, m.start()),
        )

    # --- JWT -------------------------------------------------------------------
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\bSecurityAlgorithms\s*\.\s*([A-Za-z0-9_]+)", masked):
        name = m.group(1)
        # SecurityAlgorithms.HmacSha256Signature / RsaSha256 / Sha256
        up = name.lower()
        label = None
        if "hmacsha" in up:
            label = "HS" + re.sub(r"\D", "", name.split("Sha")[-1])[:3]
        elif "rsasha" in up or "rsa" in up and "sha" in up:
            label = "RS" + re.sub(r"\D", "", name.split("Sha")[-1])[:3]
        elif "ecdsa" in up and "sha" in up:
            label = "ES" + re.sub(r"\D", "", name.split("Sha")[-1])[:3]
        elif up == "sha256":
            add_algo(ctx, src, m.start(), "SHA-256", "py.csharp.jwt", functions=["digest"])
            continue
        elif up == "sha512":
            add_algo(ctx, src, m.start(), "SHA-512", "py.csharp.jwt", functions=["digest"])
            continue
        if label and re.match(r"^(HS|RS|ES)(256|384|512)$", label):
            for meta in expand_jose_label(label):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, m.start(), None, "py.csharp.jwt", meta=meta,
                             functions=["sign", "verify"])
    for m in re.finditer(r"\bJwtSecurityTokenHandler\b|\bJsonWebTokenHandler\b", masked):
        pass
    for m in re.finditer(r"\bnew\s+(?:RsaSecurityKey|ECDsaSecurityKey)\s*\(", masked):
        raw = "RSA" if "Rsa" in m.group(0) else "ECDSA"
        add_algo(ctx, src, m.start(), raw, "py.csharp.jwt")

    # --- BCrypt.Net / PasswordHasher -------------------------------------------
    for m in re.finditer(r"\bBCrypt(?:\.Net\.BCrypt)?\s*\.\s*(?:HashPassword|Verify|EnhancedHashPassword|EnhancedVerify)\s*\(", masked):
        add_algo(ctx, src, m.start(), "bcrypt", "py.csharp.passwordhasher", functions=["keyderive"])
    for m in re.finditer(r"\b(?:new\s+)?PasswordHasher(?:<[^>]+>)?\s*\(", masked):
        add_algo(ctx, src, m.start(), "PBKDF2", "py.csharp.passwordhasher", functions=["keyderive"],
                 properties={"pycbom:scheme": "ASP.NET Identity PasswordHasher"})

    # --- BouncyCastle C# implementation classes / internals -------------------
    if "bouncycastle" in text.lower() or "org.bouncycastle" in masked.lower() or "org.bouncycastle" in text.lower():
        bc_map = {
            # engines / ciphers / modes
            "AesEngine": "AES", "AesLightEngine": "AES", "AesWrapEngine": "AES-WRAP", "RijndaelEngine": "AES",
            "AriaEngine": "ARIA", "AriaWrapEngine": "ARIA-WRAP", "AsconEngine": "Ascon",
            "BlowfishEngine": "Blowfish", "CamelliaEngine": "Camellia", "CamelliaLightEngine": "Camellia",
            "CamelliaWrapEngine": "Camellia-WRAP", "Cast5Engine": "CAST5", "Cast6Engine": "CAST6",
            "ChaCha7539Engine": "ChaCha20", "ChaChaEngine": "ChaCha20", "DesEngine": "DES",
            "DesEdeEngine": "3DES", "Dstu7624Engine": "DSTU-7624", "ElGamalEngine": "ElGamal",
            "GOST28147Engine": "GOST", "Grain128AEADEngine": "Grain-128AEAD", "HC128Engine": "HC128",
            "HC256Engine": "HC256", "IdeaEngine": "IDEA", "IesEngine": "ECIES", "ISAACEngine": "ISAAC",
            "NoekeonEngine": "Noekeon", "RC2Engine": "RC2", "RC4Engine": "RC4", "RC532Engine": "RC5",
            "RC564Engine": "RC6", "RC6Engine": "RC6", "RSABlindedEngine": "RSA", "RSABlindingEngine": "RSA",
            "RSACoreEngine": "RSA", "RsaEngine": "RSA", "Salsa20Engine": "Salsa20", "SEEDEngine": "SEED",
            "SEEDWrapEngine": "SEED-WRAP", "SerpentEngine": "Serpent", "SkipjackEngine": "Skipjack",
            "SM2Engine": "SM2", "SM4Engine": "SM4", "SparkleEngine": "Sparkle", "TEAEngine": "TEA",
            "ThreefishEngine": "Threefish", "TnepresEngine": "Serpent", "TwofishEngine": "Twofish",
            "VMPCEngine": "VMPC", "GcmBlockCipher": "AES-GCM", "CcmBlockCipher": "AES-CCM",
            "EaxBlockCipher": "AES-EAX", "OcbBlockCipher": "AES-OCB", "ChaCha20Poly1305": "ChaCha20-Poly1305",
            "XChaCha20Poly1305": "XChaCha20-Poly1305", "ChaCha7539Engine": "ChaCha20",
            # digests / XOFs
            "AsconDigest": "Ascon", "AsconHash256": "Ascon", "AsconXof": "Ascon", "AsconCXof128": "Ascon",
            "Blake2bDigest": "BLAKE2b-256", "Blake2sDigest": "BLAKE2s-256", "Blake3Digest": "BLAKE3",
            "DSTU7564Digest": "DSTU-7564", "GOST3411_2012_256Digest": "GOST R 34.11-2012",
            "GOST3411_2012_512Digest": "GOST R 34.11-2012", "GOST3411Digest": "GOST R 34.11-94",
            "Haraka256Digest": "Haraka", "Haraka512Digest": "Haraka", "KeccakDigest": "Keccak",
            "MD2Digest": "MD2", "MD4Digest": "MD4", "MD5Digest": "MD5", "ParallelHash": "ParallelHash",
            "PhotonBeetleDigest": "Photon-Beetle", "RipeMD128Digest": "RIPEMD-128",
            "RipeMD160Digest": "RIPEMD-160", "RipeMD256Digest": "RIPEMD-256", "RipeMD320Digest": "RIPEMD-320",
            "Sha1Digest": "SHA-1", "Sha224Digest": "SHA-224", "Sha256Digest": "SHA-256",
            "Sha384Digest": "SHA-384", "SHA3Digest": "SHA3-256", "Sha512Digest": "SHA-512",
            "Sha512tDigest": "SHA-512/256", "ShakeDigest": "SHAKE256", "SkeinDigest": "Skein",
            "SM3Digest": "SM3", "SparkleDigest": "Sparkle", "TigerDigest": "Tiger",
            "TupleHash": "TupleHash", "WhirlpoolDigest": "Whirlpool", "XoodyakDigest": "Xoodyak",
            "CSHAKEDigest": "cSHAKE",
            # MACs
            "CMac": "CMAC", "GMac": "GMAC", "HMac": "HMAC", "KMac": "KMAC", "Poly1305": "Poly1305",
            "SipHash": "SipHash-2-4", "CbcBlockCipherMac": "CBC-MAC", "CfbBlockCipherMac": "CFB-MAC",
            "GOST28147Mac": "GOST28147-MAC", "DSTU7564Mac": "DSTU-7564", "ISO9797Alg3Mac": "ISO9797-Alg3-MAC",
            # KDF / generators
            "Argon2BytesGenerator": "Argon2id", "BCrypt": "bcrypt", "OpenBsdBCrypt": "bcrypt",
            "HkdfBytesGenerator": "HKDF", "Kdf1BytesGenerator": "KDF1", "Kdf2BytesGenerator": "KDF2",
            "Pkcs5S2ParametersGenerator": "PBKDF2", "Pkcs12ParametersGenerator": "PBKDF2",
            "SCrypt": "scrypt", "OpenSSLPBEParametersGenerator": "PBKDF2", "Mgf1BytesGenerator": "MGF1",
            # agreement / asymmetric
            "DHAgreement": "DH", "DHBasicAgreement": "DH", "ECDHBasicAgreement": "ECDH",
            "ECDHCBasicAgreement": "ECDH", "ECDHRawAgreement": "ECDH", "ECMqvBasicAgreement": "ECMQV",
            "X25519Agreement": "X25519", "X448Agreement": "X448", "SM2KeyExchange": "SM2",
            "Ed25519Signer": "Ed25519", "Ed25519KeyPairGenerator": "Ed25519",
            "Ed448Signer": "Ed448", "Ed448KeyPairGenerator": "Ed448",
            "X25519KeyPairGenerator": "X25519", "X448KeyPairGenerator": "X448",
            "SM2Signer": "SM2", "DsaSigner": "DSA", "DSASigner": "DSA", "ECDSASigner": "ECDSA",
            "RsaDigestSigner": "RSA", "RSADigestSigner": "RSA",
            # post-quantum
            "MLDsaKeyPairGenerator": "ML-DSA-65", "MLKemKeyPairGenerator": "ML-KEM-768",
            "SlhDsaKeyPairGenerator": "SLH-DSA-SHA2-128s", "CompositeMLDsaKeyPairGenerator": "Composite-ML-DSA",
            "SPHINCSPlusSigner": "SLH-DSA-SHA2-128s", "SPHINCSPlusKeyPairGenerator": "SLH-DSA-SHA2-128s",
            "FalconSigner": "FN-DSA", "FalconKeyParameters": "FN-DSA",
            "LmsKeyPairGenerator": "LMS", "HssKeyPairGenerator": "HSS",
            "MLKem": "ML-KEM-768", "MLDsa": "ML-DSA-65", "SlhDsa": "SLH-DSA-SHA2-128s",
        }
        bc_re = re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(bc_map, key=len, reverse=True)) + r")\b")
        seen_bc: set[str] = set()
        for bm in bc_re.finditer(masked):
            tok = bm.group(1)
            if tok in seen_bc:
                continue
            seen_bc.add(tok)
            raw = bc_map[tok]
            fn = None
            if raw in ("AES-GCM", "AES-CCM", "AES-EAX", "AES-OCB", "ChaCha20-Poly1305", "XChaCha20-Poly1305",
                       "AES", "AES-WRAP", "ARIA", "ARIA-WRAP", "Blowfish", "Camellia", "Camellia-WRAP",
                       "CAST5", "CAST6", "ChaCha20", "DES", "3DES", "DSTU-7624", "GOST", "Grain-128AEAD",
                       "HC128", "HC256", "IDEA", "ECIES", "ISAAC", "Noekeon", "RC2", "RC4", "RC5", "RC6",
                       "RSA", "Salsa20", "SEED", "SEED-WRAP", "Serpent", "Skipjack", "SM2", "SM4",
                       "Sparkle", "TEA", "Threefish", "Twofish", "VMPC"):
                fn = ["encrypt", "decrypt"]
            elif raw in ("MD2", "MD4", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512",
                         "SHA3-256", "SHA-512/256", "BLAKE2b-256", "BLAKE2s-256", "BLAKE3", "Whirlpool",
                         "Tiger", "RIPEMD-128", "RIPEMD-160", "RIPEMD-256", "RIPEMD-320", "SM3", "Keccak",
                         "Haraka", "Ascon", "DSTU-7564", "GOST R 34.11-2012", "GOST R 34.11-94",
                         "Photon-Beetle", "Skein", "Sparkle", "Xoodyak"):
                fn = ["digest"]
            elif raw in ("CMAC", "GMAC", "HMAC", "KMAC", "Poly1305", "SipHash-2-4", "CBC-MAC", "CFB-MAC",
                         "GOST28147-MAC", "ISO9797-Alg3-MAC"):
                fn = ["tag"]
            elif raw in ("PBKDF2", "scrypt", "Argon2id", "bcrypt", "HKDF", "KDF1", "KDF2", "MGF1"):
                fn = ["keyderive"]
            elif raw in ("DH", "ECDH", "ECMQV", "X25519", "X448"):
                fn = ["keyderive"]
            elif raw in ("Ed25519", "Ed448", "SM2", "DSA", "ECDSA", "RSA", "FN-DSA"):
                fn = ["sign", "verify"]
            add_algo(ctx, src, bm.start(), raw, "py.csharp.bouncycastle", functions=fn)

    # --- strong PQC / hybrid literals in C# -----------------------------------
    for lit in src.literals:
        v = lit.value.strip()
        for mm in re.finditer(r"\b(?:ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87))\b", v):
            add_algo(ctx, src, lit.start, mm.group(0), "py.csharp.algorithm",
                     functions=["keygen"] if "KEM" in mm.group(0) else ["sign", "verify"])
        for mm in re.finditer(r"\bSLH-DSA-(SHA2|SHAKE)-(128|192|256)([fs])\b", v, re.I):
            add_algo(ctx, src, lit.start,
                     f"SLH-DSA-{mm.group(1).upper()}-{mm.group(2)}{mm.group(3).lower()}",
                     "py.csharp.algorithm", functions=["sign", "verify"])
        if re.search(r"X25519MLKEM(768|1024)", v, re.I):
            m = re.search(r"X25519MLKEM(768|1024)", v, re.I)
            add_algo(ctx, src, lit.start, "X25519", "py.csharp.algorithm", functions=["keyderive"])
            add_algo(ctx, src, lit.start, f"ML-KEM-{m.group(1)}", "py.csharp.algorithm", functions=["keygen"])
            add_algo(ctx, src, lit.start, "combiner", "py.csharp.algorithm", functions=["keyderive"])

    # --- imports finding ---------------------------------------------------------
    for m in re.finditer(r"^[ \t]*using\s+(System\.Security\.Cryptography|System\.IdentityModel\.Tokens\.Jwt|Org\.BouncyCastle\.Crypto|Microsoft\.IdentityModel)\b", masked, re.M):
        ctx.add_finding(
            rule_id="py.csharp.import", message=f"C# crypto namespace import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break
