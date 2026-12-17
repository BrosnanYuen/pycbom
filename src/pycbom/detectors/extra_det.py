"""Swift and Ruby source detectors (cdxgen union-parity languages)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, arg_value, call_args, const_strings, detect_literal_arg, find_int, first_arg

_RULES = [
    ("py.swift.cryptokit", "Swift CryptoKit primitive", "Cryptography", "info", ["cdxgen:swift"]),
    ("py.swift.commoncrypto", "Swift CommonCrypto primitive", "Cryptography", "info", ["cdxgen:swift"]),
    ("py.swift.security", "Swift Security framework key usage", "Cryptography", "info", ["cdxgen:swift"]),
    ("py.swift.import", "Swift crypto framework import", "Library Import", "low", []),
    ("py.ruby.openssl", "Ruby OpenSSL usage", "Cryptography", "info", ["cdxgen:ruby"]),
    ("py.ruby.digest", "Ruby Digest usage", "Hash Function", "info", ["cdxgen:ruby"]),
    ("py.ruby.jwt", "Ruby JWT library", "Asymmetric Encryption", "info", []),
    ("py.ruby.bcrypt", "Ruby bcrypt usage", "Key Derivation Function", "info", []),
    ("py.ruby.rbnacl", "Ruby RbNaCl usage", "Cryptography", "info", []),
    ("py.ruby.weak.random", "Ruby weak random", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.ruby.import", "Ruby crypto library import", "Library Import", "low", []),
]
for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language="swift" if ".swift" in _rid else "ruby",
                  category=_cat, severity=_sev, parity_refs=_parity, tags=("swift" if ".swift" in _rid else "ruby",))

_SWIFT_CURVES = {
    "P256": "P-256", "P384": "P-384", "P521": "P-521", "Curve25519": None,
}


def detect_swift(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)

    # CryptoKit digests
    for m in re.finditer(r"\b(?:Insecure\s*\.\s*)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*hash\s*\(", masked):
        cls = m.group(1)
        prefix = masked[max(0, m.start() - 12):m.start()]
        name = {"MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
                "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3_256": "SHA3-256",
                "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512"}[cls]
        add_algo(ctx, src, m.start(), name, "py.swift.cryptokit", functions=["digest"], symbol=f"{cls}.hash")
    # CryptoKit AEAD
    for m in re.finditer(r"\bAES\s*\.\s*GCM\s*\.\s*(seal|open)\s*\(", masked):
        win = text[m.start():m.start() + 240]
        bits = find_int(win, [r"SymmetricKey\s*\(\s*size\s*:\s*\.\s*bits\s*\(\s*(\d{3})\s*\)"])
        add_algo(ctx, src, m.start(), "AES", "py.swift.cryptokit", key_size=bits, mode="gcm",
                 functions=["encrypt" if m.group(1) == "seal" else "decrypt"], symbol="AES.GCM")
    for m in re.finditer(r"\bChaChaPoly\s*\.\s*(seal|open)\s*\(", masked):
        add_algo(ctx, src, m.start(), "ChaCha20-Poly1305", "py.swift.cryptokit",
                 functions=["encrypt" if m.group(1) == "seal" else "decrypt"])
    for m in re.finditer(r"\bHMAC\s*<\s*(SHA256|SHA384|SHA512|Insecure\s*\.\s*SHA1)\s*>\s*\(", masked):
        raw = m.group(1)
        dig = "SHA-256" if "256" in raw else ("SHA-384" if "384" in raw else ("SHA-512" if "512" in raw else "SHA-1"))
        add_algo(ctx, src, m.start(), f"HMAC-{dig}", "py.swift.cryptokit", digest=dig, functions=["tag"])
    # Curve types
    for m in re.finditer(r"\b(P256|P384|P521|Curve25519)\s*\.\s*(Signing|KeyAgreement)\b", masked):
        base, usage = m.group(1), m.group(2)
        if base == "Curve25519":
            raw = "Ed25519" if usage == "Signing" else "X25519"
            add_algo(ctx, src, m.start(), raw, "py.swift.cryptokit",
                     functions=["sign", "verify"] if usage == "Signing" else ["keyderive"])
        else:
            curve = _SWIFT_CURVES.get(base)
            raw = "ECDSA" if usage == "Signing" else "ECDH"
            add_algo(ctx, src, m.start(), raw, "py.swift.cryptokit", curve=curve,
                     functions=["sign", "verify"] if usage == "Signing" else ["keyderive"])
    for m in re.finditer(r"\b(Ed25519|X25519|Ed448|X448)\s*\.\s*(Signing|KeyAgreement)", masked):
        add_algo(ctx, src, m.start(), m.group(1), "py.swift.cryptokit")
    for m in re.finditer(r"\bSymmetricKey\s*\(\s*size\s*:\s*\.\s*bits\s*\(\s*(\d{3})\s*\)\s*\)", masked):
        bits = int(m.group(1))
        if bits in (128, 192, 256):
            # context-free symmetric key; register canonical AES variant only if no AES context? skip to avoid noise
            pass

    # CommonCrypto
    for m in re.finditer(r"\b(?:CC_MD5|CC_SHA1|CC_SHA224|CC_SHA256|CC_SHA384|CC_SHA512)\s*\(", masked):
        name = {"CC_MD5": "MD5", "CC_SHA1": "SHA-1", "CC_SHA224": "SHA-224", "CC_SHA256": "SHA-256",
                "CC_SHA384": "SHA-384", "CC_SHA512": "SHA-512"}[m.group(0).split("(")[0].strip()]
        add_algo(ctx, src, m.start(), name, "py.swift.commoncrypto", functions=["digest"])
    for m in re.finditer(r"\bCCCrypt(?:orCreate|orUpdate|orFinal|orRelease|orGetOutputLength)?\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        window = text[max(0, m.start() - 120):end + 120]
        alg = None
        for tok, raw in (("kCCAlgorithmAES", "AES"), ("kCCAlgorithmAES128", "AES"), ("kCCAlgorithmDES", "DES"),
                         ("kCCAlgorithm3DES", "3DES"), ("kCCAlgorithmRC4", "RC4"),
                         ("kCCAlgorithmRC2", "RC2"), ("kCCAlgorithmBlowfish", "Blowfish"),
                         ("kCCAlgorithmCAST", "CAST5")):
            if tok in window:
                alg = raw
                break
        mode = None
        if "kCCModeGCM" in window:
            mode = "gcm"
        elif "kCCModeCBC" in window or "kCCOptionPKCS7Padding" in window:
            mode = "cbc"
        elif "kCCOptionECBMode" in window:
            mode = "ecb"
        if alg:
            add_algo(ctx, src, m.start(), alg, "py.swift.commoncrypto", mode=mode,
                     functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\bCCKeyDerivationPBKDF\s*\(|\bCCCalibratePBKDF\s*\(", masked):
        add_algo(ctx, src, m.start(), "PBKDF2", "py.swift.commoncrypto", functions=["keyderive"])
    for m in re.finditer(r"\bCCHmac\s*\(([^;]*)\)", masked, re.S):
        win = text[m.start():m.start() + 200]
        dig = "SHA-256" if "kCCHmacAlgSHA256" in win else ("SHA-1" if "kCCHmacAlgSHA1" in win else ("MD5" if "kCCHmacAlgMD5" in win else "SHA-512" if "kCCHmacAlgSHA512" in win else None))
        add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.swift.commoncrypto", digest=dig, functions=["tag"])

    # Security framework
    for m in re.finditer(r"\bkSecAttrKeyType(RSA|ECSECPrimeRandom|Ed25519|EC)\b", masked):
        raw = {"RSA": "RSA", "ECSECPrimeRandom": "ECDSA", "Ed25519": "Ed25519", "EC": "ECDSA"}[m.group(1)]
        bits = find_int(text[max(0, m.start() - 200):m.start() + 400], [r"kSecAttrKeySizeInBits[^0-9]{1,12}(\d{3,4})", r"(\d{3,4})"])
        add_algo(ctx, src, m.start(), raw, "py.swift.security", key_size=bits, functions=["keygen"])
    for m in re.finditer(r"\"((?:rsa|ecdsa|ed25519)[A-Za-z0-9]*SHA\d*[A-Za-z0-9]*|rsaEncryption(?:OAEP|PKCS1)?[A-Za-z0-9]*)\"", src.text):
        val = m.group(1)
        if "ecdsa" in val.lower() or val.startswith("ecdsa"):
            dig = registry._canonical_digest_from_name(val)
            add_algo(ctx, src, m.start(), f"ECDSA-{dig}" if dig else "ECDSA", "py.swift.security", digest=dig)
        elif "ed25519" in val.lower():
            add_algo(ctx, src, m.start(), "Ed25519", "py.swift.security")
        elif "oaep" in val.lower():
            add_algo(ctx, src, m.start(), "RSAES-OAEP", "py.swift.security", padding="oaep")
        elif val.lower().startswith("rsa"):
            add_algo(ctx, src, m.start(), "RSA", "py.swift.security")

    for m in re.finditer(r"^\s*import\s+(CryptoKit|CommonCrypto|Security)\b", masked, re.M):
        ctx.add_finding(
            rule_id="py.swift.import", message=f"Swift crypto framework import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break


def detect_ruby(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    consts = const_strings(src)

    for m in re.finditer(r"\bDigest\s*::\s*(MD5|SHA1|SHA256|SHA384|SHA512|RMD160)\b", masked):
        name = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384",
                "SHA512": "SHA-512", "RMD160": "RIPEMD-160"}[m.group(1)]
        add_algo(ctx, src, m.start(), name, "py.ruby.digest", functions=["digest"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*Digest\s*::\s*(MD5|SHA1|SHA256|SHA384|SHA512)\b", masked):
        name = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512"}[m.group(1)]
        add_algo(ctx, src, m.start(), name, "py.ruby.openssl", functions=["digest"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*Digest\s*\.\s*new\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        if v:
            add_algo(ctx, src, m.start(), v, "py.ruby.openssl", functions=["digest"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*Cipher\s*\.\s*new\s*\(", masked):
        v = detect_literal_arg(src, m.end() - 1, consts)
        if v:
            add_algo(ctx, src, m.start(), v, "py.ruby.openssl", functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*Cipher\s*::\s*(AES128|AES192|AES256|DES|DES3|BF|RC4|CAST5|Camellia128|Camellia256)\s*\.\s*new\s*\(\s*:(\w+)", masked):
        alg, mode = m.group(1), m.group(2).lower()
        raw = {"AES128": "AES-128", "AES192": "AES-192", "AES256": "AES-256", "DES": "DES",
               "DES3": "3DES", "BF": "Blowfish", "RC4": "RC4", "CAST5": "CAST5",
               "Camellia128": "Camellia-128", "Camellia256": "Camellia-256"}[alg]
        add_algo(ctx, src, m.start(), raw, "py.ruby.openssl", mode=mode, functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*PKey\s*::\s*(RSA|DSA|EC|DH)\b", masked):
        raw = {"RSA": "RSA", "DSA": "DSA", "EC": "ECDSA", "DH": "DH"}[m.group(1)]
        args, _, _ = call_args(src, m.end()) if m.end() < len(masked) and masked[m.end():m.end() + 40].lstrip().startswith("(") else ("", 0, 0)
        bits = find_int(args, [r"(\d{3,4})"])
        curve = None
        cm = re.search(r"['\"](secp256r1|secp384r1|secp521r1|prime256v1|P-256|P-384|P-521)['\"]", args)
        if cm:
            curve = cm.group(1)
        add_algo(ctx, src, m.start(), raw, "py.ruby.openssl", key_size=bits, curve=curve, functions=["keygen"])
    for m in re.finditer(r"\bOpenSSL\s*::\s*(?:HMAC|KDF\.pbkdf2_hmac|KDF\.scrypt)\b", masked):
        if "HMAC" in m.group(0):
            add_algo(ctx, src, m.start(), "HMAC", "py.ruby.openssl", functions=["tag"])
        elif "pbkdf2" in m.group(0):
            add_algo(ctx, src, m.start(), "PBKDF2", "py.ruby.openssl", functions=["keyderive"])
        else:
            add_algo(ctx, src, m.start(), "scrypt", "py.ruby.openssl", functions=["keyderive"])
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\bJWT\s*\.\s*(encode|decode)\s*\(", masked):
        args, start, end = call_args(src, m.end() - 1)
        labels = re.findall(r"['\"](HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)['\"]", args)
        if not labels and m.group(1) == "encode":
            labels = ["HS256"]
        for lab in dict.fromkeys(labels):
            for meta in expand_jose_label(lab):
                if meta.get("name") and meta["name"] != "unknown":
                    add_algo(ctx, src, m.start(), None, "py.ruby.jwt", meta=meta,
                             functions=["sign"] if m.group(1) == "encode" else ["verify"])
    for m in re.finditer(r"\bBCrypt\s*::\s*(?:Password|Engine)\b", masked):
        add_algo(ctx, src, m.start(), "bcrypt", "py.ruby.bcrypt", functions=["keyderive"])
    for m in re.finditer(r"\bRbNaCl\s*::\s*(\w+)", masked):
        cls = m.group(1)
        raw = None
        if cls in ("SecretBox", "SimpleBox", "Authenticator"):
            raw = "XSalsa20-Poly1305"
        elif cls in ("SigningKey", "VerifyKey"):
            raw = "Ed25519"
        elif cls in ("PrivateKey", "PublicKey", "Box", "SecretKey"):
            raw = "X25519"
        elif cls == "Hash":
            raw = "SHA-512"
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.ruby.rbnacl")
    for m in re.finditer(r"(?<![\w:])rand\s*\(|\bRandom\s*\.\s*(?:new|rand)\b", masked):
        ctx.add_finding(
            rule_id="py.ruby.weak.random", message="Ruby rand/Random is not cryptographically secure",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use SecureRandom.",
        )
    for m in re.finditer(r"^\s*require\s+['\"](openssl|digest|jwt|bcrypt|rbnacl|securerandom)['\"]", text, re.M):
        ctx.add_finding(
            rule_id="py.ruby.import", message=f"Ruby crypto library import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break
