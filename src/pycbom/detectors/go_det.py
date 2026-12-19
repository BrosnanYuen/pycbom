"""Go source detector (crypto stdlib, x/crypto, TLS config, JWT)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..crypto.tls import parse_tls_cipher_suite
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, balanced_end, call_args, find_int

_LANG = "go"

_RULES = [
    ("py.go.stdlib", "Go crypto stdlib call", "Cryptography", "info", ["cryptoscan:LIB-GO-001", "qdarpan:go", "sonar:go.crypto"]),
    ("py.go.xcrypto", "golang.org/x/crypto call", "Cryptography", "info", ["sonar:go.xcrypto"]),
    ("py.go.tls.config", "Go crypto/tls configuration", "Protocol", "info", ["sonar:go.crypto"]),
    ("py.go.tls.weak", "Go TLS weak protocol configuration", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.go.tls.verify_bypass", "Go TLS verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.go.weak.random", "Go math/rand non-cryptographic randomness", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.go.jwt", "Go JWT library", "Asymmetric Encryption", "info", ["cdxgen:go"]),
    ("py.go.import", "Go crypto package import", "Library Import", "low", ["cryptoscan:LIB-GO-001"]),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("go",))

_GO_DIGESTS = {
    "crypto.MD5": "MD5", "crypto.SHA1": "SHA-1", "crypto.SHA224": "SHA-224",
    "crypto.SHA256": "SHA-256", "crypto.SHA384": "SHA-384", "crypto.SHA512": "SHA-512",
    "crypto.SHA512_224": "SHA-512/224", "crypto.SHA512_256": "SHA-512/256",
    "crypto.SHA3_224": "SHA3-224", "crypto.SHA3_256": "SHA3-256",
    "crypto.SHA3_384": "SHA3-384", "crypto.SHA3_512": "SHA3-512",
    "crypto.MD4": "MD4",
}


def _go_imports(src) -> dict[str, str]:
    text = src.text
    out: dict[str, str] = {}

    def add_line(line: str) -> None:
        m = re.match(r'\s*(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"', line)
        if not m:
            return
        alias, path = m.group(1), m.group(2)
        if alias == "_":
            return
        if alias and alias != ".":
            local = alias
        else:
            parts = [p for p in path.split("/") if p]
            local = parts[-1] if parts else path
            if re.match(r"^v\d+$", local) and len(parts) >= 2:
                local = parts[-2]
        out[local] = path

    for m in re.finditer(r'^\s*import\s+(?:[A-Za-z_]\w*|\.)\s+"([^"]+)"', text, re.M):
        add_line(re.sub(r"^\s*import\s+", "", m.group(0)))
    for m in re.finditer(r'^\s*import\s+"([^"]+)"', text, re.M):
        add_line(re.sub(r"^\s*import\s+", "", m.group(0)))
    for m in re.finditer(r"import\s*\((.*?)\)", text, re.S):
        for line in m.group(1).splitlines():
            if '"' in line and not line.strip().startswith("//"):
                add_line(line)
    return out


def _digest_from_args(args: str) -> str | None:
    for token, dig in _GO_DIGESTS.items():
        if token in args:
            return dig
    m = re.search(r"\b(sha256|sha512|sha384|sha1|md5)\s*\.\s*New\b", args)
    if m:
        return {"sha256": "SHA-256", "sha512": "SHA-512", "sha384": "SHA-384",
                "sha1": "SHA-1", "md5": "MD5"}[m.group(1)]
    m = re.search(r"\bsha3\s*\.\s*New(224|256|384|512)\b", args)
    if m:
        return f"SHA3-{m.group(1)}"
    return None


def _go_curve(text: str) -> str | None:
    m = re.search(r"(?:elliptic|ecdh)\s*\.\s*(P224|P256|P384|P521|X25519)\b", text)
    if not m:
        return None
    return {"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521", "X25519": "X25519"}[m.group(1)]


def detect_go(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    imports = _go_imports(src)
    imported_paths = set(imports.values())

    def call_iter(local: str):
        for m in re.finditer(rf"\b{re.escape(local)}\s*\.\s*([A-Za-z_]\w*)\s*\(", masked):
            yield m, m.group(1), m.end() - 1

    handled: set[str] = set()

    for local, path in imports.items():
        handled.add(local)
        base_path = path
        # Normalize version suffix in third-party paths (jwt/v5)
        short = "/".join(p for p in path.split("/") if not re.match(r"^v\d+$", p))

        for m, fn, open_pos in call_iter(local):
            args, start, end = call_args(src, open_pos)
            pos = m.start()

            if path == "crypto/aes":
                if fn == "NewCipher":
                    add_algo(ctx, src, pos, "AES", "py.go.stdlib", functions=["encrypt", "decrypt"],
                             symbol=f"{local}.NewCipher")
            elif path == "crypto/cipher":
                mode_fn = {"NewGCM": ("gcm", "AES-GCM"), "NewGCMWithNonceSize": ("gcm", "AES-GCM"),
                           "NewGCMWithTagSize": ("gcm", "AES-GCM"), "NewGCMWithRandomNonce": ("gcm", "AES-GCM"),
                           "NewCBCEncrypter": ("cbc", "AES-CBC"), "NewCBCDecrypter": ("cbc", "AES-CBC"),
                           "NewCTR": ("ctr", "AES-CTR"), "NewCFBEncrypter": ("cfb", "AES-CFB"),
                           "NewCFBDecrypter": ("cfb", "AES-CFB"), "NewOFB": ("ofb", "AES-OFB")}
                if fn in mode_fn:
                    mode, raw = mode_fn[fn]
                    add_algo(ctx, src, pos, raw, "py.go.stdlib", mode=mode,
                             functions=["encrypt", "decrypt"], symbol=f"{local}.{fn}")
            elif path == "crypto/des":
                if fn == "NewCipher":
                    add_algo(ctx, src, pos, "DES", "py.go.stdlib", functions=["encrypt", "decrypt"])
                elif fn == "NewTripleDESCipher":
                    add_algo(ctx, src, pos, "3DES", "py.go.stdlib", functions=["encrypt", "decrypt"])
            elif path == "crypto/rc4":
                if fn == "NewCipher":
                    add_algo(ctx, src, pos, "RC4", "py.go.stdlib", functions=["encrypt", "decrypt"])
            elif path == "crypto/rsa":
                if fn == "GenerateKey":
                    bits = find_int(args, [r",\s*(\d{3,4})\s*\)?"])
                    add_algo(ctx, src, pos, "RSA", "py.go.stdlib", key_size=bits, functions=["keygen"])
                elif fn in ("EncryptOAEP", "DecryptOAEP"):
                    dig = _digest_from_args(args)
                    add_algo(ctx, src, pos, "RSAES-OAEP", "py.go.stdlib", digest=dig, padding="oaep",
                             functions=["encrypt" if "Encrypt" in fn else "decrypt"])
                elif fn in ("EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey"):
                    add_algo(ctx, src, pos, "RSAES-PKCS1-v1_5", "py.go.stdlib", padding="pkcs1v15",
                             functions=["encrypt" if "Encrypt" in fn else "decrypt"])
                elif fn in ("SignPKCS1v15", "VerifyPKCS1v15"):
                    dig = _digest_from_args(args)
                    raw = f"RSASSA-PKCS1-v1_5-{dig}" if dig else "RSASSA-PKCS1-v1_5"
                    add_algo(ctx, src, pos, raw, "py.go.stdlib", digest=dig, padding="pkcs1v15",
                             functions=["sign" if fn.startswith("Sign") else "verify"])
                elif fn in ("SignPSS", "VerifyPSS"):
                    dig = _digest_from_args(args)
                    raw = f"RSASSA-PSS-{dig}" if dig else "RSASSA-PSS"
                    add_algo(ctx, src, pos, raw, "py.go.stdlib", digest=dig,
                             functions=["sign" if fn.startswith("Sign") else "verify"])
            elif path == "crypto/ecdsa":
                if fn == "GenerateKey":
                    add_algo(ctx, src, pos, "ECDSA", "py.go.stdlib", curve=_go_curve(args), functions=["keygen"])
                elif fn in ("SignASN1", "Sign", "VerifyASN1", "Verify"):
                    dig = _digest_from_args(args)
                    add_algo(ctx, src, pos, f"ECDSA-{dig}" if dig else "ECDSA", "py.go.stdlib",
                             digest=dig, functions=["sign" if fn.startswith("Sign") else "verify"])
                elif fn in ("ParseRawPrivateKey", "ParseUncompressedPublicKey"):
                    add_algo(ctx, src, pos, "ECDSA", "py.go.stdlib")
            elif path == "crypto/ed25519":
                add_algo(ctx, src, pos, "Ed25519", "py.go.stdlib",
                         functions=["keygen"] if "Generate" in fn or "NewKeyFromSeed" in fn else ["sign", "verify"])
            elif path == "crypto/ecdh":
                if fn in ("P256", "P384", "P521", "X25519"):
                    if fn == "X25519":
                        add_algo(ctx, src, pos, "X25519", "py.go.stdlib", functions=["keyderive"])
                    else:
                        add_algo(ctx, src, pos, "ECDH", "py.go.stdlib", curve=fn.replace("P", "P-"), functions=["keyderive"])
            elif path == "crypto/elliptic":
                if fn in ("P224", "P256", "P384", "P521"):
                    add_algo(ctx, src, pos, "ECDSA", "py.go.stdlib", curve=fn.replace("P", "P-"))
            elif path == "crypto/dsa":
                add_algo(ctx, src, pos, "DSA", "py.go.stdlib",
                         functions=["keygen"] if "Generate" in fn else ["sign", "verify"])
            elif path == "crypto/md5":
                add_algo(ctx, src, pos, "MD5", "py.go.stdlib", functions=["digest"])
            elif path == "crypto/sha1":
                add_algo(ctx, src, pos, "SHA-1", "py.go.stdlib", functions=["digest"])
            elif path == "crypto/sha256":
                add_algo(ctx, src, pos, "SHA-256", "py.go.stdlib", functions=["digest"])
            elif path == "crypto/sha512":
                if fn in ("New384", "Sum384"):
                    add_algo(ctx, src, pos, "SHA-384", "py.go.stdlib", functions=["digest"])
                elif fn in ("New512_224", "Sum512_224"):
                    add_algo(ctx, src, pos, "SHA-512/224", "py.go.stdlib", functions=["digest"])
                elif fn in ("New512_256", "Sum512_256"):
                    add_algo(ctx, src, pos, "SHA-512/256", "py.go.stdlib", functions=["digest"])
                else:
                    add_algo(ctx, src, pos, "SHA-512", "py.go.stdlib", functions=["digest"])
            elif path == "crypto/sha3":
                mapping = {"New224": "SHA3-224", "Sum224": "SHA3-224", "New256": "SHA3-256", "Sum256": "SHA3-256",
                           "New384": "SHA3-384", "Sum384": "SHA3-384", "New512": "SHA3-512", "Sum512": "SHA3-512"}
                if fn in mapping:
                    add_algo(ctx, src, pos, mapping[fn], "py.go.stdlib", functions=["digest"])
                elif fn in ("NewShake128", "NewShake256"):
                    add_algo(ctx, src, pos, "SHAKE128" if "128" in fn else "SHAKE256", "py.go.stdlib", functions=["digest"])
                elif fn in ("NewKMAC128", "NewKMAC256"):
                    add_algo(ctx, src, pos, "KMAC128" if "128" in fn else "KMAC256", "py.go.stdlib", functions=["tag"])
            elif path == "crypto/hmac":
                dig = _digest_from_args(args)
                raw = f"HMAC-{dig}" if dig else "HMAC"
                add_algo(ctx, src, pos, raw, "py.go.stdlib", digest=dig, functions=["tag"])
            elif path == "crypto/hkdf":
                dig = _digest_from_args(args)
                add_algo(ctx, src, pos, "HKDF", "py.go.stdlib", digest=dig, functions=["keyderive"])
            elif path == "crypto/pbkdf2":
                dig = _digest_from_args(args)
                add_algo(ctx, src, pos, "PBKDF2", "py.go.stdlib", digest=dig, functions=["keyderive"])
            elif path == "crypto/mlkem":
                if "1024" in fn:
                    add_algo(ctx, src, pos, "ML-KEM-1024", "py.go.stdlib", functions=["keygen"])
                else:
                    add_algo(ctx, src, pos, "ML-KEM-768", "py.go.stdlib", functions=["keygen"])
            elif path == "crypto/mldsa":
                m2 = re.search(r"(44|65|87)", fn + args)
                size = m2.group(1) if m2 else "65"
                add_algo(ctx, src, pos, f"ML-DSA-{size}", "py.go.stdlib", functions=["keygen"])
            elif path == "crypto/sha3":
                pass
            elif path == "crypto/rand":
                pass
            elif path == "math/rand":
                ctx.add_finding(
                    rule_id="py.go.weak.random", message="math/rand is not cryptographically secure",
                    category="Random Number Generation", severity="low", confidence="medium",
                    evidence_kind="call", location=make_location(src, pos),
                    remediation="Use crypto/rand.",
                )
            elif path == "crypto/tls":
                pass  # handled below by direct tokens
            elif path == "crypto/aes" or path.startswith("golang.org/x/crypto/"):
                if path.endswith("/bcrypt"):
                    add_algo(ctx, src, pos, "bcrypt", "py.go.xcrypto", functions=["keyderive"])
                elif path.endswith("/scrypt"):
                    add_algo(ctx, src, pos, "scrypt", "py.go.xcrypto", functions=["keyderive"])
                elif path.endswith("/pbkdf2"):
                    add_algo(ctx, src, pos, "PBKDF2", "py.go.xcrypto",
                             digest=_digest_from_args(args), functions=["keyderive"])
                elif path.endswith("/hkdf"):
                    add_algo(ctx, src, pos, "HKDF", "py.go.xcrypto",
                             digest=_digest_from_args(args), functions=["keyderive"])
                elif path.endswith("/chacha20poly1305"):
                    raw = "XChaCha20-Poly1305" if "NewX" == fn else "ChaCha20-Poly1305"
                    add_algo(ctx, src, pos, raw, "py.go.xcrypto", functions=["encrypt", "decrypt"])
                elif path.endswith("/chacha20"):
                    add_algo(ctx, src, pos, "ChaCha20", "py.go.xcrypto", functions=["encrypt", "decrypt"])
                elif path.endswith("/curve25519"):
                    add_algo(ctx, src, pos, "X25519", "py.go.xcrypto", functions=["keyderive"])
                elif path.endswith("/ed25519"):
                    add_algo(ctx, src, pos, "Ed25519", "py.go.xcrypto",
                             functions=["keygen"] if "Generate" in fn else ["sign", "verify"])
                elif path.endswith("/blake2b"):
                    raw = "BLAKE2b-512" if "512" in fn else "BLAKE2b-256"
                    add_algo(ctx, src, pos, raw, "py.go.xcrypto", functions=["digest"])
                elif path.endswith("/blake2s"):
                    add_algo(ctx, src, pos, "BLAKE2s-256", "py.go.xcrypto", functions=["digest"])
                elif path.endswith("/argon2"):
                    raw = "Argon2id" if fn == "IDKey" else "Argon2"
                    add_algo(ctx, src, pos, raw, "py.go.xcrypto", functions=["keyderive"])
                elif path.endswith("/nacl/secretbox"):
                    add_algo(ctx, src, pos, "XSalsa20-Poly1305", "py.go.xcrypto")
                elif path.endswith("/nacl/box"):
                    add_algo(ctx, src, pos, "X25519", "py.go.xcrypto")
                elif path.endswith("/nacl/sign"):
                    add_algo(ctx, src, pos, "Ed25519", "py.go.xcrypto")
            elif path == "crypto/tls" or short == "crypto/tls":
                pass
            elif "cloudflare/circl" in path or path.startswith("circl/"):
                low_path = path.lower()
                if "mlkem" in low_path:
                    size = "1024" if "1024" in low_path else ("512" if "512" in low_path else "768")
                    add_algo(ctx, src, pos, f"ML-KEM-{size}", "py.go.jwt")
                elif "mldsa" in low_path or "dilithium" in low_path:
                    sm = re.search(r"(44|65|87)", path + "/" + fn + "/" + args)
                    size = sm.group(1) if sm else "65"
                    add_algo(ctx, src, pos, f"ML-DSA-{size}", "py.go.jwt", functions=["sign", "verify"])
                elif "slhdsa" in low_path:
                    sm = re.search(r"(SHA2|SHAKE)_(128|192|256)([fs])", fn + "/" + args, re.I)
                    if sm:
                        raw = f"SLH-DSA-{sm.group(1).upper()}-{sm.group(2)}{sm.group(3).lower()}"
                    else:
                        raw = "SLH-DSA-SHA2-128s"
                    add_algo(ctx, src, pos, raw, "py.go.jwt", functions=["sign", "verify"])
                elif "/xof" in low_path or "xof/" in low_path or "sha3" in low_path:
                    if "shake256" in (fn + args).lower() or "Shake256" in fn:
                        add_algo(ctx, src, pos, "SHAKE256", "py.go.jwt", functions=["digest"])
                    elif "shake128" in (fn + args).lower() or "Shake128" in fn:
                        add_algo(ctx, src, pos, "SHAKE128", "py.go.jwt", functions=["digest"])
                elif "xwing" in low_path:
                    add_algo(ctx, src, pos, "X25519", "py.go.jwt", functions=["keyderive"])
                    add_algo(ctx, src, pos, "ML-KEM-768", "py.go.jwt", functions=["keyderive"])
                    add_algo(ctx, src, pos, "combiner", "py.go.jwt", functions=["keyderive"])
                elif "ed25519" in low_path or "ed448" in low_path or "x25519" in low_path:
                    raw = "Ed25519" if "ed25519" in low_path else ("Ed448" if "ed448" in low_path else "X25519")
                    add_algo(ctx, src, pos, raw, "py.go.jwt")
            elif "golang-jwt" in path or "jwt-go" in path or path.endswith("/jwt") or "/jwt/" in path:
                # handled by token regex below
                pass
            elif "jwx" in path and "/jwa" in path:
                pass

    # --- PQC / SHAKE identifiers and literals (circl, stdlib, etc.) -----------
    for m in re.finditer(r"\bML-?KEM-?(512|768|1024)\b|\bmlkem(512|768|1024)\b", masked, re.I):
        size = re.search(r"(512|768|1024)", m.group(0)).group(1)
        add_algo(ctx, src, m.start(), f"ML-KEM-{size}", "py.go.stdlib" if "crypto/mlkem" in masked else "py.go.jwt",
                 functions=["keygen"])
    for m in re.finditer(r"\bML-?DSA-?(44|65|87)\b|\bmldsa(44|65|87)\b", masked, re.I):
        size = re.search(r"(44|65|87)", m.group(0)).group(1)
        add_algo(ctx, src, m.start(), f"ML-DSA-{size}", "py.go.jwt", functions=["sign", "verify"])
    for m in re.finditer(r"\bslhdsa\s*\.\s*(SHA2|SHAKE)_(128|192|256)([fs])\b", masked, re.I):
        raw = f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}"
        add_algo(ctx, src, m.start(), raw, "py.go.jwt", functions=["sign", "verify"])
    for m in re.finditer(r"\bSLH-DSA-(SHA2|SHAKE)-(128|192|256)([fs])\b", masked, re.I):
        raw = f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}"
        add_algo(ctx, src, m.start(), raw, "py.go.jwt", functions=["sign", "verify"])
    for m in re.finditer(r"\b(SHAKE128|SHAKE256|KMAC128|KMAC256)\b", masked):
        add_algo(ctx, src, m.start(), m.group(1), "py.go.jwt", functions=["digest"])
    if "xwing" in masked.lower() or "x-wing" in masked.lower():
        xm = re.search(r"(?:xwing|X-Wing|x_wing|x-wing)", masked)
        if xm:
            add_algo(ctx, src, xm.start(), "X25519", "py.go.jwt", functions=["keyderive"])
            add_algo(ctx, src, xm.start(), "ML-KEM-768", "py.go.jwt", functions=["keyderive"])
            add_algo(ctx, src, xm.start(), "combiner", "py.go.jwt", functions=["keyderive"])
    # Hybrid post-quantum TLS key-exchange groups (including test constants).
    for m in re.finditer(r"\b(X25519MLKEM768|SecP256r1MLKEM768|P256MLKEM768)\b", masked, re.I):
        tok = m.group(1).lower()
        if tok.startswith("x25519"):
            add_algo(ctx, src, m.start(), "X25519", "py.go.tls.config", functions=["keyderive"])
        else:
            add_algo(ctx, src, m.start(), "ECDH", "py.go.tls.config", curve="P-256", functions=["keyderive"])
        add_algo(ctx, src, m.start(), "ML-KEM-768", "py.go.tls.config", functions=["keyderive"])
        add_algo(ctx, src, m.start(), "combiner", "py.go.tls.config", functions=["keyderive"])

    # --- Go JWT token constants anywhere ------------------------------------
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\b(?:jwt\s*\.\s*SigningMethod|jwa\s*\.\s*)(HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|EdDSA|PS256|PS384|PS512|Ed25519)\b", masked):
        label = m.group(1)
        for meta in expand_jose_label(label):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.go.jwt", meta=meta, functions=["sign", "verify"])

    # --- TLS config structs and constants ------------------------------------
    for m in re.finditer(r"\btls\s*\.\s*Config\s*\{", masked):
        brace_pos = masked.find("{", m.start())
        end = balanced_end(masked, brace_pos)
        span_text = text[brace_pos:end]
        loc = make_location(src, m.start(), symbol="tls.Config")
        for vm in re.finditer(r"\b(MinVersion|MaxVersion)\s*:\s*tls\s*\.\s*VersionTLS(10|11|12|13)\b", span_text):
            ver = {"10": "1.0", "11": "1.1", "12": "1.2", "13": "1.3"}[vm.group(2)]
            weak = ver in ("1.0", "1.1")
            ctx.add_protocol(
                "tls", version=ver, location=loc, rule_id="py.go.tls.weak" if weak else "py.go.tls.config",
                message=f"Go tls.Config {vm.group(1)}: tls.VersionTLS{vm.group(2)}",
                severity="medium" if weak else "info", evidence_kind="protocol-config",
            )
        for cm in re.finditer(r"\b(?:CipherSuites|cipherSuites)\s*:\s*\[\s*\]uint16\s*\{([^}]*)\}", span_text):
            for tm in re.finditer(r"tls\s*\.\s*(TLS_[A-Z0-9_]+)", cm.group(1)):
                suite = parse_tls_cipher_suite(tm.group(1))
                ctx.add_protocol(
                    "tls", version=suite.get("version"), location=loc,
                    cipher_suites=[{"name": tm.group(1)}],
                    rule_id="py.go.tls.weak" if suite.get("weak") else "py.go.tls.config",
                    message=f"Go TLS cipher suite {tm.group(1)}",
                    severity="medium" if suite.get("weak") else "info",
                    evidence_kind="protocol-config",
                )
                for part in suite.get("parts", []):
                    add_algo(ctx, src, m.start(), part, "py.go.tls.config")
        for gm in re.finditer(r"\b(?:CurvePreferences|curvePreferences)\s*:\s*\[\s*\]tls\.CurveID\s*\{([^}]*)\}", span_text):
            for g in re.finditer(r"tls\s*\.\s*(CurveP256|CurveP384|CurveP521|X25519|X25519MLKEM768|CurveP224)\b", gm.group(1)):
                if g.group(1) == "X25519MLKEM768":
                    add_algo(ctx, src, m.start(), "combiner", "py.go.tls.config", functions=["keyderive"])
                    add_algo(ctx, src, m.start(), "X25519", "py.go.tls.config", functions=["keyderive"])
                    add_algo(ctx, src, m.start(), "ML-KEM-768", "py.go.tls.config", functions=["keyderive"])
                elif g.group(1) == "X25519":
                    add_algo(ctx, src, m.start(), "X25519", "py.go.tls.config", functions=["keyderive"])
                else:
                    curve = {"CurveP256": "P-256", "CurveP384": "P-384", "CurveP521": "P-521", "CurveP224": "P-224"}[g.group(1)]
                    add_algo(ctx, src, m.start(), "ECDH", "py.go.tls.config", curve=curve, functions=["keyderive"])
        if re.search(r"\bInsecureSkipVerify\s*:\s*true\b", span_text):
            ctx.add_finding(
                rule_id="py.go.tls.verify_bypass",
                message="Go tls.Config sets InsecureSkipVerify: true",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="protocol-config", location=loc,
                remediation="Remove InsecureSkipVerify and configure RootCAs.",
            )
    # Standalone TLS version / cipher suite constants
    for m in re.finditer(r"\btls\s*\.\s*VersionTLS(10|11|12|13)\b", masked):
        ver = {"10": "1.0", "11": "1.1", "12": "1.2", "13": "1.3"}[m.group(1)]
        weak = ver in ("1.0", "1.1")
        ctx.add_protocol(
            "tls", version=ver, location=make_location(src, m.start(), symbol=m.group(0)),
            rule_id="py.go.tls.weak" if weak else "py.go.tls.config",
            message=f"Go TLS version {ver} referenced", severity="medium" if weak else "info",
            evidence_kind="protocol-config",
        )
    for m in re.finditer(r"\btls\s*\.\s*(TLS_[A-Z0-9_]+)\b", masked):
        suite = parse_tls_cipher_suite(m.group(1))
        for part in suite.get("parts", []):
            add_algo(ctx, src, m.start(), part, "py.go.tls.config")

    # imports finding (one per file)
    for path in sorted(imported_paths):
        if path.startswith("crypto/") or "golang.org/x/crypto" in path:
            mm = re.search(rf'"({re.escape(path)})"', text)
            if mm:
                ctx.add_finding(
                    rule_id="py.go.import", message=f"Go crypto package import {path}",
                    category="Library Import", severity="low", confidence="high",
                    evidence_kind="import", location=make_location(src, mm.start()),
                )
            break
