"""Rust source detector (ring, rustls, RustCrypto, openssl crate, jsonwebtoken)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..crypto.tls import parse_tls_cipher_suite, parse_openssl_cipher_list
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo, call_args, find_int

_LANG = "rust"

_RULES = [
    ("py.rust.ring", "ring crate crypto", "Cryptography", "info", ["sonar:rust"]),
    ("py.rust.rustcrypto", "RustCrypto crate primitive", "Cryptography", "info", ["sonar:rust"]),
    ("py.rust.openssl", "Rust openssl crate", "Cryptography", "info", []),
    ("py.rust.rustls", "rustls TLS configuration", "Protocol", "info", []),
    ("py.rust.tls.weak", "rustls weak protocol configuration", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.rust.tls.verify_bypass", "rustls certificate verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.rust.jwt", "Rust JWT library", "Asymmetric Encryption", "info", []),
    ("py.rust.weak.random", "Rust non-cryptographic PRNG", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.rust.import", "Rust crypto crate import", "Library Import", "low", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("rust",))

_RUSTCRYPTO_BLOCK = [
    ("Aria128", "ARIA-128", None), ("Aria192", "ARIA-192", None), ("Aria256", "ARIA-256", None),
    ("Aria", "ARIA", None), ("BeltBlock", "Belt", None),
    ("Camellia128", "Camellia-128", None), ("Camellia192", "Camellia-192", None),
    ("Camellia256", "Camellia-256", None), ("Camellia", "Camellia", None),
    ("Cast5", "CAST5", None), ("Cast6", "CAST6", None), ("Des", "DES", None),
    ("TdesEde2", "3DES", None), ("TdesEde3", "3DES", None),
    ("Gift128", "GIFT", None), ("Gift", "GIFT", None), ("Idea", "IDEA", None),
    ("Kuznyechik", "Kuznyechik", None), ("Gost89", "GOST", None), ("Magma", "Magma", None),
    ("Rc2", "RC2", None), ("RC2", "RC2", None), ("Rc5", "RC5", None), ("RC5", "RC5", None),
    ("Rc6", "RC6", None), ("RC6", "RC6", None), ("Serpent", "Serpent", None),
    ("Speck128", "Speck", None), ("Speck", "Speck", None),
    ("Threefish256", "Threefish", None), ("Threefish512", "Threefish", None),
    ("Threefish1024", "Threefish", None), ("Threefish", "Threefish", None), ("Xtea", "XTEA", None),
    ("Aes128", "AES", 128), ("Aes192", "AES", 192), ("Aes256", "AES", 256),
    ("Blowfish", "Blowfish", None), ("Twofish", "Twofish", None), ("Sm4", "SM4", None),
]

_RING_DIGESTS = {
    "SHA1_FOR_LEGACY_USE_ONLY": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA512_256": "SHA-512/256", "SHA3_256": "SHA3-256",
    "SHA3_512": "SHA3-512", "SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256",
}
_RING_HMAC = {
    "HMAC_SHA1_FOR_LEGACY_USE_ONLY": "HMAC-SHA-1", "HMAC_SHA256": "HMAC-SHA-256",
    "HMAC_SHA384": "HMAC-SHA-384", "HMAC_SHA512": "HMAC-SHA-512",
}
_RING_AEAD = {
    "AES_128_GCM": "AES-128-GCM", "AES_256_GCM": "AES-256-GCM",
    "CHACHA20_POLY1305": "ChaCha20-Poly1305", "AES_256_GCM_SIV": "AES-256-GCM",
}
_RUSTCRYPTO_DIGESTS = {
    "Sha1": "SHA-1", "Sha224": "SHA-224", "Sha256": "SHA-256", "Sha384": "SHA-384",
    "Sha512": "SHA-512", "Sha512_224": "SHA-512/224", "Sha512_256": "SHA-512/256",
    "Md5": "MD5", "Md4": "MD4", "Sha3_224": "SHA3-224", "Sha3_256": "SHA3-256",
    "Sha3_384": "SHA3-384", "Sha3_512": "SHA3-512", "Keccak256": "SHA3-256",
    "Shake128": "SHAKE128", "Shake256": "SHAKE256", "Blake2b512": "BLAKE2b-512",
    "Blake2s256": "BLAKE2s-256", "Blake3": "BLAKE3",
}
_RUSTCRYPTO_AEAD = {
    "Aes128Gcm": ("AES", 128, "gcm"), "Aes256Gcm": ("AES", 256, "gcm"),
    "ChaCha20Poly1305": ("ChaCha20-Poly1305", None, None),
    "XChaCha20Poly1305": ("XChaCha20-Poly1305", None, None),
    "Aes128": ("AES", 128, None), "Aes192": ("AES", 192, None), "Aes256": ("AES", 256, None),
    "Des": ("DES", None, None), "TripleDes": ("3DES", None, None), "TdesEde3": ("3DES", None, None),
    "Rc4": ("RC4", None, None), "Blowfish": ("Blowfish", None, None), "Camellia128": ("Camellia", 128, None),
    "Camellia256": ("Camellia", 256, None), "Sm4": ("SM4", 128, None), "Twofish": ("Twofish", None, None),
}
_RUSTCRYPTO_AEAD_EXTRA = [
    ("Aes128GcmSiv", "AES-128-GCM-SIV", 128),
    ("Aes256GcmSiv", "AES-256-GCM-SIV", 256),
    ("Aes128Siv", "AES-128-SIV", 128),
    ("Aes256Siv", "AES-256-SIV", 256),
    ("Ccm", "AES-CCM", None),
    ("Eax", "AES-EAX", None),
    ("Ocb3", "AES-OCB3", None),
    ("Mgm", "AES-MGM", None),
    ("Deoxys", "Deoxys-II", None),
    ("AsconAead128", "Ascon-AEAD128", None),
    ("Xaes256Gcm", "XAES-256-GCM", 256),
    ("BeltDwp", "Belt-DWP", None),
    ("ChaCha8Poly1305", "ChaCha8-Poly1305", None),
    ("ChaCha12Poly1305", "ChaCha12-Poly1305", None),
    ("XChaCha8Poly1305", "XChaCha8-Poly1305", None),
    ("XChaCha12Poly1305", "XChaCha12-Poly1305", None),
    ("Poly1305", "Poly1305", None),
    ("Cmac", "CMAC", None),
    ("CbcMac", "CBC-MAC", None),
]


def _parse_use_decls(masked: str) -> dict[str, str]:
    """Map local Rust names to full paths from `use` declarations."""
    out: dict[str, str] = {}
    for m in re.finditer(r"\buse\s+([A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*)(?:::\{([^}]*)\})?\s*;", masked):
        prefix = m.group(1)
        if m.group(2) is not None:
            for part in m.group(2).split(","):
                part = part.strip()
                if not part:
                    continue
                if " as " in part:
                    orig, local = [x.strip() for x in part.split(" as ", 1)]
                else:
                    orig = local = part
                if orig == "self":
                    out[local] = prefix
                else:
                    out[local] = f"{prefix}::{orig}"
        else:
            segs = prefix.split("::")
            local = segs[-1]
            if local == "self" and len(segs) > 1:
                local = segs[-2]
            out[local] = prefix
    return out


def detect_rust(ctx: DetectionContext, src) -> None:
    masked = src.masked
    text = src.text
    uses = _parse_use_decls(masked)

    # ring direct paths
    for m in re.finditer(r"\bring\s*::\s*(digest|hmac|signature|agreement|aead|pbkdf2|hkdf)\s*::\s*([A-Za-z0-9_]+)", masked):
        mod, tok = m.group(1), m.group(2)
        if mod == "digest" and tok in _RING_DIGESTS:
            add_algo(ctx, src, m.start(), _RING_DIGESTS[tok], "py.rust.ring", functions=["digest"])
        elif mod == "hmac" and tok in _RING_HMAC:
            add_algo(ctx, src, m.start(), _RING_HMAC[tok], "py.rust.ring", functions=["tag"])
        elif mod == "aead" and tok in _RING_AEAD:
            add_algo(ctx, src, m.start(), _RING_AEAD[tok], "py.rust.ring", functions=["encrypt", "decrypt"])
        elif mod == "signature":
            if tok.startswith("ECDSA_P256_SHA256"):
                add_algo(ctx, src, m.start(), "ECDSA-SHA-256", "py.rust.ring", curve="P-256", functions=["sign", "verify"])
            elif tok.startswith("ECDSA_P384_SHA384"):
                add_algo(ctx, src, m.start(), "ECDSA-SHA-384", "py.rust.ring", curve="P-384", functions=["sign", "verify"])
            elif tok.startswith("RSA_PKCS1_SHA") or tok.startswith("RSA_PKCS1_") and "SHA" in tok:
                dig = registry._canonical_digest_from_name(tok) or "SHA-256"
                add_algo(ctx, src, m.start(), f"RSASSA-PKCS1-v1_5-{dig}", "py.rust.ring", digest=dig, functions=["sign", "verify"])
            elif tok.startswith("RSA_PSS_SHA"):
                dig = registry._canonical_digest_from_name(tok) or "SHA-256"
                add_algo(ctx, src, m.start(), f"RSASSA-PSS-{dig}", "py.rust.ring", digest=dig, functions=["sign", "verify"])
            elif tok == "ED25519":
                add_algo(ctx, src, m.start(), "Ed25519", "py.rust.ring", functions=["sign", "verify"])
        elif mod == "agreement":
            if tok == "X25519":
                add_algo(ctx, src, m.start(), "X25519", "py.rust.ring", functions=["keyderive"])
            elif tok.startswith("ECDH_P256"):
                add_algo(ctx, src, m.start(), "ECDH", "py.rust.ring", curve="P-256", functions=["keyderive"])
            elif tok.startswith("ECDH_P384"):
                add_algo(ctx, src, m.start(), "ECDH", "py.rust.ring", curve="P-384", functions=["keyderive"])
        elif mod == "pbkdf2" and "SHA" in tok:
            dig = {"SHA1": "SHA-1", "SHA256": "SHA-256", "SHA512": "SHA-512"}.get(tok.split("_")[-1], None)
            if tok.endswith(("SHA256", "SHA512", "SHA1")):
                dig = {"SHA256": "SHA-256", "SHA512": "SHA-512", "SHA1": "SHA-1"}[tok.split("_")[-1]]
            add_algo(ctx, src, m.start(), "PBKDF2", "py.rust.ring", digest=dig, functions=["keyderive"])
        elif mod == "hkdf":
            add_algo(ctx, src, m.start(), "HKDF", "py.rust.ring", functions=["keyderive"])

    # use-imported constants/types
    for local, full in uses.items():
        crate = full.split("::")[0]
        last = full.split("::")[-1]
        if crate == "ring":
            if last in _RING_DIGESTS:
                for m in re.finditer(rf"\b{re.escape(local)}\b", masked):
                    add_algo(ctx, src, m.start(), _RING_DIGESTS[last], "py.rust.ring", functions=["digest"])
            elif last in _RING_HMAC:
                for m in re.finditer(rf"\b{re.escape(local)}\b", masked):
                    add_algo(ctx, src, m.start(), _RING_HMAC[last], "py.rust.ring", functions=["tag"])
            elif last in _RING_AEAD:
                for m in re.finditer(rf"\b{re.escape(local)}\b", masked):
                    add_algo(ctx, src, m.start(), _RING_AEAD[last], "py.rust.ring", functions=["encrypt", "decrypt"])
            elif last == "X25519":
                for m in re.finditer(rf"\b{re.escape(local)}\b", masked):
                    add_algo(ctx, src, m.start(), "X25519", "py.rust.ring", functions=["keyderive"])
            elif last == "ED25519":
                for m in re.finditer(rf"\b{re.escape(local)}\b", masked):
                    add_algo(ctx, src, m.start(), "Ed25519", "py.rust.ring", functions=["sign", "verify"])

    # ring algorithm declarations / identifiers in ring source and tests
    def _ring_ident_algos(ident: str) -> list[tuple[str, dict]]:
        out: list[tuple[str, dict]] = []
        up = ident.upper()
        dig = None
        if "SHA1" in up or "_SHA1_" in up or up.endswith("SHA1"):
            dig = "SHA-1"
        elif "SHA256" in up:
            dig = "SHA-256"
        elif "SHA384" in up:
            dig = "SHA-384"
        elif "SHA512" in up:
            dig = "SHA-512"
        if "PBKDF2" in up:
            out.append(("PBKDF2", {"digest": dig, "functions": ["keyderive"]}))
        elif "HKDF" in up:
            out.append(("HKDF", {"digest": dig, "functions": ["keyderive"]}))
        elif "HMAC" in up:
            out.append((f"HMAC-{dig}" if dig else "HMAC", {"digest": dig, "functions": ["tag"]}))
        elif "RSA_PSS" in up:
            out.append((f"RSASSA-PSS-{dig}" if dig else "RSASSA-PSS", {"digest": dig, "functions": ["sign", "verify"]}))
        elif "RSA_PKCS1" in up:
            out.append((f"RSASSA-PKCS1-v1_5-{dig}" if dig else "RSASSA-PKCS1-v1_5", {"digest": dig, "functions": ["sign", "verify"]}))
        elif "ECDSA" in up:
            curve = "P-256" if "P256" in up else ("P-384" if "P384" in up else None)
            out.append((f"ECDSA-{dig}" if dig else "ECDSA", {"digest": dig, "curve": curve, "functions": ["sign", "verify"]}))
        elif "ECDH" in up:
            curve = "P-256" if "P256" in up else ("P-384" if "P384" in up else None)
            out.append(("ECDH", {"curve": curve, "functions": ["keyderive"]}))
        elif "AES_128_GCM" in up:
            out.append(("AES-128-GCM", {"functions": ["encrypt", "decrypt"]}))
        elif "AES_256_GCM" in up:
            out.append(("AES-256-GCM", {"functions": ["encrypt", "decrypt"]}))
        elif "AES_128" in up and "GCM" not in up:
            out.append(("AES-128", {"functions": ["encrypt", "decrypt"]}))
        elif "AES_256" in up and "GCM" not in up:
            out.append(("AES-256", {"functions": ["encrypt", "decrypt"]}))
        elif "CHACHA20_POLY1305" in up:
            out.append(("ChaCha20-Poly1305", {"functions": ["encrypt", "decrypt"]}))
            out.append(("Poly1305", {"functions": ["tag"]}))
        elif "POLY1305" in up:
            out.append(("Poly1305", {"functions": ["tag"]}))
        elif "ED25519" in up:
            out.append(("Ed25519", {"functions": ["sign", "verify"]}))
        elif "X25519" in up:
            out.append(("X25519", {"functions": ["keyderive"]}))
        elif up in ("SHA256", "SHA384", "SHA512", "SHA1_FOR_LEGACY_USE_ONLY") and dig:
            out.append((dig, {"functions": ["digest"]}))
        return out

    _seen_ring_static: set[str] = set()
    for m in re.finditer(r"\bpub\s+static\s+([A-Z][A-Z0-9_]{2,})\s*:", masked):
        ident = m.group(1)
        for raw, kw in _ring_ident_algos(ident):
            key = raw + "|" + ",".join(f"{k}={v}" for k, v in sorted(kw.items()))
            if key in _seen_ring_static:
                continue
            _seen_ring_static.add(key)
            add_algo(ctx, src, m.start(), raw, "py.rust.ring", **kw)
    # ring tests/doc examples referencing ring algorithm constants (use/import already handled;
    # catch fully qualified references such as ring::aead::AES_256_GCM / AlgorithmID::SHA256)
    for m in re.finditer(r"\b(?:ring\s*::\s*[A-Za-z0-9_:]+\s*::\s*|AlgorithmID\s*::\s*)([A-Z][A-Z0-9_]{2,})\b", masked):
        ident = m.group(1)
        for raw, kw in _ring_ident_algos(ident):
            k2 = raw + "|qual"
            if k2 in _seen_ring_static:
                continue
            _seen_ring_static.add(k2)
            add_algo(ctx, src, m.start(), raw, "py.rust.ring", **kw)

    # RustCrypto type usage: Type::method or attributed generics
    for type_name, raw in _RUSTCRYPTO_DIGESTS.items():
        for m in re.finditer(rf"\b{type_name}\b", masked):
            # require nearby method/context to reduce noise
            tail = masked[m.end():m.end() + 40]
            if re.match(r"\s*::", tail) or re.match(r"\s*\(", tail) or type_name in ("Sha256", "Sha512", "Sha1", "Md5", "Sha384"):
                add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", functions=["digest"])
                break
    for type_name, (raw, bits, mode) in _RUSTCRYPTO_AEAD.items():
        for m in re.finditer(rf"\b{type_name}\b", masked):
            tail = masked[m.end():m.end() + 40]
            if re.match(r"\s*::", tail) or type_name.endswith(("Gcm", "Poly1305", "Siv", "GcmSiv")):
                add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", key_size=bits, mode=mode,
                         functions=["encrypt", "decrypt"])
                break

    # Lowercase crate-path calls and cipher-kind enum constants. Many Rust
    # crates expose digest functions directly (e.g. blake3::hash) or select
    # ciphers through enums (e.g. CipherKind::AES_128_GCM), without a
    # capitalized RustCrypto type token.
    for m in re.finditer(r"\bblake3\s*::", masked):
        add_algo(ctx, src, m.start(), "BLAKE3", "py.rust.rustcrypto", functions=["digest"])
    for m in re.finditer(r"\b(?:sha2|sha1|sha3|md5)::([A-Za-z0-9_]+)", masked):
        crate, tok = m.group(0).split("::", 1)[0], m.group(1)
        raw = _RUSTCRYPTO_DIGESTS.get(tok) or registry._canonical_digest_from_name(tok)
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", functions=["digest"])
    for m in re.finditer(r"\b(?:CipherKind|Cipher|Method|Algorithm)::(AES_?(?:128|192|256)_?(?:GCM|CBC|CTR|ECB|CCM)|CHACHA20_?POLY1305)\b", masked, re.I):
        tok = m.group(1).upper()
        if tok.startswith("CHACHA20"):
            add_algo(ctx, src, m.start(), "ChaCha20-Poly1305", "py.rust.rustcrypto", functions=["encrypt", "decrypt"])
            add_algo(ctx, src, m.start(), "Poly1305", "py.rust.rustcrypto", functions=["tag"])
        else:
            am = re.match(r"AES_?(\d{3})_?(GCM|CBC|CTR|ECB|CCM)", tok)
            if am:
                bits = int(am.group(1))
                mode = am.group(2).lower()
                add_algo(ctx, src, m.start(), "AES", "py.rust.rustcrypto", key_size=bits, mode=mode,
                         functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\b((?:X)?ChaCha(?:8|12|20))Poly1305(?:Cipher)?\b", masked):
        base = m.group(1)
        raw = f"{base}-Poly1305"
        add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", functions=["encrypt", "decrypt"])
        add_algo(ctx, src, m.start(), "Poly1305", "py.rust.rustcrypto", functions=["tag"])
    for m in re.finditer(r"\b(?:Salsa20|XSalsa20)(?:Poly1305|Cipher)?\b", masked):
        tok = m.group(0)
        add_algo(ctx, src, m.start(), "XSalsa20-Poly1305" if tok.startswith("XSalsa") and "Poly1305" in tok
                 else ("Salsa20" if tok.startswith("Salsa") else "XSalsa20"), "py.rust.rustcrypto",
                 functions=["encrypt", "decrypt"] if "Poly1305" in tok else None)
        if "Poly1305" in tok:
            add_algo(ctx, src, m.start(), "Poly1305", "py.rust.rustcrypto", functions=["tag"])

    # Extended AEAD algorithm families (AES-GCM-SIV, AES-SIV, CCM, EAX, OCB3, ...)
    for type_name, raw, bits in _RUSTCRYPTO_AEAD_EXTRA:
        for m in re.finditer(rf"\b{type_name}\b", masked):
            tail = masked[m.end():m.end() + 40]
            if type_name in ("Poly1305", "Cmac", "CbcMac"):
                ok = True
            else:
                ok = bool(re.match(r"\s*(?:::|<)", tail)) or type_name.endswith(("Siv", "Gcm", "Ccm", "Eax", "Ocb3", "Mgm", "Deoxys", "Aead128", "Dwp", "Poly1305")) or re.search(r"\bpub\s+(?:type|struct)\s+$", masked[max(0, m.start()-30):m.start()]) is not None
            if not ok:
                continue
            if raw.startswith("AES-") and ("SIV" in raw or "GCM-SIV" in raw):
                meta = registry.canonicalize_algorithm("AES", key_size=bits)
                meta.update({"name": raw, "oid": None, "mode": "other", "primitive": "ae"})
                add_algo(ctx, src, m.start(), None, "py.rust.rustcrypto", meta=meta,
                         functions=["encrypt", "decrypt"])
            else:
                fn = ["tag"] if raw in ("Poly1305", "CMAC") else ["encrypt", "decrypt"]
                add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", functions=fn)
            break

    # RustCrypto block ciphers (AES, ARIA, Camellia, CAST, DES, etc.)
    _seen_block: set[str] = set()
    for type_name, raw, bits in _RUSTCRYPTO_BLOCK:
        key_id = raw + (str(bits) if bits else "")
        if key_id in _seen_block:
            continue
        pat = rf"\b{re.escape(type_name)}[A-Za-z0-9_]*" if type_name in ("Speck", "Threefish") else rf"\b{re.escape(type_name)}\b"
        for m in re.finditer(pat, masked):
            tail = masked[m.end():m.end() + 40]
            before = masked[max(0, m.start() - 32):m.start()]
            ok = (type_name in ("Speck", "Threefish") or
                  bool(re.match(r"\s*(?:::|<)", tail)) or
                  re.search(r"\b(?:pub\s+)?(?:struct|type|enum)\s+$", before) is not None or
                  re.match(r"^\s*(?:use\s+)?(?:crate::|[A-Za-z0-9_]+::)*$", before))
            if not ok:
                continue
            _seen_block.add(key_id)
            if bits:
                add_algo(ctx, src, m.start(), "AES", "py.rust.rustcrypto", key_size=bits,
                         functions=["encrypt", "decrypt"])
            else:
                add_algo(ctx, src, m.start(), raw, "py.rust.rustcrypto", functions=["encrypt", "decrypt"])
            break

    # HMAC generic: Hmac<Sha256>, Hmac::<Sha256>, SimpleHmac<Sha256>
    for m in re.finditer(r"\b(?:Hmac|SimpleHmac)\s*(?:::\s*|:\s*)?<\s*(?:[A-Za-z0-9_]+::)*([A-Za-z0-9_]+)\s*>", masked):
        tok = m.group(1)
        dig = _RUSTCRYPTO_DIGESTS.get(tok) or registry._canonical_digest_from_name(tok)
        add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.rust.rustcrypto", digest=dig, functions=["tag"])
    for m in re.finditer(r"\bHmac\s*::\s*new_from_slice\s*\(", masked):
        # look back for generics
        prev = masked[max(0, m.start() - 60):m.start()]
        dm = re.search(r"<\s*([A-Za-z0-9_]+)\s*>", prev)
        dig = _RUSTCRYPTO_DIGESTS.get(dm.group(1)) if dm else None
        add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.rust.rustcrypto", digest=dig, functions=["tag"])

    # PBKDF2 PRF variants / HMAC algorithm identifiers (e.g. HmacWithSha256, hmacWithSHA1)
    for m in re.finditer(r"\bHmacWithSha(1|224|256|384|512)\b|\bhmac_?sha(1|224|256|384|512)\b", masked):
        digit = next(g for g in m.groups() if g)
        dig = {"1": "SHA-1", "224": "SHA-224", "256": "SHA-256", "384": "SHA-384", "512": "SHA-512"}[digit]
        add_algo(ctx, src, m.start(), f"HMAC-{dig}", "py.rust.rustcrypto", digest=dig, functions=["tag"])
    # Elliptic-curve Diffie-Hellman (elliptic_curve::ecdh, EphemeralSecret, diffie_hellman)
    for m in re.finditer(r"\belliptic_curve\s*::\s*ecdh\b|\bEphemeralSecret\b|\bdiffie_hellman\s*\(", masked):
        add_algo(ctx, src, m.start(), "ECDH", "py.rust.rustcrypto", functions=["keyderive"])
        break

    # KDFs
    for m in re.finditer(r"\b(?:pbkdf2|scrypt|argon2|bcrypt|hkdf)\s*::\s*([A-Za-z0-9_]+)\s*\(", masked):
        crate, fn = m.group(0).split("::")[0].strip(), m.group(1)
        pos = m.start()
        args, _, _ = call_args(src, m.end() - 1)
        if crate == "pbkdf2":
            dig = _digest_near(args)
            add_algo(ctx, src, pos, "PBKDF2", "py.rust.rustcrypto", digest=dig, functions=["keyderive"])
        elif crate == "scrypt":
            add_algo(ctx, src, pos, "scrypt", "py.rust.rustcrypto", functions=["keyderive"])
        elif crate == "argon2":
            raw = "Argon2id"
            add_algo(ctx, src, pos, raw, "py.rust.rustcrypto", functions=["keyderive"])
        elif crate == "bcrypt":
            add_algo(ctx, src, pos, "bcrypt", "py.rust.rustcrypto", functions=["keyderive"])
        elif crate == "hkdf":
            add_algo(ctx, src, pos, "HKDF", "py.rust.rustcrypto", functions=["keyderive"])
    for m in re.finditer(r"\bHkdf\s*(?:::\s*|:\s*)?<\s*([A-Za-z0-9_]+)\s*>", masked):
        dig = _RUSTCRYPTO_DIGESTS.get(m.group(1))
        add_algo(ctx, src, m.start(), "HKDF", "py.rust.rustcrypto", digest=dig, functions=["keyderive"])
    # scrypt crate paths/types (e.g. scrypt::Params::new, ScryptParams)
    for m in re.finditer(r"\bscrypt\s*::|\bScryptParams\b", masked):
        add_algo(ctx, src, m.start(), "scrypt", "py.rust.rustcrypto", functions=["keyderive"])
        break

    # Asymmetric RustCrypto / dalek / openssl-crate
    for m in re.finditer(r"\b(?:rsa\s*::\s*)?(RsaPrivateKey|RsaPublicKey)\s*::\s*(new|from_pem|from_pkcs8|from_der|from_public_key_pem)?\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1) if m.group(0).rstrip().endswith("(") else ("", 0, 0)
        bits = find_int(args, [r"(\d{3,4})"])
        add_algo(ctx, src, m.start(), "RSA", "py.rust.rustcrypto", key_size=bits, functions=["keygen"])
    for m in re.finditer(r"\b(?:rsa\s*::\s*)?(?:oaep\s*::\s*)?Oaep\s*::\s*new\s*(?:::\s*<[^>]+>)?\s*\(", masked):
        dig = _digest_near(src.text[m.start():m.end() + 60])
        add_algo(ctx, src, m.start(), "RSAES-OAEP", "py.rust.rustcrypto", digest=dig, padding="oaep",
                 functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\bPkcs1v15Encrypt\b", masked):
        add_algo(ctx, src, m.start(), "RSAES-PKCS1-v1_5", "py.rust.rustcrypto", padding="pkcs1v15")
    for m in re.finditer(r"\bPkcs1v15Sign\b", masked):
        dig = _digest_near(masked[max(0, m.start() - 100):m.end() + 100])
        add_algo(ctx, src, m.start(), f"RSASSA-PKCS1-v1_5-{dig}" if dig else "RSASSA-PKCS1-v1_5",
                 "py.rust.rustcrypto", digest=dig, padding="pkcs1v15", functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:ecdsa\s*::\s*)?(SigningKey|VerifyingKey)\b", masked):
        ctx_window = masked[max(0, m.start() - 120):m.end() + 40]
        curve = None
        for cr, cv in (("p256", "P-256"), ("p384", "P-384"), ("p521", "P-521"), ("k256", "secp256k1")):
            if cr in ctx_window.lower():
                curve = cv
                break
        if curve or "ecdsa" in ctx_window:
            add_algo(ctx, src, m.start(), "ECDSA", "py.rust.rustcrypto", curve=curve, functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:ed25519_dalek\s*::\s*)?(?:SigningKey|VerifyingKey)\b", masked):
        win = masked[max(0, m.start() - 80):m.end() + 20]
        if "ed25519" in win:
            add_algo(ctx, src, m.start(), "Ed25519", "py.rust.rustcrypto", functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:x25519_dalek\s*::\s*)?(?:EphemeralSecret|StaticSecret|ReusableSecret)\b", masked):
        if "x25519" in masked[max(0, m.start() - 100):m.end() + 20]:
            add_algo(ctx, src, m.start(), "X25519", "py.rust.rustcrypto", functions=["keyderive"])
    for m in re.finditer(r"\b(MlKem512|MlKem768|MlKem1024|ml_kem::[A-Za-z0-9_]+|MlDsa44|MlDsa65|MlDsa87|SlhDsa[A-Za-z0-9_]*)\b", masked):
        tok = m.group(1)
        if "Kem" in tok or "kem" in tok or "512" in tok or "768" in tok or "1024" in tok:
            size = "1024" if "1024" in tok else ("768" if "768" in tok else "512")
            add_algo(ctx, src, m.start(), f"ML-KEM-{size}", "py.rust.rustcrypto", functions=["keygen"])
        elif "Dsa" in tok or "dsa" in tok:
            size = "87" if "87" in tok else ("65" if "65" in tok else "44")
            add_algo(ctx, src, m.start(), f"ML-DSA-{size}", "py.rust.rustcrypto", functions=["sign", "verify"])
        else:
            add_algo(ctx, src, m.start(), "SLH-DSA-SHA2-128s", "py.rust.rustcrypto", functions=["sign", "verify"])
    for m in re.finditer(r"\b(?:p256|p384|p521|k256)\s*::\s*ecdsa\s*::", masked):
        curve = {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}[m.group(0).split(":")[0].strip()]
        add_algo(ctx, src, m.start(), "ECDSA", "py.rust.rustcrypto", curve=curve)

    # Signature crates: XMSS, LMS/HSS, ECDSA, SLH-DSA parameter sets
    _sp = str(getattr(src, "path", "")).lower()
    if "/xmss/" in _sp or _sp.startswith("xmss/") or re.search(r"\bXmss[A-Za-z0-9_]*", masked):
        xm = re.search(r"\bXmss[A-Za-z0-9_]*", masked)
        add_algo(ctx, src, xm.start() if xm else 0, "XMSS", "py.rust.rustcrypto", functions=["sign", "verify"])
    if "/lms/" in _sp or _sp.startswith("lms/") or "/hbss/" in _sp or _sp.startswith("hbss/") or re.search(r"\b(?:Lms|Hss)[A-Za-z0-9_]*", masked):
        lm = re.search(r"\b(?:Lms|Hss)[A-Za-z0-9_]*", masked)
        add_algo(ctx, src, lm.start() if lm else 0, "LMS", "py.rust.rustcrypto", functions=["sign", "verify"],
                 properties={"pycbom:scheme": "LMS/HSS"})
        if "/hbss/" in _sp or _sp.startswith("hbss/") or "Hss" in masked:
            add_algo(ctx, src, lm.start() if lm else 0, "HSS", "py.rust.rustcrypto", functions=["sign", "verify"])
    if "/ecdsa/" in _sp or _sp.startswith("ecdsa/"):
        em = re.search(r"\b(?:SigningKey|VerifyingKey|Signature)\b", masked)
        add_algo(ctx, src, em.start() if em else 0, "ECDSA", "py.rust.rustcrypto", functions=["sign", "verify"])
    if "/slh-dsa/" in _sp or _sp.startswith("slh-dsa/"):
        found_slh = False
        for sm in re.finditer(r"\b(Sha2|Shake)_?(128|192|256)([fs])\b", masked):
            raw = f"SLH-DSA-{sm.group(1).upper()}-{sm.group(2)}{sm.group(3).lower()}"
            add_algo(ctx, src, sm.start(), raw, "py.rust.rustcrypto", functions=["sign", "verify"])
            found_slh = True
        if not found_slh:
            add_algo(ctx, src, 0, "SLH-DSA-SHA2-128s", "py.rust.rustcrypto", functions=["sign", "verify"])

    # openssl crate
    _md_map = {
        "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
        "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224",
        "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
        "shake_128": "SHAKE128", "shake_256": "SHAKE256", "shake128": "SHAKE128",
        "shake256": "SHAKE256", "blake2b512": "BLAKE2b-512", "blake2s256": "BLAKE2s-256",
    }
    for m in re.finditer(r"\bMessageDigest\s*::\s*(md5|sha1|sha224|sha256|sha384|sha512|sha3_?224|sha3_?256|sha3_?384|sha3_?512|shake_?128|shake_?256|blake2b512|blake2s256)\s*\(", masked):
        fn = m.group(1).lower()
        name = _md_map.get(fn)
        if name is None:
            if "shake" in fn:
                name = "SHAKE128" if "128" in fn else "SHAKE256"
            elif "sha3" in fn:
                name = "SHA3-" + ("".join(ch for ch in fn if ch.isdigit())[-3:])
            else:
                continue
        add_algo(ctx, src, m.start(), name, "py.rust.openssl", functions=["digest"])
    for m in re.finditer(r"\b(?:pub\s+)?fn\s+(shake_?128|shake_?256)\s*\(", masked):
        add_algo(ctx, src, m.start(), "SHAKE128" if "128" in m.group(1) else "SHAKE256",
                 "py.rust.openssl", functions=["digest"])
    for m in re.finditer(r"\b(?:Nid|Id|KeyType)\s*::\s*(SHAKE128|SHAKE256|SHA3_224|SHA3_256|SHA3_384|SHA3_512|CMAC|HMAC)\b", masked):
        tok = m.group(1)
        raw = {"SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "SHA3_224": "SHA3-224",
               "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
               "CMAC": "CMAC", "HMAC": "HMAC"}[tok]
        add_algo(ctx, src, m.start(), raw, "py.rust.openssl",
                 functions=["digest"] if raw.startswith(("SHAKE", "SHA3")) else ["tag"])
    for m in re.finditer(r"\b(?:PKey\s*::\s*cmac|EVP_PKEY_CMAC|CMAC_CTX|CMAC_Init)\b", masked):
        add_algo(ctx, src, m.start(), "CMAC", "py.rust.openssl", functions=["tag"])
        break
    for m in re.finditer(r"\b(argon2d|argon2i|argon2id)\s*\(", masked):
        tok = m.group(1)
        add_algo(ctx, src, m.start(), {"argon2d": "Argon2d", "argon2i": "Argon2i",
                                       "argon2id": "Argon2id"}[tok],
                 "py.rust.openssl", functions=["keyderive"])
    for lit in src.literals:
        vu = lit.value.strip().upper()
        if vu in ("ARGON2D", "ARGON2I", "ARGON2ID"):
            add_algo(ctx, src, lit.start, {"ARGON2D": "Argon2d", "ARGON2I": "Argon2i",
                                           "ARGON2ID": "Argon2id"}[vu],
                     "py.rust.openssl", functions=["keyderive"])
    if re.search(r"\b(?:EcKey|EcGroup|EcPoint|EcPointRef|EcdsaSig|EcdsaSigRef)\b", masked):
        em = re.search(r"\b(?:EcdsaSig|EcdsaSigRef|EcKey|EcGroup)\b", masked)
        if re.search(r"\b(?:EcdsaSig|EcdsaSigRef|Nid::|from_curve_name|EcKey::generate|sign|verify)\b", masked):
            add_algo(ctx, src, em.start() if em else 0, "ECDSA", "py.rust.openssl",
                     functions=["sign", "verify"])
        if "/derive" in str(getattr(src, "path", "")).lower() or re.search(r"\b(?:Deriver|EVP_PKEY_derive|derive_to_vec|derive\(|agree)\b", masked):
            dm = re.search(r"\b(?:EcKey|EcGroup|Deriver)\b", masked)
            add_algo(ctx, src, dm.start() if dm else 0, "ECDH", "py.rust.openssl", functions=["keyderive"])
    if re.search(r"\b(?:Dh\s*::\s*params_from_pem|set_tmp_dh|FFDHE_|EVP_PKEY_DH)\b", masked):
        dm = re.search(r"\b(?:Dh\s*::\s*params_from_pem|set_tmp_dh|FFDHE_|EVP_PKEY_DH)\b", masked)
        add_algo(ctx, src, dm.start() if dm else 0, "DH", "py.rust.openssl", functions=["keyderive"])
    _seen_rust_tls: set[tuple[int, str]] = set()
    for lit in src.literals:
        v = lit.value.strip()
        if not v or len(v) > 2048 or "-----BEGIN" in v:
            continue
        if not re.search(r"(?:TLS_|SSL_|ECDHE|DHE|ECDH|AES\d|CHACHA20|RC4|3DES|DES_CBC)", v):
            continue
        for suite in parse_openssl_cipher_list(v):
            for part in suite.get("parts", []):
                if not part or (lit.start, part) in _seen_rust_tls:
                    continue
                _seen_rust_tls.add((lit.start, part))
                add_algo(ctx, src, lit.start, part, "py.rust.openssl",
                         functions=["keyderive"] if part in ("ECDH", "DH", "X25519") else None)
    for m in re.finditer(r"\bCipher\s*::\s*(aes_(\d{3})_(ecb|cbc|ctr|gcm|ccm|ofb|cfb1|cfb8|cfb128|cfb|xts|ocb|wrap|wrap_pad)|chacha20_poly1305|des_ede3_cbc|des_cbc|rc4|aes_128_ige|aes_256_ige)\s*\(", masked):
        fn = m.group(1)
        if fn.startswith("aes_") and "_" in fn:
            parts = fn.split("_")
            if parts[-1] == "ige":
                continue
            bits = parts[1]
            mode = "_".join(parts[2:])
            mmode = {"cfb1": "CFB", "cfb8": "CFB", "cfb128": "CFB", "cfb": "CFB",
                     "wrap_pad": "WRAP"}.get(mode, mode.upper())
            raw = f"AES-{bits}-{mmode}"
        elif fn == "chacha20_poly1305":
            raw = "ChaCha20-Poly1305"
        elif fn == "des_ede3_cbc":
            raw = "3DES-CBC"
        elif fn == "des_cbc":
            raw = "DES-CBC"
        else:
            raw = "RC4"
        add_algo(ctx, src, m.start(), raw, "py.rust.openssl", functions=["encrypt", "decrypt"])
    for m in re.finditer(r"\bRsa\s*::\s*generate\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        bits = find_int(args, [r"(\d{3,4})"])
        add_algo(ctx, src, m.start(), "RSA", "py.rust.openssl", key_size=bits, functions=["keygen"])
    for m in re.finditer(r"\bSslVersion\s*::\s*(SSL3|TLS1|TLS1_1|TLS1_2|TLS1_3)\b", masked):
        ver = {"SSL3": "SSL", "TLS1": "1.0", "TLS1_1": "1.1", "TLS1_2": "1.2", "TLS1_3": "1.3"}[m.group(1)]
        weak = ver in ("SSL", "1.0", "1.1")
        ctx.add_protocol("tls", version=ver if ver != "SSL" else None,
                         location=make_location(src, m.start(), symbol=m.group(0)),
                         rule_id="py.rust.tls.weak" if weak else "py.rust.openssl",
                         message=f"openssl::ssl::SslVersion::{m.group(1)}",
                         severity="medium" if weak else "info", evidence_kind="protocol-config")

    # rustls
    for m in re.finditer(r"\bProtocolVersion\s*::\s*(TLSv1_0|TLSv1_1|TLSv1_2|TLSv1_3|SSLv3|DTLSv1_2|DTLSv1_3)\b", masked):
        tok = m.group(1)
        ver = {"TLSv1_0": "1.0", "TLSv1_1": "1.1", "TLSv1_2": "1.2", "TLSv1_3": "1.3",
               "SSLv3": "SSL", "DTLSv1_2": "1.2", "DTLSv1_3": "1.3"}[tok]
        weak = ver in ("1.0", "1.1", "SSL")
        proto = "dtls" if tok.startswith("DTLS") else "tls"
        ctx.add_protocol(proto, version=ver if ver != "SSL" else None,
                         location=make_location(src, m.start(), symbol=m.group(0)),
                         rule_id="py.rust.tls.weak" if weak else "py.rust.rustls",
                         message=f"rustls ProtocolVersion::{tok}",
                         severity="medium" if weak else "info", evidence_kind="protocol-config")
    for m in re.finditer(r"\b(TLS13_AES_128_GCM_SHA256|TLS13_AES_256_GCM_SHA384|TLS13_CHACHA20_POLY1305_SHA256|TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384|TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384|TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)\b", masked):
        suite = parse_tls_cipher_suite("TLS_" + m.group(1) if not m.group(1).startswith("TLS_") else m.group(1))
        for part in suite.get("parts", []):
            add_algo(ctx, src, m.start(), part, "py.rust.rustls")
    for m in re.finditer(r"\bwith_custom_certificate_verifier\b|\bdangerous\s*\(\s*\)", masked):
        ctx.add_finding(
            rule_id="py.rust.tls.verify_bypass",
            message="rustls custom/dangerous certificate verifier used",
            category="Configuration", severity="high", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
        )

    # jsonwebtoken / josekit
    from ..crypto.registry import expand_jose_label

    for m in re.finditer(r"\bAlgorithm\s*::\s*(HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)\b", masked):
        for meta in expand_jose_label(m.group(1)):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.rust.jwt", meta=meta, functions=["sign", "verify"])
    for m in re.finditer(r"\bjosekit\s*::\s*jws\s*::\s*(HS256|HS384|HS512|ES256|ES384|ES512|RS256|RS384|RS512|PS256|PS384|PS512|EdDSA)\b", masked):
        for meta in expand_jose_label(m.group(1)):
            if meta.get("name") and meta["name"] != "unknown":
                add_algo(ctx, src, m.start(), None, "py.rust.jwt", meta=meta, functions=["sign", "verify"])

    # weak RNG
    for m in re.finditer(r"\b(SmallRng|StdRng)\b", masked):
        ctx.add_finding(
            rule_id="py.rust.weak.random", message=f"{m.group(1)} is not an OS-backed CSPRNG",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use rand::rngs::OsRng or thread_rng().",
        )

    # imports finding
    for m in re.finditer(r"^\s*use\s+(ring|rustls|openssl|sha2|sha1|sha3|aes_gcm|aes|chacha20poly1305|hmac|rsa|ecdsa|ed25519_dalek|x25519_dalek|jsonwebtoken|josekit|ml_kem|ml_dsa)\b", masked, re.M):
        ctx.add_finding(
            rule_id="py.rust.import", message=f"Rust crypto crate import {m.group(1)}",
            category="Library Import", severity="low", confidence="high",
            evidence_kind="import", location=make_location(src, m.start()),
        )
        break

    # HKDF identifiers (trait/impl/function names) in TLS 1.3 code
    for m in re.finditer(r"\b(?:Hkdf|hkdf_expand_label|hkdf_extract|hkdf_expand|hkdf_provider)\b", masked):
        add_algo(ctx, src, m.start(), "HKDF", "py.rust.rustcrypto", functions=["keyderive"])



def _digest_near(text: str) -> str | None:
    m = re.search(r"\b(Sha1|Sha224|Sha256|Sha384|Sha512|Sha3_256|Sha3_512|Md5)\b", text)
    if m:
        return _RUSTCRYPTO_DIGESTS.get(m.group(1))
    return registry._canonical_digest_from_name(text)
