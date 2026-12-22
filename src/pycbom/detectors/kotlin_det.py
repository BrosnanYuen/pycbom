"""Kotlin source detector (Java/JCA coverage plus Kotlin/Android-specific APIs)."""

from __future__ import annotations

import re

from ..crypto import registry
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo
from .java_det import detect_java

_RULES = [
    ("py.kotlin.weak.random", "Kotlin non-cryptographic randomness", "Random Number Generation", "low",
     ["cryptoscan:RNG-WEAK-001"]),
    ("py.kotlin.android.keystore", "Kotlin/Android cryptographic API", "Cryptography", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language="kotlin", category=_cat, severity=_sev,
                  parity_refs=_parity, tags=("kotlin", "jvm", "android"))


def detect_kotlin(ctx: DetectionContext, src) -> None:
    # Kotlin/JVM uses JCA, JSSE, BouncyCastle, Tink and java.security APIs directly.
    detect_java(ctx, src)
    masked = src.masked

    # kotlin.random.Random is not cryptographically secure.
    if re.search(r"\bimport\s+kotlin\.random(?:\b|\.)|\bkotlin\.random\.Random\b", masked):
        for m in re.finditer(r"(?<![\w.])Random\s*(?:\.\s*(?:next[A-Za-z]*|Default)\b|\(\s*\))", masked):
            ctx.add_finding(
                rule_id="py.kotlin.weak.random",
                message="kotlin.random.Random is not cryptographically secure",
                category="Random Number Generation", severity="low", confidence="medium",
                evidence_kind="call", location=make_location(src, m.start(), symbol="Random"),
                remediation="Use java.security.SecureRandom for security-sensitive randomness.",
            )

    # Android/Tink API identifiers that imply concrete primitives.
    _TINK_ALGS = (
        ("AesGcmJce", "AES-GCM", ["encrypt", "decrypt"]),
        ("AesGcmKey", "AES-GCM", ["encrypt", "decrypt"]),
        ("AesGcmSivJce", "AES-GCM-SIV", ["encrypt", "decrypt"]),
        ("AesGcmSivKey", "AES-GCM-SIV", ["encrypt", "decrypt"]),
        ("AesCtrHmacAeadKey", "AES-CTR", ["encrypt", "decrypt"]),
        ("AesSivKey", "AES-SIV", ["encrypt", "decrypt"]),
        ("ChaCha20Poly1305Key", "ChaCha20-Poly1305", ["encrypt", "decrypt"]),
        ("EcdsaPrivateKey", "ECDSA", ["sign", "verify"]),
        ("EcdsaPublicKey", "ECDSA", ["sign", "verify"]),
        ("Ed25519PrivateKey", "Ed25519", ["sign", "verify"]),
        ("Ed25519PublicKey", "Ed25519", ["sign", "verify"]),
        ("RsaPrivateKey", "RSA", ["decrypt", "sign"]),
        ("RsaPublicKey", "RSA", ["encrypt", "verify"]),
    )
    for cls, raw, fn in _TINK_ALGS:
        for m in re.finditer(rf"\b{cls}\b", masked):
            add_algo(ctx, src, m.start(), raw, "py.kotlin.android.keystore",
                     functions=fn, symbol=cls)
            break
    for m in re.finditer(r"\b(?:EncryptedSharedPreferences|MasterKey)\b", masked):
        add_algo(ctx, src, m.start(), "AES-256-GCM", "py.kotlin.android.keystore",
                 functions=["encrypt", "decrypt"], symbol=m.group(0))
        break
