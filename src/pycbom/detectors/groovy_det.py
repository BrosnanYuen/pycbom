"""Groovy source detector (Java/JCA coverage plus Groovy/Grails codecs)."""

from __future__ import annotations

import re

from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo
from .java_det import detect_java

_RULES = [
    ("py.groovy.codec", "Groovy/Grails digest codec", "Hash Function", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language="groovy", category=_cat, severity=_sev,
                  parity_refs=_parity, tags=("groovy", "jvm", "grails"))


def detect_groovy(ctx: DetectionContext, src) -> None:
    # Groovy runs on the JVM and uses the same JCA/JSSE/BouncyCastle/Spring APIs.
    detect_java(ctx, src)
    masked = src.masked

    # Grails/Groovy digest codecs: input.encodeAsSHA256(), encodeAsMD5(), ...
    for m in re.finditer(r"\.\s*encodeAs(MD5|SHA1|SHA256|SHA384|SHA512)(?:Bytes)?\s*\(", masked):
        tok = m.group(1)
        name = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384",
                "SHA512": "SHA-512"}[tok]
        add_algo(ctx, src, m.start(), name, "py.groovy.codec", functions=["digest"],
                 symbol=f"encodeAs{tok}")
