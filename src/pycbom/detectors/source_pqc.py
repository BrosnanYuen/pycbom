"""Helpers for post-quantum algorithm names (legacy and NIST spellings)."""

from __future__ import annotations

import re


def normalize_pqc_alias(value: str) -> str:
    """Normalize legacy PQC names (Kyber/Dilithium/SPHINCS+) to NIST names."""
    v = (value or "").strip()
    low = v.lower().replace("_", "-")
    m = re.match(r"^kyber[-]?(512|768|1024)$", low)
    if m:
        return f"ML-KEM-{m.group(1)}"
    m = re.match(r"^dilithium[-]?([235])$", low)
    if m:
        return {"2": "ML-DSA-44", "3": "ML-DSA-65", "5": "ML-DSA-87"}[m.group(1)]
    if low.startswith("sphincs+"):
        s = re.sub(r"^sphincs\+?-?", "", low)
        s = s.replace("sha2-", "sha2-").replace("shake-", "shake-")
        m = re.match(r"(sha2|shake)?-?(128|192|256)(s|f)", s)
        if m:
            fam = (m.group(1) or "sha2").upper()
            return f"SLH-DSA-{fam}-{m.group(2)}{m.group(3)}"
    m = re.match(r"^slh-dsa-(128|192|256)(s|f)$", low)
    if m and "sha2" not in low and "shake" not in low:
        return f"SLH-DSA-SHA2-{m.group(1)}{m.group(2)}"
    if low.startswith("xmss") or low.startswith("hss") or low.startswith("lms"):
        return "XMSS" if low.startswith("xmss") else "LMS"
    if low.startswith("falcon") or low.startswith("fn-dsa"):
        m = re.search(r"(512|1024)", low)
        return f"FN-DSA-{m.group(1)}" if m else "FN-DSA"
    # ML-KEM / ML-DSA spellings without hyphens
    m = re.match(r"^mlkem[-]?(512|768|1024)$", low)
    if m:
        return f"ML-KEM-{m.group(1)}"
    m = re.match(r"^mldsa[-]?(44|65|87)$", low)
    if m:
        return f"ML-DSA-{m.group(1)}"
    m = re.match(r"^ml[-_]?dsa[-_]?(44|65|87)$", low)
    if m:
        return f"ML-DSA-{m.group(1)}"
    return v
