"""Shared helpers for source-code detectors."""

from __future__ import annotations

import re
from typing import Any, Iterable

from ..crypto import registry
from ..engine.lang import SourceText
from ..models import Location as ModelLocation
from .base import DetectionContext, make_location

# ---------------------------------------------------------------------------
# Rule metadata helper
# ---------------------------------------------------------------------------

def rule_meta(rule_id: str) -> dict[str, Any]:
    from ..rules import get_rule

    r = get_rule(rule_id)
    if r is None:
        return {}
    return {
        "title": r.title,
        "category": r.category,
        "severity": r.severity,
        "confidence": r.confidence,
        "remediation": r.remediation,
        "references": r.references,
        "tags": r.tags,
    }


# ---------------------------------------------------------------------------
# Algorithm severity/classification defaults
# ---------------------------------------------------------------------------

_BROKEN = {"MD5", "SHA-1", "DES", "3DES", "RC4", "BLOWFISH", "RC2", "MD4", "MD2"}
_ASYMMETRIC_FAMILIES = {
    "RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "ECDSA", "ECDH", "EdDSA",
    "FFDH", "DSA", "ECIES", "X25519", "X448",
}
_SAFE_FAMILIES = {"ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "Composite-ML-DSA"}


def classify_algorithm(meta: dict[str, Any]) -> dict[str, Any]:
    """Return severity/category/quantum/migration defaults from canonical metadata."""
    name = (meta.get("name") or "").upper()
    family = meta.get("family")
    primitive = meta.get("primitive")
    key_size = meta.get("key_size")

    if primitive in ("hash",):
        category = "Hash Function"
    elif primitive in ("block-cipher", "stream-cipher", "ae"):
        category = "Symmetric Encryption"
    elif primitive in ("signature", "key-agree", "pke", "kem"):
        category = "Asymmetric Encryption"
    elif primitive == "mac":
        category = "Message Authentication Code"
    elif primitive == "kdf":
        category = "Key Derivation Function"
    elif primitive == "combiner":
        category = "Hybrid Cryptography"
    else:
        category = "Cryptography"

    if family in _SAFE_FAMILIES or name.startswith(("ML-KEM", "ML-DSA", "SLH-DSA")):
        quantum = "SAFE"
        migration = "SAFE"
        severity = "info"
    elif name in _BROKEN or name.startswith(("MD5", "SHA-1", "DES", "3DES", "RC4", "BLOWFISH", "RC2")):
        quantum = "VULNERABLE"
        migration = "CRITICAL"
        severity = "high" if name in ("MD5", "RC4", "DES", "MD4", "MD2") else "medium"
    elif family in _ASYMMETRIC_FAMILIES or name in ("RSA", "DSA", "ECDH", "ECDSA", "DH", "ED25519", "ED448", "X25519", "X448"):
        quantum = "VULNERABLE"
        migration = "VULNERABLE"
        severity = "high"
    else:
        quantum = "PARTIAL" if primitive in ("block-cipher", "ae", "hash", "mac", "kdf", "stream-cipher") else "UNKNOWN"
        migration = "PARTIAL" if quantum == "PARTIAL" else "VULNERABLE"
        severity = "info"

    # weak key sizes
    if name.startswith("RSA") or family in ("RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS"):
        if key_size and key_size < 2048:
            severity = "critical"
            migration = "CRITICAL"
        elif key_size == 2048 and severity == "info":
            severity = "medium"
    if name.startswith("AES") and key_size and key_size < 128:
        severity = "high"
    return {
        "category": category,
        "severity": severity,
        "quantum_risk": quantum,
        "migration_status": migration,
    }


def add_algo(
    ctx: DetectionContext,
    src: SourceText | None,
    pos: int,
    raw_name: str | None,
    rule_id: str,
    *,
    location: ModelLocation | None = None,
    message: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    confidence: str | None = None,
    quantum_risk: str | None = None,
    migration_status: str | None = None,
    evidence_kind: str = "call",
    key_size: int | None = None,
    mode: str | None = None,
    padding: str | None = None,
    digest: str | None = None,
    curve: str | None = None,
    functions: Any = None,
    meta: dict[str, Any] | None = None,
    remediation: str | None = None,
    references: Iterable[str] = (),
    tags: Iterable[str] = (),
    properties: dict[str, str] | None = None,
    symbol: str | None = None,
) -> str | None:
    rm = rule_meta(rule_id)
    if src is not None and location is None:
        location = make_location(src, pos, symbol=symbol)
    if meta is None:
        meta = registry.canonicalize_algorithm(
            raw_name, key_size=key_size, mode=mode, padding=padding,
            digest=digest, curve=curve, functions=functions,
        )
    else:
        meta = dict(meta)
        if key_size is not None and not meta.get("key_size"):
            meta["key_size"] = key_size
        if curve is not None and not meta.get("ellipticCurve"):
            meta["ellipticCurve"] = registry.canonical_curve(curve)
    if meta.get("name") == "unknown" and raw_name:
        meta["name"] = raw_name
    cls = classify_algorithm(meta)
    from ..rules import get_rule

    rule = get_rule(rule_id)
    sev = severity or rm.get("severity") or cls["severity"]
    # upgrade weak-algorithm severity automatically when the rule says info
    if sev == "info" and cls["severity"] != "info":
        sev = cls["severity"]
    cat = category or rm.get("category") or cls["category"]
    if cat == "Cryptography":
        cat = cls["category"]
    conf = confidence or rm.get("confidence") or "high"
    qr = quantum_risk or cls["quantum_risk"]
    ms = migration_status or cls["migration_status"]
    props = dict(properties or {})
    if meta.get("pqc"):
        pass
    return ctx.add_algorithm(
        raw_name, location, rule_id=rule_id,
        message=message or f"{meta.get('name', raw_name or 'algorithm')} detected",
        title=rm.get("title"), category=cat, severity=sev, confidence=conf,
        quantum_risk=qr, migration_status=ms, evidence_kind=evidence_kind,
        meta=meta, remediation=remediation or rm.get("remediation"),
        references=references or rm.get("references") or (),
        tags=tags or rm.get("tags") or (), properties=props,
    )


# ---------------------------------------------------------------------------
# Call-span and literal helpers
# ---------------------------------------------------------------------------

_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}


def balanced_end(masked: str, open_pos: int) -> int:
    """Return index just past the matching close bracket for masked text."""
    if open_pos < 0 or open_pos >= len(masked):
        return open_pos
    opener = masked[open_pos]
    if opener not in _OPEN_TO_CLOSE:
        return open_pos + 1
    closer = _OPEN_TO_CLOSE[opener]
    depth = 0
    for i in range(open_pos, len(masked)):
        c = masked[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(masked)


def call_args(src: SourceText, open_pos: int) -> tuple[str, int, int]:
    """Return (original args text inside parentheses, start, end)."""
    end = balanced_end(src.masked, open_pos)
    return src.text[open_pos + 1:max(open_pos + 1, end - 1)], open_pos + 1, end


def split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    quote: str | None = None
    escape = False
    for ch in text:
        if quote:
            cur.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur or parts:
        parts.append("".join(cur).strip())
    return parts


def unquote(text: str | None) -> str | None:
    if text is None:
        return None
    s = text.strip()
    # remove TS casts or C# prefixes
    s = re.sub(r"^[@$]+(?=['\"])", "", s)
    if len(s) >= 2 and s[0] in "'\"`" and s[-1] == s[0]:
        q = s[0]
        # ensure the opening quote closes only at the end (not a concatenation)
        i = 1
        while i < len(s):
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == q:
                return s[1:-1] if i == len(s) - 1 else None
            i += 1
    return None


def const_strings(src: SourceText) -> dict[str, str]:
    """Extract simple string/number constants from source (per language)."""
    out: dict[str, str] = {}
    lang = src.language
    text = src.text
    if lang in ("javascript", "typescript"):
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;]+)?=\s*(['\"`])([^'\"`\n]*?)\2",
            text,
        ):
            out.setdefault(m.group(1), m.group(3))
        for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;]+)?=\s*(\d+)\b", text):
            out.setdefault(m.group(1), m.group(2))
        # object literal constant properties: const ALGS = { kem: 'ml-dsa-65', ... }
        for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;]+)?=\s*\{([^{}]*)\}", text, re.S):
            obj = m.group(1)
            for pm in re.finditer(r"([A-Za-z_$][\w$]*)\s*:\s*(['\"`])([^'\"`\n]*?)\2", m.group(2)):
                out.setdefault(f"{obj}.{pm.group(1)}", pm.group(3))
        # function default parameter values: function f(alg = 'sha256') / (alg = 'sha256') => ...
        for m in re.finditer(r"\(([^()]*)\)\s*(?:=>|\{)", text):
            for dm in re.finditer(r"(?:^|,)\s*([A-Za-z_$][\w$]*)\s*(?::\s*[^=,]+)?=\s*(['\"`])([^'\"`\n]*)\2", m.group(1)):
                out.setdefault(dm.group(1), dm.group(3))
    elif lang == "python":
        for m in re.finditer(r"^[ \t]*([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*(['\"])([^'\"\n]*)\2", text, re.M):
            out.setdefault(m.group(1), m.group(3))
        for m in re.finditer(r"^[ \t]*([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*(\d+)\s*(?:#.*)?$", text, re.M):
            out.setdefault(m.group(1), m.group(2))
        # function parameter defaults: def f(key_size: int = 2048)
        for m in re.finditer(r"\bdef\s+\w+\s*\(([^)]*)\)", text):
            for dm in re.finditer(r"(?:^|,)\s*([A-Za-z_]\w*)\s*(?::\s*[^=,]+)?=\s*(['\"])([^'\"\n]*)\2", m.group(1)):
                out.setdefault(dm.group(1), dm.group(3))
            for dm in re.finditer(r"(?:^|,)\s*([A-Za-z_]\w*)\s*(?::\s*[^=,]+)?=\s*(\d+)\b", m.group(1)):
                out.setdefault(dm.group(1), dm.group(2))
    elif lang == "java":
        for m in re.finditer(r"\bfinal\s+String\s+([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\bstatic\s+final\s+String\s+([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\b(?:private|public|protected)?\s*static\s+final\s+String\s+([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\b(?:final\s+)?int\s+([A-Za-z_]\w*)\s*=\s*(\d+)\s*;", text):
            out.setdefault(m.group(1), m.group(2))
    elif lang == "kotlin":
        # const/val/var constants (top-level, object, companion object)
        for m in re.finditer(r"\b(?:const\s+)?(?:val|var)\s+([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*\"([^\"\n]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        # constructor/function default parameters: algorithm: String = "HmacSHA256"
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*:\s*String\s*=\s*\"([^\"\n]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        # Android Keystore algorithm/transformation constants
        out.update({
            "KeyProperties.KEY_ALGORITHM_AES": "AES",
            "KeyProperties.KEY_ALGORITHM_RSA": "RSA",
            "KeyProperties.KEY_ALGORITHM_EC": "EC",
            "KeyProperties.KEY_ALGORITHM_DSA": "DSA",
            "KeyProperties.KEY_ALGORITHM_HMAC_SHA1": "HmacSHA1",
            "KeyProperties.KEY_ALGORITHM_HMAC_SHA224": "HmacSHA224",
            "KeyProperties.KEY_ALGORITHM_HMAC_SHA256": "HmacSHA256",
            "KeyProperties.KEY_ALGORITHM_HMAC_SHA384": "HmacSHA384",
            "KeyProperties.KEY_ALGORITHM_HMAC_SHA512": "HmacSHA512",
            "KeyProperties.KEY_BLOCK_MODE_GCM": "GCM",
            "KeyProperties.KEY_BLOCK_MODE_CBC": "CBC",
            "KeyProperties.KEY_BLOCK_MODE_CTR": "CTR",
            "KeyProperties.KEY_BLOCK_MODE_ECB": "ECB",
            "KeyProperties.KEY_PADDING_PKCS7": "PKCS7Padding",
            "KeyProperties.KEY_PADDING_NONE": "NoPadding",
        })
    elif lang == "groovy":
        # Groovy/Grails field and script constants
        for m in re.finditer(r"\b(?:(?:public|private|protected|static|final)\s+)*(?:String|def)\s+([A-Za-z_]\w*)\s*=\s*(['\"])([^'\"\n]*)\2", text):
            out.setdefault(m.group(1), m.group(3))
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,})\s*=\s*(['\"])([^'\"\n]*)\2", text):
            out.setdefault(m.group(1), m.group(3))
    elif lang == "csharp":
        for m in re.finditer(r"\b(?:const|static readonly)\s+(?:string|int)\s+([A-Za-z_]\w*)\s*=\s*(['\"])([^'\"]*)\2", text):
            out.setdefault(m.group(1), m.group(3))
        for m in re.finditer(r"\b(?:const|static readonly)\s+int\s+([A-Za-z_]\w*)\s*=\s*(\d+)", text):
            out.setdefault(m.group(1), m.group(2))
    elif lang == "go":
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*:?=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\bconst\s+([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
    elif lang == "rust":
        for m in re.finditer(r"\b(?:const|static)\s+([A-Za-z_]\w*)\s*:\s*&(?:'static\s+)?str\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
        for m in re.finditer(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"", text):
            out.setdefault(m.group(1), m.group(2))
    elif lang == "php":
        for m in re.finditer(r"\$([A-Za-z_]\w*)\s*=\s*(['\"])([^'\"]*)\2", text):
            out.setdefault("$" + m.group(1), m.group(3))
        for m in re.finditer(r"\bconst\s+([A-Za-z_]\w*)\s*=\s*(['\"])([^'\"]*)\2", text):
            out.setdefault(m.group(1), m.group(3))
    elif lang == "r":
        for m in re.finditer(r"(?m)^\s*([A-Za-z._][\w.]*)\s*(?:<-|=)\s*(['\"])([^'\"\n]*)\2", text):
            out.setdefault(m.group(1), m.group(3))
    if lang in ("groovy", "kotlin") and out:
        # Resolve simple local aliases: String algorithm = HMAC_SHA256 / val x = ALGO
        for _ in range(3):
            changed = False
            for m in re.finditer(
                r"\b(?:String|def|val|var)?\s*([A-Za-z_]\w*)\s*(?::\s*String)?\s*=\s*([A-Za-z_]\w*)(?=\s*(?:[;\n,)]|$))",
                text,
            ):
                dst, src = m.group(1), m.group(2)
                if dst not in out and src in out:
                    out[dst] = out[src]
                    changed = True
            if not changed:
                break
    return out


def arg_value(arg: str, consts: dict[str, str]) -> str | None:
    """Resolve a single argument expression to a literal value when simple."""
    a = arg.strip()
    if not a:
        return None
    # strip trailing casts / comments
    a = re.sub(r"\s*(?://|#).*$", "", a).strip()
    a = re.sub(r"\s+as\s+const\b", "", a).strip()
    # whole-argument literal (string / template without substitution)
    lit = unquote(a)
    if lit is not None:
        # Resolve simple Kotlin/Groovy/JS string templates (e.g. "$ALGO/CBC/PKCS5Padding").
        if "$" in lit and consts:
            def _tmpl(m):
                key = m.group(1) or m.group(2)
                val = consts.get(key)
                return val if val is not None else m.group(0)
            expanded = re.sub(r"\$\{([A-Za-z_$][\w.]*)\}|\$([A-Za-z_][\w.]*)", _tmpl, lit)
            if "$" not in expanded:
                return expanded
        return lit
    # identifier or dotted member (object constant) lookup
    m = re.match(r"^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)$", a)
    if m:
        if a in consts:
            return consts.get(a)
        return consts.get(m.group(1))
    # top-level concatenation: resolve each piece (handles 'ml-kem-' + '512')
    pieces = split_top_level_plus(a)
    if len(pieces) > 1:
        vals = []
        for piece in pieces:
            v = arg_value(piece, consts)
            if v is None:
                return None
            vals.append(v)
        return "".join(vals)
    # ternary / nullish / || defaults: take any string literal (only for default-like expressions)
    if any(op in a for op in ("?", "||", "??")):
        for q in ("'", '"', "`"):
            m = re.search(re.escape(q) + r"([^" + re.escape(q) + r"\n]*)" + re.escape(q), a)
            if m:
                return m.group(1)
    # template literal with substitutions: keep static text pieces
    if a.startswith("`") and a.endswith("`"):
        inner = a[1:-1]
        if "${" in inner:
            txt = re.sub(r"\$\{[^}]*\}", "", inner)
            return txt
    return None


def split_top_level_plus(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    cur: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1]); i += 2; continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch; cur.append(ch)
        elif ch in "([{":
            depth += 1; cur.append(ch)
        elif ch in ")]}":
            depth -= 1; cur.append(ch)
        elif ch == "+" and depth == 0:
            parts.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def first_arg(args_text: str, index: int = 0) -> str:
    parts = split_top_level(args_text)
    return parts[index] if index < len(parts) else ""


def find_int(text: str, patterns: Iterable[str]) -> int | None:
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            try:
                return int(m.group(1))
            except Exception:
                pass
    return None


def detect_literal_arg(src: SourceText, open_pos: int, consts: dict[str, str], *, index: int = 0, max_gap: int = 400) -> str | None:
    """Read the literal argument value at ``index`` of a call starting at open_pos.

    Never falls back to an arbitrary nearby string literal: a dynamic argument
    (variable, member access, function call) must not be misread as an
    algorithm name.
    """
    args, _, _ = call_args(src, open_pos)
    if args:
        v = arg_value(first_arg(args, index), consts)
        if v is not None:
            return v
    return None
