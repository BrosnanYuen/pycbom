"""CBOM diff helper."""

from __future__ import annotations

from typing import Any


def diff_cboms(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    def index(bom: dict[str, Any]) -> dict[str, dict]:
        return {c.get("bom-ref"): c for c in bom.get("components", []) if isinstance(c, dict) and c.get("bom-ref")}

    ai, bi = index(a), index(b)
    added = [bi[r] for r in sorted(set(bi) - set(ai))]
    removed = [ai[r] for r in sorted(set(ai) - set(bi))]
    changed: list[dict[str, Any]] = []
    for r in sorted(set(ai) & set(bi)):
        ca, cb = ai[r], bi[r]
        fields = []
        for f in ("name", "version", "cryptoProperties", "properties"):
            if ca.get(f) != cb.get(f):
                fields.append(f)
        if ca.get("evidence", {}).get("occurrences") != cb.get("evidence", {}).get("occurrences"):
            fields.append("evidence.occurrences")
        if fields:
            changed.append({"bom-ref": r, "changed": fields})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }
