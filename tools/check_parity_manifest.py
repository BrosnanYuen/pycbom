#!/usr/bin/env python3
"""Check that every parity manifest capability maps to an existing pycbom rule/API."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import pycbom  # noqa: E402

MANIFEST = ROOT / "tests" / "parity" / "manifest.yaml"


def main() -> int:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rule_ids = {r.id for r in pycbom.list_rules()}
    issues: list[str] = []
    stats = {}
    for tool, block in data["tools"].items():
        caps = block["capabilities"]
        by_status: dict[str, int] = {}
        for cap in caps:
            by_status[cap.get("status", "?")] = by_status.get(cap.get("status", "?"), 0) + 1
            for rid in cap.get("pycbom_rules", []):
                if rid not in rule_ids:
                    issues.append(f"{tool}/{cap['ref_id']}: unknown rule {rid}")
            if cap.get("status") != "deferred" and not cap.get("pycbom_rules") and not cap.get("pycbom_api"):
                issues.append(f"{tool}/{cap['ref_id']}: no rule or API mapped")
        stats[tool] = (len(caps), by_status)
    for tool, (n, by) in stats.items():
        print(f"{tool:<16} {n:>4} capabilities  {by}")
    if issues:
        print("INVALID:")
        for i in issues:
            print("  -", i)
        return 1
    print(f"OK: {sum(n for n, _ in stats.values())} capabilities mapped to {len(rule_ids)} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
