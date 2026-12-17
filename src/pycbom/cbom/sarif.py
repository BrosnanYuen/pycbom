"""SARIF 2.1.0 output for findings."""

from __future__ import annotations

from typing import Any

from ..version import __version__


def result_to_sarif(result) -> dict[str, Any]:
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for f in result.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title or f.rule_id,
                "shortDescription": {"text": f.message[:200]},
                "fullDescription": {"text": f.message[:500]},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "properties": {"tags": list(f.tags) + [f.category]},
            }
        if f.location is not None:
            region: dict[str, Any] = {}
            if f.location.line:
                region["startLine"] = f.location.line
            if f.location.column:
                region["startColumn"] = f.location.column
            loc = {"physicalLocation": {"artifactLocation": {"uri": f.location.path or ""},
                                         "region": region or {"startLine": 1}}}
        else:
            loc = None
        entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f.message[:1000]},
            "properties": {
                "category": f.category,
                "confidence": str(f.confidence),
                "evidenceKind": f.evidence_kind,
                "severity": str(f.severity),
                **({"quantumRisk": f.quantum_risk} if f.quantum_risk else {}),
                **({"migrationStatus": f.migration_status} if f.migration_status else {}),
            },
        }
        if loc:
            entry["locations"] = [loc]
        results.append(entry)
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pycbom",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/pycbom/pycbom",
                        "rules": sorted(rules.values(), key=lambda r: r["id"]),
                    }
                },
                "results": results,
            }
        ],
    }


def _sarif_level(sev: str) -> str:
    s = str(sev).lower()
    if s in ("critical", "high"):
        return "error"
    if s == "medium":
        return "warning"
    return "note"
