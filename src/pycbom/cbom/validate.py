"""CBOM validation: JSON Schema (optional) + internal invariants."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .invariants import check_invariants


@dataclass
class ValidationReport:
    ok: bool = True
    schema_checked: bool = False
    invariants_checked: bool = True
    issues: list[str] = field(default_factory=list)


def _schema_dir() -> Path:
    try:
        from importlib.resources import files

        return Path(str(files("pycbom").joinpath("data", "schemas")))
    except Exception:
        return Path(__file__).resolve().parent.parent / "data" / "schemas"


def validate_schema(bom: dict[str, Any]) -> list[str]:
    """Validate against the official CycloneDX 1.7 JSON Schema if jsonschema is installed."""
    try:
        import jsonschema
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except Exception:
        return []
    sdir = _schema_dir()
    try:
        bom_schema = json.loads((sdir / "bom-1.7.schema.json").read_text(encoding="utf-8"))
        crypto_schema = json.loads((sdir / "cryptography-defs.schema.json").read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"schema validation unavailable: {exc}"]
    issues: list[str] = []
    try:
        bom_id = bom_schema.get("$id") or "http://cyclonedx.org/schema/bom-1.7.schema.json"
        resources = [
            (bom_id, Resource.from_contents(bom_schema, default_specification=DRAFT202012)),
            ("http://cyclonedx.org/schema/cryptography-defs.schema.json",
             Resource.from_contents(crypto_schema, default_specification=DRAFT202012)),
            ("cryptography-defs.schema.json",
             Resource.from_contents(crypto_schema, default_specification=DRAFT202012)),
        ]
        registry = Registry().with_resources(resources)
        cls = jsonschema.validators.validator_for(bom_schema)
        validator = cls(bom_schema, registry=registry)
        for err in sorted(validator.iter_errors(bom), key=lambda e: list(e.absolute_path)):
            loc = "/".join(str(p) for p in err.absolute_path)
            issues.append(f"schema: {loc or '$'}: {err.message}")
    except Exception as exc:
        issues.append(f"schema validation error: {exc}")
    return issues


def validate_cbom(bom: dict[str, Any], *, schema: bool = True, invariants: bool = True) -> ValidationReport:
    report = ValidationReport()
    issues: list[str] = []
    if invariants:
        issues.extend(check_invariants(bom))
    if schema:
        schema_issues = validate_schema(bom)
        report.schema_checked = True
        if any(not i.startswith("schema validation unavailable") for i in schema_issues):
            issues.extend(schema_issues)
    report.issues = issues
    report.ok = not issues
    return report
