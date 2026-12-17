"""Rule registry and metadata.

Every detector rule has a stable id and metadata.  Rule metadata is exposed
through ``pycbom.rules`` and drives the parity manifest check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    language: str | None = None
    category: str = "Cryptography"
    severity: str = "info"
    confidence: str = "high"
    description: str = ""
    remediation: str | None = None
    references: tuple[str, ...] = ()
    parity_refs: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "language": self.language,
            "category": self.category, "severity": self.severity,
            "confidence": self.confidence, "description": self.description,
            "remediation": self.remediation, "references": list(self.references),
            "parityRefs": list(self.parity_refs), "tags": list(self.tags),
        }


_RULES: dict[str, Rule] = {}


def register_rule(
    rule_id: str,
    title: str,
    *,
    language: str | None = None,
    category: str = "Cryptography",
    severity: str = "info",
    confidence: str = "high",
    description: str = "",
    remediation: str | None = None,
    references: Iterable[str] = (),
    parity_refs: Iterable[str] = (),
    tags: Iterable[str] = (),
) -> Rule:
    rule = Rule(
        id=rule_id, title=title, language=language, category=category, severity=severity,
        confidence=confidence, description=description, remediation=remediation,
        references=tuple(references), parity_refs=tuple(parity_refs), tags=tuple(tags),
    )
    _RULES[rule_id] = rule
    return rule


def list_rules(language: str | None = None) -> list[Rule]:
    # ensure built-in detectors have populated the registry
    _load_builtin()
    rules = sorted(_RULES.values(), key=lambda r: r.id)
    if language:
        rules = [r for r in rules if (r.language or "").lower() == language.lower()]
    return rules


def search_rules(term: str) -> list[Rule]:
    _load_builtin()
    t = (term or "").lower()
    return [
        r for r in sorted(_RULES.values(), key=lambda x: x.id)
        if t in r.id.lower() or t in r.title.lower() or t in r.description.lower()
        or any(t in p.lower() for p in r.parity_refs)
    ]


def get_rule(rule_id: str) -> Rule | None:
    _load_builtin()
    return _RULES.get(rule_id)


def load_rule_pack(path: str | Path) -> list[Rule]:
    """Load simple JSON/YAML rule metadata (and optional regex rules).

    Full executable rule packs are Python detectors; this loader supports
    metadata/declarative display rules for external consumers.
    """
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    data: Any
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(text)
        except Exception:
            import json as _json

            data = _json.loads(text)
    else:
        data = json.loads(text)
    items = data.get("rules", data) if isinstance(data, dict) else data
    out: list[Rule] = []
    for item in items or []:
        if not isinstance(item, dict) or "id" not in item:
            continue
        out.append(register_rule(
            item["id"], item.get("title", item["id"]),
            language=item.get("language"), category=item.get("category", "Cryptography"),
            severity=item.get("severity", "info"), confidence=item.get("confidence", "high"),
            description=item.get("description", ""), remediation=item.get("remediation"),
            references=item.get("references", []), parity_refs=item.get("parity_refs", []),
            tags=item.get("tags", []),
        ))
    return out


_BUILTIN_LOADED = False


def _load_builtin() -> None:
    global _BUILTIN_LOADED
    if _BUILTIN_LOADED:
        return
    _BUILTIN_LOADED = True
    # importing detector modules registers their rules
    try:
        from .detectors import source  # noqa: F401
        from .detectors import configs  # noqa: F401
        from .detectors import certs  # noqa: F401
        from .detectors import secrets  # noqa: F401
        from .detectors import manifests  # noqa: F401
    except Exception:
        pass
