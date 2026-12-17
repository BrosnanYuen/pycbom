"""Core data models for pycbom.

All models are dataclasses with plain Python types and JSON-friendly
serialization helpers. The internal IR is deliberately independent of any
third-party CycloneDX library: the 1.7 emitter is implemented in
:mod:`pycbom.cbom.builder`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


def severity_rank(value: str | Severity) -> int:
    return SEVERITY_ORDER[str(getattr(value, "value", value)).lower()]


def confidence_rank(value: str) -> int:
    return CONFIDENCE_ORDER.get(str(value).lower(), 0)


def utc_now_iso(now: datetime | str | None = None) -> str:
    if isinstance(now, str):
        v = now.strip()
        if v.endswith("Z"):
            v = v[:-1] + "+00:00"
        try:
            now = datetime.fromisoformat(v)
        except ValueError:
            now = None
    when = now or datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Location:
    """Where a finding/occurrence was observed."""

    path: str
    line: int | None = None
    column: int | None = None  # 1-based; internal only (CBOM has no column field)
    offset: int | None = None
    symbol: str | None = None
    context: str | None = None

    def sort_key(self) -> tuple:
        off = self.offset
        if off is None and self.column is not None:
            off = self.column - 1
        return (
            self.path or "",
            self.line if self.line is not None else -1,
            off if off is not None else -1,
            self.symbol or "",
        )

    def occurrence(self) -> dict[str, Any]:
        """Return a CycloneDX 1.7 schema-valid evidence occurrence dict."""
        out: dict[str, Any] = {"location": self.path or ""}
        if self.line is not None and self.line >= 0:
            out["line"] = int(self.line)
        if self.offset is not None and self.offset >= 0:
            out["offset"] = int(self.offset)
        elif self.column is not None and self.column >= 1:
            out["offset"] = int(self.column - 1)
        if self.symbol:
            out["symbol"] = self.symbol[:250]
        if self.context:
            out["additionalContext"] = self.context[:500]
        return out

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"path": self.path}
        for k in ("line", "column", "offset", "symbol", "context"):
            v = getattr(self, k)
            if v is not None:
                d[k] = v
        return d


@dataclass
class Finding:
    """A rule-based detection."""

    rule_id: str
    message: str
    category: str
    severity: str = "info"
    confidence: str = "medium"
    evidence_kind: str = "call"
    location: Location | None = None
    asset_ref: str | None = None
    quantum_risk: str | None = None
    migration_status: str | None = None
    tags: tuple[str, ...] = ()
    remediation: str | None = None
    references: tuple[str, ...] = ()
    properties: dict[str, str] = field(default_factory=dict)
    narrative: bool = False
    title: str | None = None
    cwe: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": f"{self.rule_id}:{self.location.path if self.location else ''}:"
            f"{self.location.line if self.location else ''}",
            "ruleId": self.rule_id,
            "title": self.title or self.rule_id,
            "message": self.message,
            "category": self.category,
            "severity": str(self.severity),
            "confidence": str(self.confidence),
            "evidenceKind": self.evidence_kind,
            "tags": list(self.tags),
            "properties": dict(self.properties),
        }
        if self.location is not None:
            d["location"] = self.location.to_dict()
        if self.asset_ref:
            d["assetRef"] = self.asset_ref
        for k in ("quantum_risk", "migration_status", "remediation", "cwe"):
            v = getattr(self, k)
            if v:
                d[{"quantum_risk": "quantumRisk", "migration_status": "migrationStatus"}.get(k, k)] = v
        if self.references:
            d["references"] = list(self.references)
        return d


@dataclass
class Asset:
    """A normalised cryptographic asset.

    ``kind`` is one of algorithm, certificate, protocol,
    related-crypto-material, library. ``profile`` holds kind-specific
    structured fields (camelCase keys aligned with CycloneDX 1.7 where
    possible). ``key`` is the canonical internal identity used for merging.
    """

    kind: str
    name: str
    key: str
    bom_ref: str = ""
    profile: dict[str, Any] = field(default_factory=dict)
    occurrences: list[Location] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)

    def add_occurrence(self, loc: Location) -> None:
        if loc is None:
            return
        for existing in self.occurrences:
            if existing.sort_key() == loc.sort_key():
                return
        self.occurrences.append(loc)


@dataclass
class Dependency:
    ref: str
    depends_on: list[str] = field(default_factory=list)
    provides: list[str] = field(default_factory=list)


@dataclass
class Diagnostic:
    kind: str
    message: str
    path: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d = {"kind": self.kind, "message": self.message}
        if self.path:
            d["path"] = self.path
        if self.line is not None:
            d["line"] = self.line
        return d


@dataclass
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    dirs_skipped: list[str] = field(default_factory=list)
    bytes_scanned: int = 0
    lines_scanned: int = 0
    rules_matched: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "filesScanned": self.files_scanned,
            "filesSkipped": self.files_skipped,
            "dirsSkipped": list(self.dirs_skipped),
            "bytesScanned": self.bytes_scanned,
            "linesScanned": self.lines_scanned,
            "rulesMatched": self.rules_matched,
            **self.extra,
        }


@dataclass
class ScanMetadata:
    target: str = ""
    timestamp: str = ""
    tool: str = "pycbom"
    version: str = ""
    languages: list[str] = field(default_factory=list)
    scan_digest: str = ""


@dataclass
class ScanConfig:
    """Configuration for a scan.

    Defaults are safe: offline, deterministic, redaction on, narrative
    mentions suppressed. All boolean flags are keyword arguments.
    """

    languages: list[str] | None = None  # None = all supported
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    include_skipped: bool = False
    respect_gitignore: bool = False
    follow_symlinks: bool = False
    max_file_bytes: int = 8 * 1024 * 1024
    max_config_files: int = 512
    max_config_bytes: int = 64 * 1024 * 1024
    include_config: bool = True
    include_certificates: bool = True
    include_keys: bool = True
    include_secrets: bool = True
    include_dependencies: bool = True
    include_lockfiles: bool = False
    include_archives: bool = False
    include_host: bool = False
    include_narrative: bool = False
    include_safe: bool = True
    min_confidence: str = "low"
    min_severity: str = "info"
    jobs: int = 1
    deterministic: bool = False
    now: datetime | None = None
    serial_number: str | None = None
    classify_validity: bool = False
    wrapper_resolution: bool = False
    compat_cdxgen: bool = True
    redact: bool = True
    keystore_password_env: str = "PYCBOM_KEYSTORE_PASSWORDS"
    policies: list[str] = field(default_factory=list)
    extra_rule_paths: list[str] = field(default_factory=list)
    observed_files: list[str] = field(default_factory=list)
    timeout_s: float | None = None
    progress: Any = None  # optional callback(path) or callable(event_dict)
    ignore_patterns: list[str] = field(default_factory=list)
    ignore_rule_ids: list[str] = field(default_factory=list)
    ignore_categories: list[str] = field(default_factory=list)
    baseline: str | None = None

    def config_digest(self) -> str:
        parts = [
            ",".join(self.languages or []),
            ",".join(self.include),
            ",".join(self.exclude),
            str(self.include_config),
            str(self.include_certificates),
            str(self.include_keys),
            str(self.include_secrets),
            str(self.include_dependencies),
            str(self.include_narrative),
            str(self.min_confidence),
            str(self.min_severity),
            str(self.include_skipped),
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    metadata: ScanMetadata = field(default_factory=ScanMetadata)
    config: ScanConfig | None = None

    # ---- filtering helpers -------------------------------------------------
    def filter(
        self,
        *,
        min_severity: str | None = None,
        min_confidence: str | None = None,
        rule_id_prefix: str | None = None,
    ) -> "ScanResult":
        findings = self.findings
        if min_severity:
            r = severity_rank(min_severity)
            findings = [f for f in findings if severity_rank(f.severity) >= r]
        if min_confidence:
            c = confidence_rank(min_confidence)
            findings = [f for f in findings if confidence_rank(f.confidence) >= c]
        if rule_id_prefix:
            findings = [f for f in findings if f.rule_id.startswith(rule_id_prefix)]
        return ScanResult(
            findings=list(findings),
            assets=list(self.assets),
            dependencies=list(self.dependencies),
            diagnostics=list(self.diagnostics),
            stats=self.stats,
            metadata=self.metadata,
            config=self.config,
        )

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        for f in self.findings:
            by_sev[str(f.severity)] = by_sev.get(str(f.severity), 0) + 1
        by_kind: dict[str, int] = {}
        for a in self.assets:
            by_kind[a.kind] = by_kind.get(a.kind, 0) + 1
        return {
            "target": self.metadata.target,
            "assets": len(self.assets),
            "assetsByKind": by_kind,
            "findings": len(self.findings),
            "findingsBySeverity": by_sev,
            "dependencies": len(self.dependencies),
            "diagnostics": len(self.diagnostics),
            "stats": self.stats.to_dict(),
        }

    # ---- serialization ------------------------------------------------------
    def to_cbom(self, *, validate: bool = False) -> dict[str, Any]:
        from .cbom.builder import build_cbom

        bom = build_cbom(self)
        if validate:
            from .cbom.validate import validate_cbom as _validate

            report = _validate(bom)
            if not report.ok:
                from .errors import ValidationError

                raise ValidationError("generated CBOM failed validation", report.issues)
        return bom

    def to_json(self, *, validate: bool = False, indent: int = 2) -> str:
        import json

        return json.dumps(self.to_cbom(validate=validate), indent=indent, sort_keys=False) + "\n"

    def to_sarif(self) -> dict[str, Any]:
        from .cbom.sarif import result_to_sarif

        return result_to_sarif(self)

    def to_findings_json(self) -> dict[str, Any]:
        return {
            "tool": {"name": "pycbom", "version": self.metadata.version},
            "scanTarget": self.metadata.target,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }

    def diff(self, other: "ScanResult") -> dict[str, Any]:
        from .cbom.diff import diff_cboms

        return diff_cboms(self.to_cbom(), other.to_cbom())
