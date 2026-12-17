"""Command line interface for pycbom."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .api import compliance, validate_cbom
from .cbom.audit import audit as run_audit
from .cbom.diff import diff_cboms
from .errors import ConfigError, PycbomError, ScanError
from .models import ScanConfig, severity_rank
from .rules import list_rules, search_rules
from .scanner import Scanner, enrich_cbom


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pycbom", description="Pure-Python CycloneDX 1.7 CBOM scanner")
    p.add_argument("--version", action="version", version=f"pycbom {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_scan_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("paths", nargs="+", help="Files or directories to scan")
        sp.add_argument("-o", "--output", help="Output file (default stdout)")
        sp.add_argument("-f", "--format", choices=["cbom", "json", "sarif", "text"], default="cbom")
        sp.add_argument("--include-skipped", action="store_true", help="Scan vendor/test/fixture directories too")
        sp.add_argument("--languages", help="Comma-separated languages to include")
        sp.add_argument("--exclude", action="append", default=[], help="Exclude glob (repeatable)")
        sp.add_argument("--include", action="append", default=[], help="Include glob (repeatable)")
        sp.add_argument("--no-config-files", action="store_true", help="Skip configuration/infrastructure files")
        sp.add_argument("--no-certificates", action="store_true", help="Skip certificate and key files")
        sp.add_argument("--no-secrets", action="store_true", help="Skip secret detection")
        sp.add_argument("--no-dependencies", action="store_true", help="Skip dependency manifests")
        sp.add_argument("--include-host", action="store_true", help="Reserved: host/rootfs collectors")
        sp.add_argument("--include-archives", action="store_true", help="Reserved: archive scanning")
        sp.add_argument("--include-lockfiles", action="store_true", help="Scan lockfiles")
        sp.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low")
        sp.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"], default="info")
        sp.add_argument("--jobs", type=int, default=1)
        sp.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"])
        sp.add_argument("--baseline", help="Baseline JSON file; only report new findings")
        sp.add_argument("--update-baseline", help="Write current findings JSON to this baseline file and exit 0")
        sp.add_argument("--config", help="Configuration file path")
        sp.add_argument("--no-config", action="store_true", help="Do not load config files")
        sp.add_argument("--deterministic", action="store_true", help="Deterministic serial number/timestamp")
        sp.add_argument("--now", help="Fixed UTC timestamp (ISO8601) for deterministic output")
        sp.add_argument("--validate", action="store_true", help="Validate emitted CBOM (schema + invariants)")
        sp.add_argument("--quiet", action="store_true")

    sp = sub.add_parser("scan", help="Scan paths and emit a CBOM/findings")
    add_scan_args(sp)

    sp = sub.add_parser("gate", help="Scan and fail if findings meet or exceed --fail-on (default high)")
    add_scan_args(sp)
    sp.set_defaults(gate=True)

    sp = sub.add_parser("validate", help="Validate a CBOM file")
    sp.add_argument("bom")
    sp.add_argument("--no-schema", action="store_true")
    sp.add_argument("--json", action="store_true")

    sp = sub.add_parser("audit", help="Run audit rules over a CBOM")
    sp.add_argument("bom")
    sp.add_argument("--policy", default="nist-ir-8547", choices=["nist-ir-8547", "cnsa-2.0"])
    sp.add_argument("--report", choices=["text", "json", "markdown"], default="text")

    sp = sub.add_parser("compliance", help="Run compliance policy over a CBOM")
    sp.add_argument("bom")
    sp.add_argument("--policy", default="quantum_safe")

    sp = sub.add_parser("rules", help="Inspect detection rules")
    rsub = sp.add_subparsers(dest="rules_command", required=True)
    rl = rsub.add_parser("list")
    rl.add_argument("--language")
    rl.add_argument("--format", choices=["text", "json"], default="text")
    rs = rsub.add_parser("search")
    rs.add_argument("term")
    rs.add_argument("--format", choices=["text", "json"], default="text")
    rc = rsub.add_parser("coverage")
    rc.add_argument("--format", choices=["text", "json"], default="text")

    sp = sub.add_parser("diff", help="Diff two CBOM files")
    sp.add_argument("a")
    sp.add_argument("b")

    sp = sub.add_parser("enrich", help="Add detections to an existing CBOM")
    sp.add_argument("--bom", required=True)
    sp.add_argument("path")
    sp.add_argument("-o", "--output", help="Output file (default stdout)")

    sp = sub.add_parser("version", help="Print version")
    return p


def _parse_now(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError as exc:
        raise ConfigError(f"invalid --now value: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _find_config_file(start: str) -> Path | None:
    p = Path(start).resolve()
    if p.is_file():
        p = p.parent
    for cand in (".pycbom.yaml", ".pycbom.yml", "pycbom.yaml", "pycbom.yml", "pycbom.toml", "pyproject.toml"):
        cur = p
        for _ in range(40):
            f = cur / cand
            if f.is_file():
                if cand == "pyproject.toml":
                    try:
                        import tomllib

                        data = tomllib.loads(f.read_text(encoding="utf-8"))
                        if "pycbom" in data.get("tool", {}):
                            return f
                    except Exception:
                        pass
                else:
                    return f
            if cur.parent == cur:
                break
            cur = cur.parent
    return None


def _load_config_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        import tomllib

        data = tomllib.loads(text)
        return (data.get("tool", {}) or {}).get("pycbom", {}) or data
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(text) or {}
            return data if isinstance(data, dict) else {}
        except Exception:
            # if yaml is unavailable, only a JSON-looking file can be read
            try:
                return json.loads(text)
            except Exception:
                raise ConfigError(f"cannot parse YAML config {path} (install PyYAML or ruamel.yaml)")
    try:
        return json.loads(text)
    except Exception:
        raise ConfigError(f"cannot parse config file {path}")


def _config_from_args(args: argparse.Namespace, *, gate: bool = False) -> ScanConfig:
    cfg_kwargs: dict[str, Any] = {}
    # config file discovery / loading
    target = args.paths[0] if getattr(args, "paths", None) else "."
    cfg_path = Path(args.config) if getattr(args, "config", None) else None
    if cfg_path is None and not getattr(args, "no_config", False):
        cfg_path = _find_config_file(target)
    if cfg_path is not None:
        try:
            data = _load_config_file(cfg_path)
        except FileNotFoundError:
            raise ConfigError(f"config file not found: {cfg_path}")
        if isinstance(data, dict):
            # top-level keys mirror ScanConfig, plus 'ignore'
            for k, v in data.items():
                if k in ScanConfig.__dataclass_fields__:
                    cfg_kwargs[k] = v
            ign = data.get("ignore") or {}
            if isinstance(ign, dict):
                if ign.get("patterns"):
                    cfg_kwargs["ignore_rule_ids"] = list(ign["patterns"])
                if ign.get("categories"):
                    cfg_kwargs["ignore_categories"] = list(ign["categories"])
                if ign.get("files"):
                    cfg_kwargs["exclude"] = list(cfg_kwargs.get("exclude", []) or []) + list(ign["files"])
            if "failOn" in data and getattr(args, "fail_on", None) is None and gate:
                cfg_kwargs["_failOn"] = data["failOn"]
    # CLI overrides
    excludes = list(cfg_kwargs.get("exclude", []) or []) + list(getattr(args, "exclude", []) or [])
    includes = list(cfg_kwargs.get("include", []) or []) + list(getattr(args, "include", []) or [])
    cfg_kwargs.update({
        "include_skipped": bool(getattr(args, "include_skipped", False)) or cfg_kwargs.get("include_skipped", False),
        "include_config": not getattr(args, "no_config_files", False) and cfg_kwargs.get("include_config", True),
        "include_certificates": not getattr(args, "no_certificates", False) and cfg_kwargs.get("include_certificates", True),
        "include_keys": not getattr(args, "no_certificates", False) and cfg_kwargs.get("include_keys", True),
        "include_secrets": not getattr(args, "no_secrets", False) and cfg_kwargs.get("include_secrets", True),
        "include_dependencies": not getattr(args, "no_dependencies", False) and cfg_kwargs.get("include_dependencies", True),
        "include_lockfiles": bool(getattr(args, "include_lockfiles", False)) or cfg_kwargs.get("include_lockfiles", False),
        "include_host": bool(getattr(args, "include_host", False)) or cfg_kwargs.get("include_host", False),
        "include_archives": bool(getattr(args, "include_archives", False)) or cfg_kwargs.get("include_archives", False),
        "exclude": excludes,
        "include": includes,
        "min_confidence": getattr(args, "min_confidence", None) or cfg_kwargs.get("min_confidence", "low"),
        "min_severity": getattr(args, "min_severity", None) or cfg_kwargs.get("min_severity", "info"),
        "deterministic": bool(getattr(args, "deterministic", False)) or bool(cfg_kwargs.get("deterministic", False)),
        "now": _parse_now(getattr(args, "now", None)) if getattr(args, "now", None) else cfg_kwargs.get("now"),
        "ignore_rule_ids": list(cfg_kwargs.get("ignore_rule_ids", []) or []),
        "ignore_categories": list(cfg_kwargs.get("ignore_categories", []) or []),
    })
    if getattr(args, "languages", None):
        cfg_kwargs["languages"] = [x.strip() for x in args.languages.split(",") if x.strip()]
    cfg_kwargs.pop("_failOn", None)
    valid = set(ScanConfig.__dataclass_fields__)
    cfg_kwargs = {k: v for k, v in cfg_kwargs.items() if k in valid}
    if cfg_kwargs.get("now") and isinstance(cfg_kwargs["now"], str):
        cfg_kwargs["now"] = _parse_now(cfg_kwargs["now"])
    return ScanConfig(**cfg_kwargs)


def _baseline_keys(path: str) -> set[tuple]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"cannot read baseline {path}: {exc}") from exc
    keys: set[tuple] = set()
    items = data.get("findings", data) if isinstance(data, dict) else data
    for f in items or []:
        if not isinstance(f, dict):
            continue
        loc = f.get("location") or {}
        keys.add((f.get("ruleId") or f.get("rule_id") or f.get("patternId"),
                  loc.get("path") or f.get("file"), loc.get("line") or f.get("line") or 0))
    return keys


def _print_scan_text(result, out) -> None:
    s = result.summary()
    out.write(f"Target: {s['target']}\n")
    out.write(f"Files scanned: {s['stats']['filesScanned']}  Assets: {s['assets']}  Findings: {s['findings']}\n")
    if s["assetsByKind"]:
        out.write("Assets by kind: " + ", ".join(f"{k}={v}" for k, v in sorted(s["assetsByKind"].items())) + "\n")
    if s["findingsBySeverity"]:
        out.write("Findings by severity: " + ", ".join(f"{k}={v}" for k, v in sorted(s["findingsBySeverity"].items())) + "\n")
    for f in result.findings:
        loc = f.location
        loc_s = f"{loc.path}:{loc.line}" if loc else ""
        out.write(f"[{str(f.severity).upper():<8}] {f.rule_id} {loc_s} {f.message}\n")


def _cmd_scan(args: argparse.Namespace, *, gate: bool = False) -> int:
    cfg = _config_from_args(args, gate=gate)
    result = Scanner(cfg).scan_paths(args.paths)
    # baseline filtering
    baseline = getattr(args, "baseline", None)
    if baseline:
        keys = _baseline_keys(baseline)
        result.findings = [
            f for f in result.findings
            if (f.rule_id, f.location.path if f.location else "", f.location.line if f.location else 0) not in keys
        ]
    if getattr(args, "update_baseline", None):
        Path(args.update_baseline).write_text(json.dumps(result.to_findings_json(), indent=2) + "\n", encoding="utf-8")
        if not args.quiet:
            sys.stderr.write(f"Wrote baseline {args.update_baseline}\n")
        return 0
    fmt = args.format
    if fmt == "cbom":
        bom = result.to_cbom()
        if args.validate:
            report = validate_cbom(bom)
            if not report.ok:
                for issue in report.issues:
                    sys.stderr.write(f"validation: {issue}\n")
                return 3
        text = json.dumps(bom, indent=2) + "\n"
    elif fmt == "json":
        text = json.dumps(result.to_findings_json(), indent=2) + "\n"
    elif fmt == "sarif":
        text = json.dumps(result.to_sarif(), indent=2) + "\n"
    else:
        import io

        buf = io.StringIO()
        _print_scan_text(result, buf)
        text = buf.getvalue()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        if fmt == "text" and not args.quiet:
            sys.stderr.write(f"Wrote {args.output}\n")
    else:
        sys.stdout.write(text)
    # exit code
    fail_on = args.fail_on
    if gate and not fail_on:
        fail_on = "high"
    if fail_on:
        threshold = severity_rank(fail_on)
        if any(severity_rank(f.severity) >= threshold for f in result.findings):
            return 1
        if any(d.kind == "error" for d in result.diagnostics):
            return 1
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        bom = json.loads(Path(args.bom).read_text(encoding="utf-8"))
    except Exception as exc:
        sys.stderr.write(f"cannot read {args.bom}: {exc}\n")
        return 2
    report = validate_cbom(bom, schema=not args.no_schema)
    if args.json:
        sys.stdout.write(json.dumps({"ok": report.ok, "schemaChecked": report.schema_checked,
                                     "issues": report.issues}, indent=2) + "\n")
    else:
        if report.ok:
            sys.stdout.write("Valid CycloneDX 1.7 CBOM (schema + invariants)\n")
        else:
            sys.stdout.write(f"INVALID: {len(report.issues)} issue(s)\n")
            for i in report.issues:
                sys.stdout.write(f"  - {i}\n")
    return 0 if report.ok else 3


def _cmd_audit(args: argparse.Namespace) -> int:
    bom = json.loads(Path(args.bom).read_text(encoding="utf-8"))
    findings = run_audit(bom, policy=args.policy)
    if args.report == "json":
        sys.stdout.write(json.dumps(findings, indent=2) + "\n")
    elif args.report == "markdown":
        sys.stdout.write(f"# CBOM audit ({args.policy})\n\n")
        for f in findings:
            sys.stdout.write(f"- **{f['ruleId']}** ({f['severity']}): {f['message']}  \n  Mitigation: {f['mitigation']}\n")
        if not findings:
            sys.stdout.write("No findings.\n")
    else:
        if not findings:
            sys.stdout.write("No audit findings.\n")
        for f in findings:
            sys.stdout.write(f"[{f['severity'].upper():<8}] {f['ruleId']} {f['message']}\n")
            sys.stdout.write(f"           mitigation: {f['mitigation']}\n")
    return 0


def _cmd_compliance(args: argparse.Namespace) -> int:
    bom = json.loads(Path(args.bom).read_text(encoding="utf-8"))
    res = compliance.check(bom, policy=args.policy)
    sys.stdout.write(json.dumps(res, indent=2) + "\n")
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.rules_command == "list":
        rules = list_rules(args.language)
        if args.format == "json":
            sys.stdout.write(json.dumps([r.to_dict() for r in rules], indent=2) + "\n")
        else:
            for r in rules:
                sys.stdout.write(f"{r.id:<48} {r.severity:<8} {r.language or 'any':<10} {r.title}\n")
        return 0
    if args.rules_command == "search":
        rules = search_rules(args.term)
        if args.format == "json":
            sys.stdout.write(json.dumps([r.to_dict() for r in rules], indent=2) + "\n")
        else:
            for r in rules:
                sys.stdout.write(f"{r.id}  {r.title}\n")
        return 0
    # coverage
    rules = list_rules()
    langs: dict[str, int] = {}
    parity = 0
    for r in rules:
        langs[r.language or "any"] = langs.get(r.language or "any", 0) + 1
        if r.parity_refs:
            parity += 1
    data = {"rules": len(rules), "byLanguage": dict(sorted(langs.items())),
            "rulesWithParityRefs": parity}
    if args.format == "json":
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
    else:
        sys.stdout.write(f"Rules: {len(rules)} (with parity refs: {parity})\n")
        for k, v in sorted(langs.items()):
            sys.stdout.write(f"  {k:<12} {v}\n")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    a = json.loads(Path(args.a).read_text(encoding="utf-8"))
    b = json.loads(Path(args.b).read_text(encoding="utf-8"))
    d = diff_cboms(a, b)
    sys.stdout.write(json.dumps(d, indent=2) + "\n")
    return 0


def _cmd_enrich(args: argparse.Namespace) -> int:
    existing = json.loads(Path(args.bom).read_text(encoding="utf-8"))
    merged = enrich_cbom(existing, args.path)
    text = json.dumps(merged, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _cmd_scan(args, gate=False)
        if args.command == "gate":
            return _cmd_scan(args, gate=True)
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "audit":
            return _cmd_audit(args)
        if args.command == "compliance":
            return _cmd_compliance(args)
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "diff":
            return _cmd_diff(args)
        if args.command == "enrich":
            return _cmd_enrich(args)
        if args.command == "version":
            sys.stdout.write(f"pycbom {__version__}\n")
            return 0
        parser.print_help()
        return 2
    except ConfigError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    except ScanError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    except PycbomError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 4
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
