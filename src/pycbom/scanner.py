"""Scanner orchestration and public Scanner class."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from typing import Any, Iterable, Iterator

from .cbom.audit import audit as _audit, check_compliance as _check_compliance
from .cbom.builder import build_cbom
from .cbom.diff import diff_cboms
from .cbom.validate import ValidationReport, validate_cbom as _validate_cbom
from .crypto import registry
from .detectors import certs as certs_det
from .detectors import configs as configs_det
from .detectors import manifests as manifests_det
from .detectors import host as host_det
from .detectors import secrets as secrets_det
from .detectors import source as source_det
from .detectors.base import DetectionContext
from .engine.discovery import (
    CERT_EXTS,
    DiscoveredFile,
    discover_files,
    read_text_file,
)
from .engine.lang import detect_language, make_source
from .errors import ConfigError, ScanError
from .models import (
    Dependency,
    Diagnostic,
    Finding,
    ScanConfig,
    ScanMetadata,
    ScanResult,
    ScanStats,
    utc_now_iso,
)
from .version import __version__


def _is_pem_text(data: bytes, ext: str | None) -> bool:
    # Binary DER/ASN.1 containers can contain a literal "-----BEGIN" marker
    # inside an OCTET STRING payload (e.g. PKCS#7 stream fixtures). Treat clear
    # DER/TLV magic as binary before searching for PEM armor anywhere.
    if data[:1] in (b"\x30", b"\x99", b"\x98", b"\x8c", b"\xfe", b"\xce") and len(data) > 1:
        b1 = data[1]
        if b1 & 0x80 or b1 < 0x20:
            return False
    if b"-----BEGIN " in data[:4096] or b"-----BEGIN " in data:
        return True
    if ext == ".json":
        if any(marker in data[:8192] for marker in (b'"verificationMaterial"', b'"kty"', b'"keys"', b'"tls.crt"')):
            return True
    head = data[:200]
    low = head.lower()
    if b"ssh-" in head or b"ecdsa-sha2-" in head or b"known_hosts" in low:
        return True
    if ext in (".asc",):
        return True
    # Extensions that are commonly ASCII/PEM must not force binary DER/container
    # files through the text decoder: check for actual printable text first.
    if ext in (".jwk", ".jwks", ".ppk", ".ca-bundle", ".cert", ".cacert", ".chain", ".fullchain",
               ".csr", ".p10", ".key", ".pub", ".crt", ".cer", ".der", ".pem"):
        if data[:1] in (b"\x30", b"\x99", b"\x98", b"\x8c", b"\xfe", b"\xce"):
            return False
        try:
            sample = data[:4096].decode("utf-8")
        except UnicodeDecodeError:
            return False
        if any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in sample):
            return False
        return True
    return False


def _r_markdown_code(text: str) -> str:
    """Keep only R code chunks in R Markdown/Quarto while preserving offsets."""
    out: list[str] = []
    in_chunk = False
    for line in text.splitlines(keepends=True):
        if not in_chunk and re.match(r"^\s*`{3,}\s*\{\s*r\b", line):
            in_chunk = True
            out.append("".join("\n" if ch == "\n" else ("\r" if ch == "\r" else " ") for ch in line))
            continue
        if in_chunk and re.match(r"^\s*`{3,}\s*$", line):
            in_chunk = False
            out.append("".join("\n" if ch == "\n" else ("\r" if ch == "\r" else " ") for ch in line))
            continue
        if in_chunk:
            out.append(line)
        else:
            out.append("".join("\n" if ch == "\n" else ("\r" if ch == "\r" else " ") for ch in line))
    return "".join(out)


def _extract_language(files: list[DiscoveredFile]) -> list[str]:
    langs = set()
    for f in files:
        if f.language:
            langs.add(f.language)
        elif f.config_format:
            langs.add(f.config_format)
    return sorted(langs)


class Scanner:
    """Reusable scanner object. Thread-safe: config is immutable per scan."""

    def __init__(self, config: ScanConfig | None = None):
        self.config = config or ScanConfig()
        self._custom_detectors: list[Any] = []

    def register_detector(self, detector: Any) -> None:
        self._custom_detectors.append(detector)

    # ------------------------------------------------------------------ public
    def scan_path(self, path: str | os.PathLike) -> ScanResult:
        return self.scan_paths([path])

    def scan_paths(self, paths: Iterable[str | os.PathLike]) -> ScanResult:
        cfg = self.config
        targets = [str(p) for p in paths]
        if not targets:
            raise ConfigError("no scan target given")
        for t in targets:
            if not Path(t).exists():
                raise ScanError(f"target does not exist: {t}")
        ctx = DetectionContext(config=cfg)
        stats = ScanStats()
        started = time.time()
        all_files: list[tuple[DiscoveredFile, str]] = []  # (file, rel used)
        skipped_dirs: list[str] = []
        # For multiple targets, keep relative paths under each target; if only one, use it directly.
        multi = len(targets) > 1
        for target in targets:
            files, skipped = discover_files(target, cfg)
            base = Path(target)
            base_name = base.name if base.is_dir() else ""
            for f in files:
                rel = f.rel_path
                if multi and base.is_dir():
                    rel = f"{base_name}/{rel}" if base_name else rel
                all_files.append((f, rel))
            skipped_dirs.extend(skipped)
        stats.dirs_skipped = sorted(set(skipped_dirs))
        # de-dup files by rel path
        seen: set[str] = set()
        ordered: list[tuple[DiscoveredFile, str]] = []
        for f, rel in sorted(all_files, key=lambda x: x[1]):
            if rel in seen:
                continue
            seen.add(rel)
            ordered.append((f, rel))

        languages: set[str] = set()
        config_files_read = 0
        config_bytes_read = 0
        for df, rel in ordered:
            if cfg.timeout_s is not None and time.time() - started > cfg.timeout_s:
                ctx.diagnostic("timeout", "scan timeout reached; remaining files skipped")
                break
            try:
                if cfg.progress:
                    try:
                        cfg.progress(rel)
                    except Exception:
                        pass
                self._process_file(ctx, df, rel, stats, languages)
            except Exception as exc:  # never let one file fail the scan
                ctx.diagnostic("error", f"{type(exc).__name__}: {exc}", path=rel)

        if cfg.include_host:
            # Choose a rootfs prefix when the target looks like a rootfs, else host root.
            host_root = Path("/")
            for target in targets:
                tp = Path(target)
                if tp.is_dir() and ((tp / "etc").is_dir() or (tp / "var/lib/dpkg").is_dir() or (tp / "proc").is_dir()):
                    host_root = tp
                    break
            try:
                host_det.detect_host(ctx, host_root)
            except Exception as exc:
                ctx.diagnostic("host", f"{type(exc).__name__}: {exc}")
        self._link_certificates(ctx)
        # build dependency list
        dep_keys = sorted(set(ctx.dependencies) | set(ctx.provides))
        deps: list[Dependency] = []
        for k in dep_keys:
            deps.append(Dependency(ref=k, depends_on=sorted(ctx.dependencies.get(k, set())),
                                   provides=sorted(ctx.provides.get(k, set()))))
        findings = sorted(
            ctx.findings,
            key=lambda f: (f.location.sort_key() if f.location else ("", -1, -1, ""), f.rule_id),
        )
        assets = list(ctx.assets.values())
        digest_src = "|".join(f"{rel}:{df.size}" for df, rel in ordered) + "|" + cfg.config_digest()
        scan_digest = hashlib.sha256(digest_src.encode()).hexdigest()
        meta = ScanMetadata(
            target=targets[0] if len(targets) == 1 else ",".join(targets),
            timestamp=utc_now_iso(cfg.now),
            tool="pycbom", version=__version__,
            languages=sorted(languages), scan_digest=scan_digest,
        )
        stats.extra["withheldNarrative"] = ctx.withheld_narrative
        stats.extra["scannedTargets"] = len(targets)
        return ScanResult(
            findings=findings, assets=assets, dependencies=deps,
            diagnostics=sorted(ctx.diagnostics, key=lambda d: (d.path or "", d.line or 0, d.kind, d.message)),
            stats=stats, metadata=meta, config=cfg,
        )

    def scan_files(self, paths: Iterable[str | os.PathLike]) -> ScanResult:
        # Reuse scan_paths only when each path is a file; directories are also accepted.
        return self.scan_paths(paths)

    def scan_text(self, text: str, language: str, path: str = "<memory>") -> ScanResult:
        cfg = self.config
        ctx = DetectionContext(config=cfg)
        stats = ScanStats()
        src = make_source(path, text, language)
        try:
            if language in (m.get("language") for m in []) or True:
                source_det.detect_source(ctx, src)
            if cfg.include_secrets:
                secrets_det.detect_secrets(ctx, path, text, scope="production")
            if cfg.include_certificates and ("-----BEGIN " in text or cfg.include_keys):
                certs_det.detect_certs(ctx, path, text, b"", ext=Path(path).suffix.lower() or None)
        except Exception as exc:
            ctx.diagnostic("error", f"{type(exc).__name__}: {exc}", path=path)
        stats.files_scanned = 1
        stats.bytes_scanned = len(text.encode("utf-8", errors="ignore"))
        stats.lines_scanned = text.count("\n") + 1
        self._link_certificates(ctx)
        deps = [Dependency(ref=k, depends_on=sorted(ctx.dependencies.get(k, set())),
                           provides=sorted(ctx.provides.get(k, set())))
                for k in sorted(set(ctx.dependencies) | set(ctx.provides))]
        meta = ScanMetadata(target=path, timestamp=utc_now_iso(cfg.now), tool="pycbom",
                            version=__version__, languages=[language],
                            scan_digest=hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest())
        return ScanResult(findings=sorted(ctx.findings, key=lambda f: (f.location.sort_key() if f.location else ("", -1, -1, ""), f.rule_id)),
                          assets=list(ctx.assets.values()), dependencies=deps,
                          diagnostics=list(ctx.diagnostics), stats=stats, metadata=meta, config=cfg)

    def scan_bytes(self, data: bytes, language: str | None = None, path: str = "<memory>") -> ScanResult:
        text = data.decode("utf-8", errors="replace")
        return self.scan_text(text, language or "unknown", path)

    def scan_iter(self, paths: Iterable[str | os.PathLike]) -> Iterator[Finding]:
        result = self.scan_paths(paths)
        yield from result.findings

    def scan_git(self, url: str, **kwargs) -> ScanResult:
        try:
            from dulwich import porcelain  # type: ignore
        except Exception as exc:
            raise ScanError("scan_git requires the optional 'git' extra (dulwich)") from exc
        import tempfile

        with tempfile.TemporaryDirectory(prefix="pycbom-git-") as tmp:
            porcelain.clone(url, tmp, depth=1)
            return self.scan_path(tmp)

    # ------------------------------------------------------------------ internals
    def _process_file(self, ctx: DetectionContext, df: DiscoveredFile, rel: str,
                      stats: ScanStats, languages: set[str]) -> None:
        cfg = ctx.config
        ext = Path(df.abs_path).suffix.lower()
        if df.kind == "binary":
            stats.files_skipped += 1
            return
        data = b""
        try:
            data = df.abs_path.read_bytes()[: cfg.max_file_bytes]
        except OSError:
            stats.files_skipped += 1
            return

        if df.kind == "source":
            text = read_text_file(df.abs_path, cfg.max_file_bytes)
            if (df.language or "").lower() == "r" and ext in (".rmd", ".qmd"):
                text = _r_markdown_code(text)
            stats.files_scanned += 1
            stats.bytes_scanned += len(data)
            stats.lines_scanned += text.count("\n") + 1
            languages.add(df.language or "unknown")
            src = make_source(rel, text, df.language or "unknown")
            source_det.detect_source(ctx, src)
            for det in self._custom_detectors:
                try:
                    det(ctx, src)
                except Exception:
                    pass
            if cfg.include_secrets:
                secrets_det.detect_secrets(ctx, rel, text, scope=df.scope)
            if (cfg.include_certificates or cfg.include_keys) and ("-----BEGIN " in text or (text.lstrip().startswith("{") and ("-----BEGIN" in text))):
                certs_det.detect_certs(ctx, rel, text, b"", ext=ext, allow_unreadable=False)
            if cfg.include_certificates or cfg.include_keys:
                certs_det.detect_source_pem(ctx, rel, src, ext=ext)
            # embedded base64 TLS material in source is rare; only PEM strings handled above
            if cfg.progress is None:
                pass
            return

        if df.kind == "config":
            if not cfg.include_config:
                stats.files_skipped += 1
                return
            text = read_text_file(df.abs_path, cfg.max_file_bytes)
            stats.files_scanned += 1
            stats.bytes_scanned += len(data)
            stats.lines_scanned += text.count("\n") + 1
            languages.add(df.config_format or "config")
            configs_det.detect_config(ctx, rel, df.config_format or "conf", text)
            if cfg.include_secrets:
                secrets_det.detect_secrets(ctx, rel, text, scope=df.scope)
            if (cfg.include_certificates or cfg.include_keys) and ("-----BEGIN " in text or "tls.crt" in text or "-----BEGIN" in text):
                certs_det.detect_certs(ctx, rel, text, b"", ext=ext, allow_unreadable=False)
            return

        if df.kind == "manifest":
            text = read_text_file(df.abs_path, cfg.max_file_bytes)
            _mname = Path(rel).name.lower()
            _mlang = detect_language(rel) if (_mname.endswith((".gradle", ".gradle.kts")) or _mname in ("build.gradle", "build.gradle.kts")) else None
            if _mlang not in ("groovy", "kotlin"):
                _mlang = None
            if not cfg.include_dependencies and _mlang is None:
                stats.files_skipped += 1
                return
            stats.files_scanned += 1
            stats.bytes_scanned += len(data)
            stats.lines_scanned += text.count("\n") + 1
            if _mlang:
                # Gradle build scripts are both dependency manifests and Groovy/Kotlin DSL source.
                languages.add(_mlang)
                src = make_source(rel, text, _mlang)
                source_det.detect_source(ctx, src)
                for det in self._custom_detectors:
                    try:
                        det(ctx, src)
                    except Exception:
                        pass
            if cfg.include_dependencies:
                languages.add("manifest")
                manifests_det.detect_manifest(ctx, rel, text)
            if cfg.include_secrets:
                secrets_det.detect_secrets(ctx, rel, text, scope=df.scope)
            return

        if df.kind == "cert":
            if not (cfg.include_certificates or cfg.include_keys):
                stats.files_skipped += 1
                return
            stats.files_scanned += 1
            stats.bytes_scanned += len(data)
            is_text = _is_pem_text(data, ext)
            text = None
            if is_text:
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = data.decode("latin-1", errors="replace")
                stats.lines_scanned += text.count("\n") + 1
                languages.add("certificate")
            certs_det.detect_certs(ctx, rel, text, data, ext=ext)
            if cfg.include_secrets and text:
                secrets_det.detect_secrets(ctx, rel, text, scope=df.scope)
            return

        # kind other: scan as text for embedded certs if PEM present, and secrets for production scope small text files
        if df.kind == "other" and df.size <= cfg.max_file_bytes:
            try:
                head = data[:2048]
                if b"\x00" in head:
                    stats.files_skipped += 1
                    return
                text = read_text_file(df.abs_path, cfg.max_file_bytes)
            except Exception:
                stats.files_skipped += 1
                return
            if "-----BEGIN " in text:
                stats.files_scanned += 1
                stats.bytes_scanned += len(data)
                certs_det.detect_certs(ctx, rel, text, b"", ext=ext, allow_unreadable=False)
            elif cfg.include_secrets and df.scope not in ("documentation",):
                # scan docs/config-like text for secret assignments/KMS only when it looks like a config/env file
                name = Path(rel).name.lower()
                if name.endswith((".env", ".ini", ".cfg", ".conf", ".properties")) or name.startswith(".env"):
                    stats.files_scanned += 1
                    stats.bytes_scanned += len(data)
                    secrets_det.detect_secrets(ctx, rel, text, scope=df.scope)
            return
        stats.files_skipped += 1

    def _link_certificates(self, ctx: DetectionContext) -> None:
        certs = [(k, a) for k, a in ctx.assets.items() if a.kind == "certificate" and a.profile.get("readable", True)]
        by_subject: dict[str, list[str]] = {}
        by_ski: dict[str, list[str]] = {}
        for k, a in certs:
            subj = (a.profile.get("subjectName") or "").strip()
            if subj and not a.profile.get("selfIssued"):
                by_subject.setdefault(subj, []).append(k)
            ski = (a.profile.get("subjectKeyId") or "").replace(":", "").lower()
            if ski:
                by_ski.setdefault(ski, []).append(k)
        for k, a in certs:
            if a.profile.get("selfIssued"):
                continue
            issuer = (a.profile.get("issuerName") or "").strip()
            aki = (a.profile.get("authorityKeyId") or "").replace(":", "").lower()
            targets: list[str] = []
            if aki and aki in by_ski:
                targets.extend(by_ski[aki])
            if not targets and issuer and issuer in by_subject:
                targets.extend(by_subject[issuer])
            for t in targets:
                if t != k:
                    ctx.dependencies.setdefault(k, set()).add(t)
                    ctx._merge_props(a, {"pycbom:issuerLinkVerified": "false"})
                    ctx._merge_props(ctx.assets[t], {"pycbom:issuerLinkVerified": "false"})


def scan_to_cbom(target: str | os.PathLike | Iterable[str | os.PathLike], **config_kwargs) -> dict[str, Any]:
    cfg = _config_from_kwargs(config_kwargs)
    scanner = Scanner(cfg)
    if isinstance(target, (str, os.PathLike)):
        result = scanner.scan_path(target)
    else:
        result = scanner.scan_paths(target)
    return result.to_cbom()


def scan_to_json(target: str | os.PathLike, **config_kwargs) -> str:
    cfg = _config_from_kwargs(config_kwargs)
    scanner = Scanner(cfg)
    return scanner.scan_path(target).to_json()


def _config_from_kwargs(kwargs: dict[str, Any]) -> ScanConfig:
    valid = {f for f in ScanConfig.__dataclass_fields__}
    bad = set(kwargs) - valid
    if bad:
        raise ConfigError(f"unknown ScanConfig option(s): {', '.join(sorted(bad))}")
    return ScanConfig(**kwargs)


def enrich_cbom(existing_bom: dict[str, Any], target: str | os.PathLike, config: ScanConfig | None = None) -> dict[str, Any]:
    """Add pycbom findings/components to an existing CBOM (1.6/1.7 input)."""
    if not isinstance(existing_bom, dict) or existing_bom.get("bomFormat") != "CycloneDX":
        raise ConfigError("existing_bom is not a CycloneDX BOM object")
    cfg = config or ScanConfig()
    result = Scanner(cfg).scan_path(target)
    new_bom = result.to_cbom()
    merged = dict(existing_bom)
    merged["specVersion"] = "1.7"
    comps = list(existing_bom.get("components") or [])
    seen_refs = {c.get("bom-ref") for c in comps if isinstance(c, dict)}
    seen_names = {}
    for c in comps:
        if isinstance(c, dict):
            key = (c.get("type"), c.get("name"), (c.get("cryptoProperties") or {}).get("oid"))
            seen_names[key] = c
    added = 0
    for c in new_bom.get("components", []):
        if c.get("bom-ref") in seen_refs:
            continue
        key = (c.get("type"), c.get("name"), (c.get("cryptoProperties") or {}).get("oid"))
        if key in seen_names:
            continue
        comps.append(c)
        seen_refs.add(c.get("bom-ref"))
        seen_names[key] = c
        added += 1
    merged["components"] = comps
    # merge dependencies
    dep_by_ref: dict[str, dict] = {d["ref"]: dict(d) for d in existing_bom.get("dependencies") or [] if isinstance(d, dict) and d.get("ref")}
    for d in new_bom.get("dependencies", []):
        ref = d.get("ref")
        if not ref:
            continue
        if ref not in dep_by_ref:
            dep_by_ref[ref] = dict(d)
        else:
            cur = dep_by_ref[ref]
            for k in ("dependsOn", "provides"):
                if d.get(k):
                    cur[k] = sorted(set(cur.get(k, [])) | set(d[k]))
    merged["dependencies"] = list(dep_by_ref.values())
    # metadata tools merge
    meta = dict(merged.get("metadata") or {})
    meta["timestamp"] = utc_now_iso(cfg.now)
    tools = meta.get("tools")
    if isinstance(tools, dict):
        tcomps = list(tools.get("components") or [])
    else:
        tcomps = []
        tools = {"components": tcomps}
    if not any(isinstance(t, dict) and t.get("name") == "pycbom" for t in tcomps):
        tcomps.append(new_bom["metadata"]["tools"]["components"][0])
    meta["tools"] = tools
    merged["metadata"] = meta
    merged["version"] = int(existing_bom.get("version") or 1) + (1 if added else 0)
    if not merged.get("serialNumber"):
        merged["serialNumber"] = new_bom["serialNumber"]
    return merged


def validate_cbom(bom: dict[str, Any], *, schema: bool = True, invariants: bool = True) -> ValidationReport:
    return _validate_cbom(bom, schema=schema, invariants=invariants)


def diff_cboms_api(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    return diff_cboms(a, b)


def audit(cbom_or_result: Any, *, policy: str = "nist-ir-8547", rules: list[str] | None = None) -> list[dict[str, Any]]:
    return _audit(cbom_or_result, policy=policy, rules=rules)


def compliance_check(bom_or_result: Any, policy: str = "quantum_safe") -> dict[str, Any]:
    return _check_compliance(bom_or_result, policy=policy)
