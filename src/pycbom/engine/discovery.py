"""File discovery, ignore rules, scope classification and budgets."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..engine.lang import (
    CONFIG_EXT,
    NAME_LANG,
    detect_config_format,
    detect_language,
    detect_shebang_language,
)
from ..models import ScanConfig

DEFAULT_SKIP_DIRS = {
    ".git", ".svn", ".hg",
    "node_modules", "__pycache__", ".venv", "venv", "vendor",
    ".idea", ".vscode",
    ".next", "dist", "build", "out", ".output", ".nuxt", ".cache",
    "coverage", ".nyc_output", "bin", "target",
    "examples", "example", "samples", "sample", "demo", "demos",
    "mock", "mocks", "fixtures", "testdata", "test-fixtures",
    ".terraform", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".chen",
    "site-packages", ".egg-info", "third_party",
}

CERT_EXTS = {
    ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p7b", ".p7c", ".p7m", ".p7s",
    ".p7a", ".p7r", ".spc", ".p8", ".p10", ".csr", ".p12", ".pfx", ".jks", ".jceks",
    ".truststore", ".keystore", ".bks", ".uber", ".asc", ".gpg", ".pgp", ".jwk",
    ".jwks", ".ca-bundle", ".cert", ".cacert", ".chain", ".fullchain", ".ppk",
    ".kbx", ".cms", ".stl",
}

CERT_NAMES = {
    "cacerts", "jssecacerts", "authorized_keys", "authorized_keys2", "known_hosts",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
    "ca-certificates.crt", "cacert.pem", "ca-bundle.crt",
}

MANIFEST_NAMES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock",
    "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts",
    "description", "renv.lock",
    "gradle/libs.versions.toml", "libs.versions.toml", "cargo.toml", "cargo.lock",
    "gemfile", "gemfile.lock", "composer.json", "composer.lock",
    "packages.config", "directory.packages.props", "vcpkg.json",
    "conanfile.txt", "conanfile.py", "cmakelists.txt", "mix.exs", "pubspec.yaml",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf", ".zip", ".gz", ".tgz",
    ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".ear", ".class", ".pyc", ".pyo", ".so",
    ".dylib", ".dll", ".exe", ".o", ".a", ".obj", ".lib", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".mov", ".avi", ".wasm", ".bin", ".dat", ".db", ".sqlite", ".sqlite3",
    ".parquet", ".arrow", ".pkl", ".pickle", ".npy", ".pt", ".onnx", ".onnx",
}

TEXT_READ_LIMIT_DEFAULT = 8 * 1024 * 1024

DOC_DIR_NAMES = {"docs", "doc", "documentation", "wiki"}


@dataclass
class DiscoveredFile:
    abs_path: Path
    rel_path: str
    kind: str  # source | config | cert | manifest | binary | other
    language: str | None = None
    config_format: str | None = None
    scope: str = "production"
    size: int = 0


def _glob_to_regex(pattern: str) -> re.Pattern:
    """Translate a glob with ** support into an anchored regex."""
    pattern = pattern.replace("\\", "/")
    i = 0
    out = ["^"]
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # ** matches anything including slashes
                i += 2
                if i < n and pattern[i] == "/":
                    i += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                out.append(pattern[i:j + 1])
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def match_pattern(pattern: str, rel_path: str, *, is_dir: bool = False) -> bool:
    """Match an exclude/include glob against a repo-relative path."""
    rel = rel_path.replace("\\", "/").lstrip("./")
    pat = pattern.strip()
    if not pat:
        return False
    if pat.startswith("./"):
        pat = pat[2:]
    # Pattern without '/' matches basename at any depth (cryptoscan semantics).
    if "/" not in pat:
        return fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], pat) or fnmatch.fnmatchcase(rel, pat)
    # trailing /* or /** excludes the directory and everything under it
    if pat.endswith("/**"):
        prefix = pat[:-3]
        return rel == prefix or rel.startswith(prefix + "/")
    if pat.endswith("/*"):
        prefix = pat[:-2]
        return rel.startswith(prefix + "/")
    try:
        return bool(_glob_to_regex(pat).match(rel))
    except re.error:
        return fnmatch.fnmatchcase(rel, pat)


def classify_scope(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    parts = [x.lower() for x in p.split("/")]
    name = parts[-1] if parts else ""
    dirs = parts[:-1]
    if any(d in DOC_DIR_NAMES for d in dirs) or name.endswith((".md", ".markdown", ".rst")):
        return "documentation"
    if any(d in {"vendor", "node_modules", "third_party", "site-packages", ".venv", "venv"} for d in dirs):
        return "vendor"
    if any(d in {"fixtures", "testdata", "test-fixtures", "mock", "mocks"} for d in dirs):
        return "fixture"
    if any(d in {"examples", "example", "samples", "sample", "demo", "demos"} for d in dirs):
        return "example"
    if any(d in {"test", "tests", "__tests__", "spec", "specs", "test-d", "tap"} for d in dirs):
        return "test"
    if (
        name.startswith("test_") or name.endswith(("_test.go", "_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts", "_spec.rb"))
        or ".min." in name or name.endswith((".pb.go", ".g.dart", ".generated.ts"))
    ):
        return "test" if (name.startswith("test_") or "_test." in name or ".test." in name or ".spec." in name or "_spec." in name) else "generated"
    return "production"


def _classify_file(path: Path, rel: str) -> DiscoveredFile:
    name = path.name.lower()
    ext = path.suffix.lower()
    scope = classify_scope(rel)
    kind = "other"
    language = None
    config_format = None

    if ext in CERT_EXTS or name in CERT_NAMES or name.endswith(".sigstore.json"):
        kind = "cert"
    elif name in MANIFEST_NAMES or name.endswith((".csproj", ".fsproj", ".vbproj", ".sln")):
        kind = "manifest"
    else:
        language = detect_language(path)
        if language is None and ext in ("", ".template", ".prf", ".inc", ".bash", ".sh"):
            try:
                with path.open("rb") as fh:
                    head = fh.read(160)
                language = detect_shebang_language(head)
            except OSError:
                language = None
        if language:
            kind = "source"
        else:
            config_format = detect_config_format(path)
            if config_format:
                kind = "config"
            elif ext in BINARY_EXTS:
                # Small DER-encoded containers with generic .bin extensions (CMS/PKCS#7
                # test fixtures) are often certificate bundles; sniff the SEQUENCE tag.
                if ext == ".bin":
                    try:
                        if path.stat().st_size <= 4 * 1024 * 1024:
                            with path.open("rb") as fh:
                                head = fh.read(8)
                            if head[:1] == b"\x30":
                                kind = "cert"
                            else:
                                kind = "binary"
                        else:
                            kind = "binary"
                    except OSError:
                        kind = "binary"
                else:
                    kind = "binary"
            elif ext in (".md", ".markdown", ".rst", ".txt", ".csv", ".tsv", ".log", ".lock"):
                kind = "other"

    return DiscoveredFile(abs_path=path, rel_path=rel, kind=kind, language=language,
                          config_format=config_format, scope=scope)


def discover_files(
    target: str | os.PathLike,
    config: ScanConfig,
) -> tuple[list[DiscoveredFile], list[str]]:
    """Walk ``target`` and return (files, skipped_directory_paths)."""
    root = Path(target)
    files: list[DiscoveredFile] = []
    skipped_dirs: list[str] = []

    if root.is_file():
        rel = root.name
        files.append(_classify_file(root, rel))
        return files, skipped_dirs

    if not root.exists():
        return files, skipped_dirs

    root = root.resolve()
    skip_enabled = not config.include_skipped
    excludes = [p for p in (config.exclude or []) if p]
    includes = [p for p in (config.include or []) if p]

    for dirpath, dirnames, filenames in os.walk(root, followlinks=config.follow_symlinks):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        # Decide which subdirectories to enter
        kept: list[str] = []
        for d in dirnames:
            rel_d = f"{rel_dir}/{d}" if rel_dir else d
            if skip_enabled and d in DEFAULT_SKIP_DIRS:
                skipped_dirs.append(rel_d)
                continue
            if any(match_pattern(p, rel_d, is_dir=True) for p in excludes):
                skipped_dirs.append(rel_d)
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            full = current / fname
            rel = f"{rel_dir}/{fname}" if rel_dir else fname
            try:
                st = full.stat()
            except OSError:
                continue
            if st.st_size > config.max_file_bytes:
                continue
            if any(match_pattern(p, rel) for p in excludes):
                continue
            if includes and not any(match_pattern(p, rel) for p in includes):
                continue
            df = _classify_file(full, rel)
            df.size = st.st_size
            files.append(df)

    files.sort(key=lambda f: f.rel_path)
    return files, skipped_dirs


def read_text_file(path: str | os.PathLike, max_bytes: int = TEXT_READ_LIMIT_DEFAULT) -> str:
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        data = data[:max_bytes]
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", errors="replace")
