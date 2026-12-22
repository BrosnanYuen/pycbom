"""Pure-Python source lexing helpers: comment/string masking and tokens.

The scanner never needs a full parser to identify crypto API calls.  It needs
to know where code is and where comments/strings are.  This module produces a
``SourceText`` with:

* ``masked`` — the source with comments removed and string literal contents
  replaced by spaces (same length and newline positions as the original), so
  regular expressions over identifiers/call chains cannot match text in
  comments or strings;
* ``literals`` — the string literal spans and their decoded values, used to
  read algorithm names passed as arguments (``Cipher.getInstance("AES")``);
* line/column helpers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


LANG_BY_EXT: dict[str, str] = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".py": "python", ".pyw": "python", ".pyi": "python", ".pyx": "python",
    ".java": "java",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".ipp": "cpp", ".tpp": "cpp",
    ".php": "php", ".phtml": "php", ".inc": "php",
    ".r": "r", ".rscript": "r", ".rmd": "r", ".qmd": "r",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".bats": "shell", ".tcl": "tcl",
    ".kt": "kotlin", ".kts": "kotlin",
    ".groovy": "groovy", ".gvy": "groovy", ".gy": "groovy", ".gsh": "groovy", ".gradle": "groovy",
    ".scala": "scala", ".rb": "ruby", ".swift": "swift",
}

NAME_LANG: dict[str, str] = {
    "dockerfile": "shell", "containerfile": "shell", "makefile": "shell",
    "gnumakefile": "shell", "gemfile": "ruby", "rakefile": "ruby",
    "jenkinsfile": "groovy",
}

CONFIG_EXT: dict[str, str] = {
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".toml": "toml",
    ".properties": "properties", ".env": "env", ".ini": "ini", ".cfg": "ini",
    ".conf": "conf", ".cnf": "conf", ".tf": "terraform", ".tfvars": "terraform",
    ".ovpn": "openvpn",
}

REQUIRED_LANGUAGES = [
    "javascript", "typescript", "python", "java", "kotlin", "groovy", "r",
    "csharp", "go", "rust", "c", "cpp", "php", "shell",
]


def detect_language(path: str | Path) -> str | None:
    p = Path(path)
    name = p.name.lower()
    if name in NAME_LANG:
        return NAME_LANG[name]
    ext = p.suffix.lower()
    return LANG_BY_EXT.get(ext)


def detect_shebang_language(head: bytes) -> str | None:
    """Detect an interpreter language from a leading shebang line."""
    if not head.startswith(b"#!"):
        return None
    try:
        line = head.split(b"\n", 1)[0][:160].decode("utf-8", errors="ignore").lower()
    except Exception:
        return None
    if re.search(r"(?:^|[\s/])(?:ba|da|k|z|fi|a)?sh(?:\s|$)", line):
        return "shell"
    if re.search(r"(?:^|[\s/])python[0-9.]*(?:\s|$)", line):
        return "python"
    if re.search(r"(?:^|[\s/])node(?:\s|$)", line):
        return "javascript"
    if re.search(r"(?:^|[\s/])ruby(?:\s|$)", line):
        return "ruby"
    if re.search(r"(?:^|[\s/])php(?:\s|$)", line):
        return "php"
    return None


def detect_config_format(path: str | Path) -> str | None:
    p = Path(path)
    name = p.name.lower()
    ext = p.suffix.lower()
    if name in ("nginx.conf",) or "nginx" in str(p).lower():
        return "nginx"
    if name in ("httpd.conf", "apache2.conf", ".htaccess") or "apache" in str(p).lower() or "httpd" in str(p).lower():
        return "apache"
    if name in ("openssl.cnf", "openssl.conf") or name.endswith(".cnf") and "openssl" in name:
        return "openssl_cnf"
    if name == "java.security":
        return "java_security"
    if name in ("sshd_config", "ssh_config") or name.endswith("sshd_config"):
        return "ssh"
    if name in ("haproxy.cfg", "haproxy.conf"):
        return "haproxy"
    if name in ("ipsec.conf", "swanctl.conf"):
        return "ipsec"
    if ext == ".ovpn":
        return "openvpn"
    if ("wireguard" in str(p).lower() or name.startswith("wg")) and ext == ".conf":
        return "wireguard"
    if name in ("postgresql.conf", "pg_hba.conf"):
        return "postgres"
    if name in ("my.cnf", "mysql.cnf", "mariadb.cnf") or (ext == ".cnf" and "mysql" in name):
        return "mysql"
    if name == "redis.conf":
        return "redis"
    if name in ("mongod.conf", "mongodb.conf"):
        return "mongodb"
    if name == "elasticsearch.yml":
        return "elasticsearch"
    if name in ("application.properties", "application.yml", "application.yaml", "values.yaml") or name.startswith(".env"):
        return "transport"
    if ext == ".tf":
        return "terraform"
    if ext in (".yaml", ".yml"):
        return "yaml"
    if ext in (".conf", ".cfg"):
        return "conf"
    return None


@dataclass
class Literal:
    start: int
    end: int
    value: str
    quote: str = '"'
    line: int = 1
    column: int = 1


@dataclass
class SourceText:
    path: str
    language: str
    text: str
    lines: list[str] = field(default_factory=list)
    line_starts: list[int] = field(default_factory=list)
    masked: str = ""
    literals: list[Literal] = field(default_factory=list)

    def line_col(self, pos: int) -> tuple[int, int]:
        import bisect

        if not self.line_starts:
            return 1, 1
        idx = bisect.bisect_right(self.line_starts, pos) - 1
        idx = max(0, min(idx, len(self.line_starts) - 1))
        return idx + 1, pos - self.line_starts[idx] + 1

    def literal_near(self, pos: int, *, max_gap: int = 240, after_only: bool = True) -> Literal | None:
        best = None
        for lit in self.literals:
            if after_only and lit.start < pos:
                continue
            if not after_only and lit.end < pos:
                continue
            if lit.start - pos > max_gap:
                break
            best = lit
            break
        return best

    def literals_between(self, start: int, end: int) -> list[Literal]:
        return [lit for lit in self.literals if lit.start >= start and lit.end <= end]

    def snippet(self, pos: int, length: int = 80) -> str:
        line, _ = self.line_col(pos)
        if 1 <= line <= len(self.lines):
            s = self.lines[line - 1].strip()
            return s[:length]
        return ""


# ---------------------------------------------------------------------------
# Masking lexers
# ---------------------------------------------------------------------------

def _blank(chars: list[str], start: int, end: int) -> None:
    for i in range(start, min(end, len(chars))):
        if chars[i] != "\n":
            chars[i] = " "


def _scan_quoted(text: str, i: int, quote: str, *, allow_newlines: bool = False,
                 doubled_quote_escape: bool = False) -> tuple[int, str]:
    """Scan a quoted literal from opening quote at i. Returns (end, raw_value)."""
    n = len(text)
    j = i + 1
    out: list[str] = []
    while j < n:
        ch = text[j]
        if doubled_quote_escape and ch == quote and j + 1 < n and text[j + 1] == quote:
            out.append(quote)
            j += 2
            continue
        if ch == "\\" and not doubled_quote_escape and j + 1 < n:
            nxt = text[j + 1]
            escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "0": "\0"}
            out.append(escapes.get(nxt, nxt))
            j += 2
            continue
        if ch == quote:
            return j + 1, "".join(out)
        if ch == "\n" and not allow_newlines:
            # unterminated single-line literal; stop before newline
            return j, "".join(out)
        out.append(ch)
        j += 1
    return n, "".join(out)


def mask_source(text: str, language: str) -> tuple[str, list[Literal]]:
    """Return (masked_text, literals) for ``language``."""
    lang = (language or "").lower()
    chars = list(text)
    literals: list[Literal] = []
    n = len(text)
    i = 0

    # line starts for literal line/col bookkeeping
    line_starts = [0]
    for m in re.finditer("\n", text):
        line_starts.append(m.end())

    def add_literal(start: int, end: int, value: str, quote: str) -> None:
        import bisect

        li = bisect.bisect_right(line_starts, start) - 1
        li = max(0, li)
        literals.append(Literal(start, end, value, quote, li + 1, start - line_starts[li] + 1))

    line_comment_double_slash = lang in {
        "javascript", "typescript", "java", "csharp", "go", "rust", "c", "cpp", "php", "kotlin", "groovy", "scala", "swift",
    }
    block_comments = lang in {
        "javascript", "typescript", "java", "csharp", "go", "rust", "c", "cpp", "php", "kotlin", "groovy", "scala", "swift",
    }
    hash_comments = lang in {"python", "shell", "php", "ruby", "r"}
    nested_block = lang == "rust"
    triple_quotes = lang in {"python", "kotlin", "groovy"}
    backtick_string = lang in {"javascript", "typescript", "go"}
    verbatim_csharp = lang == "csharp"
    rust_raw = lang == "rust"
    cpp_raw = lang == "cpp" or lang == "c"
    shell = lang == "shell"
    php = lang == "php"
    python_bytes_prefix = lang == "python"

    while i < n:
        ch = text[i]

        # Comments ---------------------------------------------------------
        if line_comment_double_slash and ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j == -1:
                j = n
            _blank(chars, i, j)
            i = j
            continue
        if block_comments and ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if nested_block and text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            _blank(chars, i, j)
            i = j
            continue
        if hash_comments and ch == "#":
            if lang == "php" and i > 0 and text[i - 1] == "<":
                pass  # <?php
            else:
                # Shell: `#` starts a comment at start of line or after whitespace.
                if lang != "shell" or i == 0 or text[i - 1] in " \t\n;|&()":
                    j = text.find("\n", i)
                    if j == -1:
                        j = n
                    _blank(chars, i, j)
                    i = j
                    continue

        # Heredoc for shell and PHP ---------------------------------------
        if (shell or php) and text.startswith("<<", i):
            m = re.match(r"<<-?[ \t]*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", text[i:])
            if m:
                delim = m.group(1)
                hdr_end = i + m.end()
                nl = text.find("\n", hdr_end)
                if nl != -1:
                    end_marker = re.compile(r"^\s*" + re.escape(delim) + r"\s*$", re.M)
                    em = end_marker.search(text, nl + 1)
                    body_end = em.start() if em else n
                    add_literal(hdr_end, body_end, text[nl + 1:body_end], "<<")
                    # Mask heredoc body but keep newlines.
                    _blank(chars, nl + 1, body_end)
                    i = em.end() if em else n
                    continue

        # Triple-quoted Python strings ------------------------------------
        if triple_quotes and ch in "'\"" and text.startswith(ch * 3, i):
            # prefix letters (r/b/f/u) are left as code; the literal starts here
            q = ch * 3
            raw = False
            k = i - 1
            prefix = ""
            while k >= 0 and text[k].isalpha():
                prefix = text[k] + prefix
                k -= 1
            raw = "r" in prefix.lower()
            j = i + 3
            out: list[str] = []
            while j < n:
                if not raw and text[j] == "\\" and j + 1 < n:
                    out.append(text[j + 1])
                    j += 2
                    continue
                if text.startswith(q, j):
                    j += 3
                    break
                out.append(text[j])
                j += 1
            add_literal(i, min(j, n), "".join(out), q)
            _blank(chars, i + 1, min(j, n) - (3 if text[j - 3:j] == q else 0))
            i = j
            continue

        # Rust raw strings: r"...", r#"..."#, br#"..."#
        if rust_raw and ch == "r":
            m = re.match(r"b?r(#*)\"", text[i:])
            if m:
                hashes = m.group(1)
                start = i + m.end()
                closing = '"' + hashes
                j = text.find(closing, start)
                if j == -1:
                    j = n
                add_literal(i, min(j + len(closing), n), text[start:j], "r")
                _blank(chars, start, j)
                i = j + len(closing)
                continue

        # C++ raw strings: R"delim(...)delim"
        if cpp_raw and ch == "R" and i + 1 < n and text[i + 1] == '"':
            paren = text.find("(", i + 2)
            if paren != -1 and paren - i <= 24:
                delim = text[i + 2:paren]
                closing = ")" + delim + '"'
                j = text.find(closing, paren + 1)
                if j == -1:
                    j = n
                add_literal(i, min(j + len(closing), n), text[paren + 1:j], "R")
                _blank(chars, paren + 1, j)
                i = j + len(closing)
                continue

        # C# verbatim / raw strings ---------------------------------------
        if verbatim_csharp and ch in "@$" and i + 1 < n and text[i + 1] in '@$"' or (
            verbatim_csharp and ch == "@" and i + 1 < n and text[i + 1] == '"'
        ):
            prefix = ""
            j = i
            while j < n and text[j] in "@$":
                prefix += text[j]
                j += 1
            if j < n and text[j] == '"':
                if text.startswith('"""', j):
                    q = '"""'
                    end = text.find(q, j + 3)
                    end = n if end == -1 else end + 3
                    add_literal(i, end, text[j + 3:end - 3], q)
                    _blank(chars, j + 3, end - 3)
                    i = end
                    continue
                if "@" in prefix:
                    end, val = _scan_quoted(text, j, '"', allow_newlines=True, doubled_quote_escape=True)
                else:
                    end, val = _scan_quoted(text, j, '"', allow_newlines=False)
                add_literal(i, end, val, '"')
                _blank(chars, j + 1, end - 1)
                i = end
                continue

        # Shell single/double quotes --------------------------------------
        if shell and ch in "'\"":
            end, val = _scan_quoted(text, i, ch, allow_newlines=True, doubled_quote_escape=False)
            add_literal(i, end, val, ch)
            _blank(chars, i + 1, end - 1)
            i = end
            continue

        # PHP variables with quotes (general quote handling below suffices)

        # General quoted strings ------------------------------------------
        if ch in "'\"":
            # Python string prefixes are code; literal starts at quote
            allow_nl = triple_quotes or shell or verbatim_csharp
            end, val = _scan_quoted(text, i, ch, allow_newlines=allow_nl)
            add_literal(i, end, val, ch)
            _blank(chars, i + 1, end - 1)
            i = end
            continue

        # JS/TS template literal ------------------------------------------
        if lang in {"javascript", "typescript"} and ch == "`":
            end, val = _scan_quoted(text, i, "`", allow_newlines=True)
            add_literal(i, end, val, "`")
            _blank(chars, i + 1, end - 1)
            i = end
            continue

        # Go raw backtick string ------------------------------------------
        if lang == "go" and ch == "`":
            end, val = _scan_quoted(text, i, "`", allow_newlines=True)
            add_literal(i, end, val, "`")
            _blank(chars, i + 1, end - 1)
            i = end
            continue

        i += 1

    return "".join(chars), literals


def make_source(path: str, text: str, language: str) -> SourceText:
    line_starts = [0]
    for m in re.finditer("\n", text):
        line_starts.append(m.end())
    lines = text.splitlines()
    masked, literals = mask_source(text, language)
    return SourceText(
        path=path, language=language, text=text, lines=lines,
        line_starts=line_starts, masked=masked, literals=literals,
    )


# ---------------------------------------------------------------------------
# Evidence classification (operational vs narrative)
# ---------------------------------------------------------------------------

_LOG_CALL_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_])(?:\w*\.)*(?:log|logger|logging|logrus|slog|zap|console|fmt|print|println|printf|puts|echo|warn|panic|errorf?|sprintf?|t\.logf?|t\.errorf?)\s*\(?[^;]*$"
)


def is_url_or_path_literal(value: str) -> bool:
    v = value.strip()
    if re.match(r"^[a-z][a-z0-9+.-]*://", v):
        return True
    if re.search(r"\.(md|markdown|txt|crt|pem|cer|der|key|pub|p12|pfx|jks|cert|html?|rst|json|ya?ml)(?:$|[?#])", v, re.I):
        return True
    if "/" in v and " " not in v and re.match(r"^[\w./-]+$", v) and "." in v.split("/")[-1]:
        return True
    return False


def is_log_call_prefix(prefix: str) -> bool:
    return bool(_LOG_CALL_RE.search(prefix))


def is_comment_position(src: SourceText, pos: int) -> bool:
    """True when the original text at pos was inside a comment (masked is space)."""
    if pos < 0 or pos >= len(src.masked):
        return False
    return src.text[pos] != src.masked[pos] and src.text[pos] not in "\r\n" and src.text[pos].isspace() is False


def classify_evidence(src: SourceText, pos: int, *, in_literal: bool = False, literal: Literal | None = None) -> tuple[str, str]:
    """Return (evidence_kind, narrative_flag).

    ``narrative_flag`` is True for text-only mentions (comment, log message,
    URL/path literal).  Crypto API call sites are operational by
    construction when the caller invokes this with in_literal=False.
    """
    if not in_literal:
        if is_comment_position(src, pos):
            return "comment", True
        return "call", False
    lit = literal
    if lit is not None:
        line, col = src.line_col(lit.start)
        line_text = src.lines[line - 1] if 0 <= line - 1 < len(src.lines) else src.text
        prefix = line_text[: max(0, col - 1)]
        if is_log_call_prefix(prefix):
            return "log-message", True
        if is_url_or_path_literal(lit.value):
            return "url-or-path", True
    return "factory-argument", False
