"""Shell script / command line detector (openssl, ssh, gpg, keytool, curl...)."""

from __future__ import annotations

import os
import re
import shlex
from typing import Any

from ..crypto import registry
from ..crypto.tls import parse_group_list, parse_openssl_cipher_list, parse_ssh_algorithms, has_weak_token
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import add_algo

_LANG = "shell"

_RULES = [
    ("py.shell.openssl", "OpenSSL command line", "Cryptography", "info", ["cryptoscan:LIB-OPENSSL-001"]),
    ("py.shell.openssl.tls", "OpenSSL s_client/s_server weak TLS", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.shell.ssh-keygen", "ssh-keygen command", "Asymmetric Encryption", "info", []),
    ("py.shell.ssh", "ssh/scp client options", "Protocol", "info", []),
    ("py.shell.ssh.verify_bypass", "SSH host key verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.shell.gpg", "GnuPG command", "Cryptography", "info", []),
    ("py.shell.keytool", "Java keytool command", "Cryptography", "info", []),
    ("py.shell.curl", "curl/wget TLS options", "Protocol", "info", ["cryptoscan:TLS-002"]),
    ("py.shell.curl.verify_bypass", "curl/wget TLS verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.shell.digest", "shell digest utility", "Hash Function", "info", ["cryptoscan:SHA1-001", "cryptoscan:MD5-001"]),
    ("py.shell.htpasswd", "htpasswd password hashing", "Key Derivation Function", "info", []),
    ("py.shell.cryptsetup", "cryptsetup LUKS command", "Symmetric Encryption", "info", []),
    ("py.shell.certbot", "certbot/ACME command", "Asymmetric Encryption", "info", ["cryptoscan:CERT-ACME-001"]),
    ("py.shell.kms", "Cloud KMS CLI usage", "Cryptography", "info", ["cryptoscan:SECRET-KMS-001"]),
    ("py.shell.age", "age encryption CLI", "Asymmetric Encryption", "info", []),
    ("py.shell.env.verify_bypass", "Environment variable disables TLS verification", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.shell.algorithm", "Shell algorithm configuration", "Cryptography", "info", []),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=_LANG, category=_cat, severity=_sev, parity_refs=_parity, tags=("shell",))

_WRAPPERS = {"sudo", "doas", "env", "command", "time", "exec", "nohup", "nice", "timeout", "xargs"}
_SHELL_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "done", "fi", "!", "{", "}", "builtin", "time"}

_VAR_DEFAULT_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=]([^{}]*)\}")
_VAR_BARE_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def _expand_shell_params(text: str) -> str:
    """Resolve ${VAR:-default} / ${VAR-default} and ${VAR:=default} to defaults."""
    prev = None
    cur = text
    while prev != cur:
        prev = cur
        cur = _VAR_DEFAULT_RE.sub(lambda m: m.group(1), cur)
    return cur


def _extract_substitutions(line: str) -> tuple[str, list[tuple[int, str]]]:
    """Extract $(...) and `...` command substitution bodies, blanking them in the outer line."""
    chars = list(line)
    subs: list[tuple[int, str]] = []
    i = 0
    n = len(line)
    quote: str | None = None
    while i < n:
        ch = line[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote is None and ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if quote == '"' and ch == '"':
            quote = None
            i += 1
            continue
        if ch == "$" and i + 1 < n and line[i + 1] == "(":
            depth = 1
            j = i + 2
            q: str | None = None
            while j < n and depth > 0:
                cj = line[j]
                if q:
                    if cj == "\\":
                        j += 2
                        continue
                    if cj == q:
                        q = None
                else:
                    if cj in ("'", '"'):
                        q = cj
                    elif cj == "(":
                        depth += 1
                    elif cj == ")":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            if depth == 0:
                inner = line[i + 2:j]
                subs.append((i, inner))
                for k in range(i, j + 1):
                    if chars[k] != "\n":
                        chars[k] = " "
                i = j + 1
                continue
        if ch == "`":
            j = i + 1
            while j < n and line[j] != "`":
                if line[j] == "\\":
                    j += 1
                j += 1
            if j < n:
                inner = line[i + 1:j]
                subs.append((i, inner))
                for k in range(i, j + 1):
                    if chars[k] != "\n":
                        chars[k] = " "
                i = j + 1
                continue
        i += 1
    return "".join(chars), subs


def _strip_shell_comment(line: str) -> str:
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i]
        i += 1
    return line


def _detect_shell_assignments(ctx, src, pos: int, line: str) -> None:
    """Detect algorithm values assigned to variables or used as shell case patterns."""
    raw = _strip_shell_comment(line).strip()
    if not raw:
        return
    if re.match(r"^(?:@test\b|assert_\w+\b|stub\b|(?:[A-Za-z0-9_]*_)?(?:echo|err|info|debug|notice|warn|usage)\b|"
                r"echo|printf|log|logger|return|exit|unstub)\b", raw):
        return
    # Remove digest literals/URLs/echo-message arguments before extracting tokens;
    # these are not algorithm-selection syntax (e.g. FROM image@sha256:...).
    scan_raw = re.sub(r"@?(?:sha256|sha384|sha512|md5):(?=[0-9a-fA-F$(])[0-9a-fA-F$()]*", " ", raw)
    scan_raw = re.sub(r"@?(?:sha256|sha512|md5):[0-9a-fA-F]{16,}", " ", scan_raw)
    scan_raw = re.sub(r"@(?:sha256|sha384|sha512):[^\s'\"]*", " ", scan_raw)
    # Regex/pattern fragments such as 'sha256:[0-9a-f]{64}' are not digest use.
    scan_raw = re.sub(r"\b(?:sha256|sha384|sha512|md5):(?=[\[\]{}*?+\\])", " ", scan_raw)
    scan_raw = re.sub(r"(?:https?|ftp|git|ssh)://[^\s'\"]+", " ", scan_raw)
    scan_raw = re.sub(
        r"\b(?:nvm_echo|nvm_err|nvm_echo_no_colour|_err|_info|_debug|_notice|_warn|_usage|echo|printf)\b[^\n;|&]*",
        " ", scan_raw,
    )
    values: list[str] = []
    # VAR=value (including export/local/readonly)
    m = re.match(r"^(?:export\s+|local\s+|readonly\s+|declare\s+(?:-[a-zA-Z]+\s+)?)?[A-Za-z_][A-Za-z0-9_]*=([^;|&\s]+)", raw)
    if m:
        val = m.group(1).strip("'\"")
        values.append(val)
    # case patterns: "prime256v1") or ML-DSA-44 | ... )
    if ")" in raw and not re.search(r"\w\s*\(", raw):
        head = raw.split(")", 1)[0]
        if "|" in head or raw.lstrip().startswith(("'", '"')) or re.match(r"^[A-Za-z0-9]", raw):
            for part in head.split("|"):
                p = part.strip().strip("'\"")
                if p:
                    values.append(p)
    # additional literal tokens on the line (comparisons, function args, case labels)
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9_.+/-]*", scan_raw):
        values.append(tok)
    for val in values:
        low = val.lower()
        strong = None
        kw = None
        if re.fullmatch(r"ml-dsa-(44|65|87)", low):
            strong = val.upper()
        elif re.fullmatch(r"ml-kem-(512|768|1024)", low):
            strong = val.upper()
        elif re.fullmatch(r"(?:mldsa|mlkem)-(44|65|87|512|768|1024)", low):
            strong = ("ML-DSA-" + low.split("-")[1]) if low.startswith("mldsa") else ("ML-KEM-" + low.split("-")[1])
        elif low.startswith("slh-dsa-"):
            strong = val.upper()
        elif low in ("prime256v1", "secp256r1", "p-256", "ec-256"):
            strong = "ECDSA"; kw = {"curve": "P-256", "functions": ["keygen"]}
        elif low in ("secp384r1", "p-384", "ec-384"):
            strong = "ECDSA"; kw = {"curve": "P-384", "functions": ["keygen"]}
        elif low in ("secp521r1", "p-521", "ec-521"):
            strong = "ECDSA"; kw = {"curve": "P-521", "functions": ["keygen"]}
        elif low in ("ed25519", "ed448", "x25519", "x448"):
            strong = {"ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448"}[low]
        elif re.fullmatch(r"aes-(?:128|192|256)-(?:cbc|gcm|ctr|ecb|ofb|cfb)", low):
            strong = val.upper()
        elif re.fullmatch(r"chacha20(?:-ietf)?-poly1305", low):
            strong = "ChaCha20-Poly1305"
        elif re.search(r"(?:^|[_-])(?:AES|ARIA|CAMELLIA|CHACHA20|3DES|DES|RC4)[-_0-9]", val) and "-" in val:
            suites = parse_openssl_cipher_list(val)
            if suites:
                for suite in suites:
                    for part in suite.get("parts", []):
                        add_algo(ctx, src, pos, part, "py.shell.algorithm")
                continue
        elif re.fullmatch(r"(?:sha1|sha224|sha256|sha384|sha512|sha3-256|md5)", low):
            strong = {"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
                      "sha512": "SHA-512", "sha3-256": "SHA3-256", "md5": "MD5"}[low]
        if strong:
            add_algo(ctx, src, pos, strong, "py.shell.algorithm", **(kw or {}))


def _shlex_tokens(text: str) -> list[str]:
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = "#"
        return list(lex)
    except Exception:
        return text.split()


def _opt_value(args: list[str], *flags: str) -> str | None:
    for i, a in enumerate(args):
        if a in flags and i + 1 < len(args):
            return args[i + 1]
        for fl in flags:
            if a.startswith(fl + "="):
                return a.split("=", 1)[1]
    return None


def _has_flag(args: list[str], *flags: str) -> bool:
    return any(a in flags or any(a.startswith(f + "=") for f in flags) for a in args)


def _add(ctx, src, pos, raw, rule, **kw):
    return add_algo(ctx, src, pos, raw, rule, **kw)


def _loc(ctx, src, pos, symbol: str = "shell"):
    return make_location(src, pos, symbol=symbol)


# ---------------------------------------------------------------------------
# Individual command handlers
# ---------------------------------------------------------------------------

def _handle_openssl(ctx, src, pos, args, rule_suffix=None) -> None:
    if not args:
        return
    sub = args[0]
    rest = args[1:]
    sym = f"openssl {sub}"

    def add(raw, rule="py.shell.openssl", **kw):
        if raw:
            add_algo(ctx, src, pos, raw, rule, symbol=sym, evidence_kind="config-directive", **kw)

    def paired(flag: str) -> str | None:
        return _opt_value(rest, flag)

    if sub == "enc":
        for a in rest:
            if a.startswith("-") and not a.startswith("--"):
                name = a[1:]
                if name in ("md", "iter", "in", "out", "pass", "k", "iv", "S", "salt", "pbkdf2", "base64", "nosalt", "a", "e", "d", "p", "P", "bufsize", "K"):
                    continue
                low = name.lower()
                if low in ("des3", "des-ede3", "des-ede3-cbc"):
                    add("3DES-CBC", functions=["encrypt", "decrypt"])
                elif low == "des" or low.startswith("des-"):
                    add("DES-CBC" if low.endswith("cbc") else "DES", functions=["encrypt", "decrypt"])
                elif low in ("rc4",):
                    add("RC4")
                elif low.startswith("b2") or low in ("bf", "bf-cbc", "bf-ecb"):
                    add("Blowfish", mode="cbc" if low.endswith("cbc") else None)
                elif low.startswith("camellia"):
                    add(low)
                elif low.startswith("aria"):
                    add(low)
                elif low.startswith("aes") or low.startswith("chacha") or low.startswith("sm4"):
                    add(low, functions=["encrypt", "decrypt"])
        md = paired("-md")
        if md:
            add(md, rule="py.shell.openssl", functions=["digest"])
    elif sub == "dgst":
        md = None
        for a in rest:
            if a.startswith("-") and a[1:] in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512", "shake128", "shake256"):
                md = a[1:]
                add(md, functions=["digest"])
        if md is None:
            md2 = paired("-md")
            if md2:
                md = md2
                add(md2, functions=["digest"])
        if _has_flag(rest, "-hmac") or _has_flag(rest, "-mac"):
            add(f"HMAC-{md}" if md else "HMAC", digest=md, functions=["tag"])
        if _has_flag(rest, "-sign", "-verify") and md:
            add(f"RSASSA-PKCS1-v1_5-{md}" if md != "md5" else "RSASSA-PKCS1-v1_5-MD5", functions=["sign", "verify"])
    elif sub in ("genrsa",):
        bits = None
        for a in rest:
            if re.fullmatch(r"\d{3,4}", a):
                bits = int(a)
        add("RSA", key_size=bits, functions=["keygen"])
        for a in rest:
            if a.startswith("-aes") or a.startswith("-des"):
                add(a[1:], functions=["encrypt"])
    elif sub == "genpkey":
        alg = paired("-algorithm")
        pkeyopt = paired("-pkeyopt") or ""
        bits = None
        curve = None
        bm = re.search(r"rsa_keygen_bits:(\d{3,4})", pkeyopt)
        if bm:
            bits = int(bm.group(1))
        cm = re.search(r"ec_paramgen_curve:(\w+)", pkeyopt)
        if cm:
            curve = cm.group(1)
        if alg:
            add(alg, key_size=bits, curve=curve, functions=["keygen"])
    elif sub == "ecparam":
        name = paired("-name")
        if name:
            add("ECDSA", curve=name)
        if _has_flag(rest, "-genkey"):
            add("ECDSA", curve=name, functions=["keygen"])
    elif sub == "req":
        sha = None
        for a in rest:
            if a.startswith("-sha"):
                sha = a[1:]
                add(sha, functions=["digest"])
        newkey = paired("-newkey")
        if newkey:
            m = re.match(r"rsa:(\d{3,4})", newkey)
            if m:
                add("RSA", key_size=int(m.group(1)), functions=["keygen"])
            elif newkey.startswith("ec"):
                add("ECDSA", functions=["keygen"])
        if _has_flag(rest, "-x509") and sha:
            add(f"RSASSA-PKCS1-v1_5-{sha}", digest=sha, functions=["sign"])
    elif sub == "x509":
        sha = None
        for a in rest:
            if a.startswith("-sha"):
                sha = a[1:]
                add(sha, functions=["digest"])
        if sha and _has_flag(rest, "-signkey", "-CAkey", "-CA"):
            add(f"RSASSA-PKCS1-v1_5-{sha}", digest=sha, functions=["sign"])
    elif sub in ("s_client", "s_server"):
        for a in rest:
            if a in ("-tls1", "-tls1_1", "-tls1_2", "-tls1_3", "-ssl3", "-ssl2"):
                ver = {"-ssl2": None, "-ssl3": "SSL", "-tls1": "1.0", "-tls1_1": "1.1", "-tls1_2": "1.2", "-tls1_3": "1.3"}[a]
                weak = a in ("-ssl2", "-ssl3", "-tls1", "-tls1_1")
                ctx.add_protocol(
                    "tls", version=None if ver in (None, "SSL") else ver,
                    location=_loc(ctx, src, pos, sym), rule_id="py.shell.openssl.tls",
                    message=f"openssl {sub} {a}", severity="medium" if weak else "info",
                    evidence_kind="config-directive",
                )
        cipher = paired("-cipher")
        if cipher:
            for suite in parse_openssl_cipher_list(cipher):
                for part in suite.get("parts", []):
                    add(part)
            weak = has_weak_token(cipher)
            ctx.add_protocol(
                "tls", location=_loc(ctx, src, pos, sym),
                rule_id="py.shell.openssl.tls" if weak else "py.shell.openssl",
                message=f"openssl {sub} cipher list {cipher[:80]!r}",
                severity="medium" if weak else "info", evidence_kind="config-directive",
            )
        cs = paired("-ciphersuites")
        if cs:
            for suite in parse_openssl_cipher_list(cs):
                for part in suite.get("parts", []):
                    add(part)
        groups = paired("-groups") or paired("-curves")
        if groups:
            for group in parse_group_list(groups):
                for part in group.get("parts", []):
                    add(part, curve=group.get("curve"))
    elif sub == "ciphers":
        joined = " ".join(rest)
        if has_weak_token(joined):
            ctx.add_finding(
                rule_id="py.shell.openssl.tls", title="Weak OpenSSL cipher list",
                message=f"openssl ciphers list includes weak algorithms: {joined[:80]}",
                category="Protocol", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(ctx, src, pos, sym),
            )
    elif sub == "pkcs8":
        for flag in ("-v2", "-v1"):
            v = paired(flag)
            if not v:
                continue
            low = v.lower()
            if low.startswith("pbe-"):
                if "3des" in low or "3-key" in low:
                    add("3DES-CBC", functions=["encrypt"])
                elif "rc2" in low:
                    add("RC2-CBC", functions=["encrypt"])
                elif "des" in low:
                    add("DES-CBC", functions=["encrypt"])
                elif "aes" in low:
                    add(v[4:], functions=["encrypt"])
            else:
                add(v, functions=["encrypt"])
        for flag in ("-v2prf", "-v1prf"):
            v = paired(flag)
            if v:
                add(v.replace("hmacWith", ""), functions=["digest"])
    elif sub == "pkcs12":
        for flag in ("-certpbe", "-keypbe"):
            v = paired(flag)
            if v:
                add(v, functions=["encrypt"])
        mac = paired("-macalg")
        if mac:
            add(mac, functions=["digest"])
    elif sub == "passwd":
        if "-1" in rest or "-md5" in rest or "-apr1" in rest:
            add("MD5", functions=["digest"])
        if "-5" in rest:
            add("SHA-256", functions=["digest"])
        if "-6" in rest:
            add("SHA-512", functions=["digest"])
    elif sub == "dhparam":
        for a in rest:
            if re.fullmatch(r"\d{3,4}", a):
                add("DH", key_size=int(a), functions=["keygen"])
        if _has_flag(rest, "-dsaparam"):
            add("DSA")
    elif sub == "kdf":
        add("HKDF" if "hkdf" in " ".join(rest).lower() else "PBKDF2", functions=["keyderive"])
    elif sub == "mac":
        add("HMAC")
    elif sub == "rand":
        pass
    else:
        # Generic flag scan for cipher/digest names
        for a in rest:
            if a.startswith("-"):
                low = a[1:].lower()
                if low.startswith(("aes", "des3", "des-ede", "rc4", "chacha", "bf-")):
                    add(low)
                elif low in ("sha1", "sha256", "sha512", "md5"):
                    add(low)


def _handle_ssh_keygen(ctx, src, pos, args) -> None:
    t = _opt_value(args, "-t")
    b = _opt_value(args, "-b")
    bits = int(b) if b and b.isdigit() else None
    raw = None
    if t:
        tl = t.lower()
        if tl == "rsa" or tl.startswith("rsa-sha2"):
            raw = "RSA"
            if tl.startswith("rsa-sha2-"):
                raw = f"RSASSA-PKCS1-v1_5-SHA-{tl.split('-')[-1]}"
        elif tl == "dsa":
            raw = "DSA"
        elif tl == "ecdsa" or tl.startswith("ecdsa-sk"):
            raw = "ECDSA"
        elif tl.startswith("ed25519"):
            raw = "Ed25519"
        elif tl.startswith("ed448"):
            raw = "Ed448"
        elif tl.startswith(("mldsa44", "mldsa65", "mldsa87")):
            m = re.search(r"mldsa(44|65|87)", tl)
            add_algo(ctx, src, pos, f"ML-DSA-{m.group(1)}", "py.shell.ssh-keygen",
                     functions=["sign", "verify"], symbol="ssh-keygen")
            raw = "Ed25519" if "ed25519" in tl else None
        elif tl.startswith(("mldsa", "ml-dsa")):
            raw = "ML-DSA-65"
        else:
            raw = t
    if raw:
        add_algo(ctx, src, pos, raw, "py.shell.ssh-keygen",
                 key_size=bits if raw == "RSA" else None, functions=["keygen"],
                 symbol="ssh-keygen")
    cipher = _opt_value(args, "-Z")
    if cipher:
        low = cipher.lower()
        if "chacha20-poly1305" in low:
            add_algo(ctx, src, pos, "ChaCha20-Poly1305", "py.shell.ssh-keygen", functions=["encrypt", "decrypt"])
        elif low.startswith("aes"):
            for suite in parse_openssl_cipher_list(cipher.replace("@openssh.com", "")):
                for part in suite.get("parts", []):
                    add_algo(ctx, src, pos, part, "py.shell.ssh-keygen")
        elif low in ("3des-cbc", "des-ede3-cbc"):
            add_algo(ctx, src, pos, "3DES-CBC", "py.shell.ssh-keygen")


def _emit_ssh_algos(ctx, src, pos, text_value: str, rule="py.shell.ssh") -> None:
    for kind, name in parse_ssh_algorithms(text_value):
        curve = None
        raw = name
        if name in ("P-256", "P-384", "P-521") and kind == "kex":
            raw = "ECDH"
            curve = name
        elif name in ("P-256", "P-384", "P-521") and kind == "hostkey":
            raw = "ECDSA"
            curve = name
        elif name in ("ML-KEM-768",) and kind == "kex":
            raw = "ML-KEM-768"
        add_algo(ctx, src, pos, raw, rule, curve=curve,
                 functions=["keyderive"] if kind == "kex" else None,
                 symbol=f"ssh {kind}:{name}")
    # weak kex groups
    low = text_value.lower()
    if "diffie-hellman-group1" in low or "diffie-hellman-group14-sha1" in low:
        ctx.add_finding(
            rule_id="py.shell.ssh", title="Weak SSH key exchange algorithm",
            message=f"SSH KexAlgorithms includes weak group/SHA-1: {text_value[:80]}",
            category="Protocol", severity="medium", confidence="high",
            evidence_kind="config-directive", location=_loc(ctx, src, pos, "ssh kex"),
        )


def _handle_ssh(ctx, src, pos, cmd, args) -> None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-o" and i + 1 < len(args):
            opt = args[i + 1]
            i += 2
        elif a.startswith("-o") and len(a) > 2:
            opt = a[2:]
            i += 1
        elif a in ("-c", "-m") and i + 1 < len(args):
            opt = ("Ciphers=" if a == "-c" else "MACs=") + args[i + 1]
            i += 2
        else:
            if a in ("-o", "--") or not a.startswith("-"):
                pass
            i += 1
            continue
        low = opt.lower()
        if low.startswith(("stricthostkeychecking=no", "userknownhostsfile=/dev/null")):
            ctx.add_finding(
                rule_id="py.shell.ssh.verify_bypass",
                message=f"SSH host key verification disabled ({opt})",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
            )
        elif "=" in opt:
            key, val = opt.split("=", 1)
            if key.lower() in ("kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms"):
                _emit_ssh_algos(ctx, src, pos, val, "py.shell.ssh")


def _handle_gpg(ctx, src, pos, args) -> None:
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else None
        if not nxt:
            continue
        if a in ("--cipher-algo", "--s2k-cipher-algo"):
            add_algo(ctx, src, pos, nxt, "py.shell.gpg", symbol="gpg cipher-algo")
        elif a in ("--digest-algo", "--cert-digest-algo", "--s2k-digest-algo"):
            add_algo(ctx, src, pos, nxt, "py.shell.gpg", functions=["digest"], symbol="gpg digest-algo")
        elif a == "--default-new-key-algo":
            m = re.match(r"(rsa)(\d{3,4})", nxt.lower())
            if m:
                add_algo(ctx, src, pos, "RSA", "py.shell.gpg", key_size=int(m.group(2)), functions=["keygen"])
            elif "ed25519" in nxt.lower():
                add_algo(ctx, src, pos, "Ed25519", "py.shell.gpg", functions=["keygen"])
            elif "cv25519" in nxt.lower():
                add_algo(ctx, src, pos, "X25519", "py.shell.gpg", functions=["keygen"])
            elif nxt.lower().startswith(("nistp", "brainpool")):
                add_algo(ctx, src, pos, "ECDSA", "py.shell.gpg", curve=nxt, functions=["keygen"])
    # An explicit cipher/digest via long flag already handled; defaults: gpg symmetric without algo -> AES-256? skip.


def _handle_keytool(ctx, src, pos, args) -> None:
    if not any(a in args for a in ("-genkeypair", "-genkey", "-certreq", "-importkeystore", "-importcert")):
        return
    keyalg = _opt_value(args, "-keyalg")
    keysize = _opt_value(args, "-keysize")
    sigalg = _opt_value(args, "-sigalg")
    if keyalg:
        bits = int(keysize) if keysize and keysize.isdigit() else None
        raw = keyalg
        if keyalg.upper() == "EC":
            raw = "ECDSA"
        add_algo(ctx, src, pos, raw, "py.shell.keytool", key_size=bits if raw == "RSA" else None,
                 functions=["keygen"])
    if sigalg:
        add_algo(ctx, src, pos, sigalg, "py.shell.keytool", functions=["sign"])


def _handle_curl(ctx, src, pos, cmd, args) -> None:
    if cmd in ("curl",):
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("--insecure", "-k"):
                ctx.add_finding(
                    rule_id="py.shell.curl.verify_bypass", message="curl invoked with --insecure/-k",
                    category="Configuration", severity="high", confidence="high",
                    evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
                )
            if a in ("--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3"):
                ver = a.replace("--tlsv", "")
                weak = ver in ("1.0", "1.1")
                ctx.add_protocol("tls", version=ver, location=_loc(ctx, src, pos, cmd),
                                 rule_id="py.shell.curl", message=f"curl {a}",
                                 severity="medium" if weak else "info", evidence_kind="config-directive")
            if a in ("--tls-max", "--ciphers", "--tls13-ciphers") and i + 1 < len(args):
                val = args[i + 1]
                i += 1
                if a == "--tls-max":
                    ver = val.replace("1.", "1.") if val.startswith("1.") else val.replace("1.", "1.")
                    if ver.startswith("1."):
                        ctx.add_protocol("tls", version=ver, location=_loc(ctx, src, pos, cmd),
                                         rule_id="py.shell.curl", message=f"curl --tls-max {val}",
                                         severity="info", evidence_kind="config-directive")
                else:
                    for suite in parse_openssl_cipher_list(val):
                        for part in suite.get("parts", []):
                            add_algo(ctx, src, pos, part, "py.shell.curl")
                    if has_weak_token(val):
                        ctx.add_finding(
                            rule_id="py.shell.curl", title="Weak curl cipher list",
                            message=f"curl {a} includes weak algorithms",
                            category="Protocol", severity="medium", confidence="high",
                            evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
                        )
            i += 1
    elif cmd == "wget":
        if _has_flag(args, "--no-check-certificate"):
            ctx.add_finding(
                rule_id="py.shell.curl.verify_bypass", message="wget invoked with --no-check-certificate",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
            )
        sp = _opt_value(args, "--secure-protocol")
        if sp:
            weak = sp.upper() in ("SSLV2", "SSLV3", "TLSV1", "TLSV1_1")
            ctx.add_protocol("tls", version={"TLSV1": "1.0", "TLSV1_1": "1.1", "TLSV1_2": "1.2", "TLSV1_3": "1.3"}.get(sp.upper()),
                             location=_loc(ctx, src, pos, cmd), rule_id="py.shell.curl",
                             message=f"wget --secure-protocol={sp}", severity="medium" if weak else "info",
                             evidence_kind="config-directive")
    elif cmd in ("http", "httpie") and _has_flag(args, "--verify=no", "--verify=false"):
        ctx.add_finding(
            rule_id="py.shell.curl.verify_bypass", message="HTTP client invoked with TLS verification off",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
        )


def _handle_digest_tool(ctx, src, pos, cmd, args: list[str] | None = None) -> None:
    mapping = {
        "md5sum": "MD5", "sha1sum": "SHA-1", "sha224sum": "SHA-224", "sha256sum": "SHA-256",
        "sha384sum": "SHA-384", "sha512sum": "SHA-512", "b2sum": "BLAKE2b-512",
        "sha3sum": "SHA3-256", "shasum": "SHA-1",
    }
    raw = mapping.get(cmd)
    if cmd == "shasum" and args:
        alg = _opt_value(args, "-a", "--algorithm")
        if alg:
            bits = re.sub(r"\D", "", alg)
            raw = {"1": "SHA-1", "224": "SHA-224", "256": "SHA-256", "384": "SHA-384",
                   "512": "SHA-512"}.get(bits, "SHA-1")
    if raw:
        add_algo(ctx, src, pos, raw, "py.shell.digest", functions=["digest"])


def _handle_htpasswd(ctx, src, pos, args) -> None:
    raw = None
    if "-B" in args:
        raw = "bcrypt"
    elif "-m" in args:
        raw = "MD5"
    elif "-s" in args:
        raw = "SHA-1"
    elif "-2" in args:
        raw = "SHA-256"
    if raw:
        add_algo(ctx, src, pos, raw, "py.shell.htpasswd", functions=["keyderive"])
    if "-p" in args:
        ctx.add_finding(
            rule_id="py.shell.htpasswd", title="htpasswd plaintext password",
            message="htpasswd invoked with -p (plaintext)",
            category="Key Derivation Function", severity="medium", confidence="high",
            evidence_kind="config-directive", location=_loc(ctx, src, pos, "htpasswd"),
        )


def _handle_cryptsetup(ctx, src, pos, args) -> None:
    cipher = _opt_value(args, "--cipher", "-c")
    key_size = _opt_value(args, "--key-size", "-s")
    hashv = _opt_value(args, "--hash", "-h")
    if cipher:
        low = cipher.lower()
        meta = None
        if low.startswith("aes-xts"):
            meta = registry.canonicalize_algorithm("AES", mode="xts", key_size=int(key_size) if key_size and key_size.isdigit() else None)
            meta["name"] = f"AES-{key_size or ''}-XTS".replace("--", "-")
        elif low.startswith("aes-cbc"):
            meta = registry.canonicalize_algorithm("AES-256-CBC" if "plain64" not in low else "AES-256-CBC")
        else:
            meta = registry.canonicalize_algorithm(cipher)
        if meta:
            if meta.get("name") == "unknown":
                meta["name"] = cipher
            add_algo(ctx, src, pos, None, "py.shell.cryptsetup", meta=meta, functions=["encrypt", "decrypt"])
    if hashv:
        add_algo(ctx, src, pos, hashv, "py.shell.cryptsetup", functions=["digest"])


def _handle_certbot(ctx, src, pos, args) -> None:
    kt = _opt_value(args, "--key-type")
    rs = _opt_value(args, "--rsa-key-size")
    ec = _opt_value(args, "--elliptic-curve")
    if kt and kt.lower() == "rsa" or rs:
        add_algo(ctx, src, pos, "RSA", "py.shell.certbot",
                 key_size=int(rs) if rs and rs.isdigit() else None, functions=["keygen"])
    if kt and kt.lower() == "ecdsa" or ec:
        add_algo(ctx, src, pos, "ECDSA", "py.shell.certbot", curve=ec, functions=["keygen"])


def _handle_kms(ctx, src, pos, cmd, args) -> None:
    joined = " ".join(args)
    if cmd == "aws" and "kms" in args:
        spec = _opt_value(args, "--key-spec")
        if spec:
            if spec.startswith("RSA_"):
                bits = spec.split("_")[-1]
                add_algo(ctx, src, pos, "RSA", "py.shell.kms", key_size=int(bits) if bits.isdigit() else None, functions=["keygen"])
            elif spec.startswith("ECC_NIST_"):
                add_algo(ctx, src, pos, "ECDSA", "py.shell.kms", curve=spec.replace("ECC_", ""), functions=["keygen"])
            elif spec.startswith("SYMMETRIC"):
                add_algo(ctx, src, pos, "AES-256-GCM", "py.shell.kms", functions=["encrypt", "decrypt"])
    elif cmd == "gcloud" and "kms" in args:
        alg = _opt_value(args, "--algorithm")
        if alg:
            add_algo(ctx, src, pos, alg, "py.shell.kms")
    elif cmd == "az" and "keyvault" in args:
        kty = _opt_value(args, "--kty")
        size = _opt_value(args, "--size")
        curve = _opt_value(args, "--curve")
        if kty:
            raw = {"RSA": "RSA", "RSA-HSM": "RSA", "EC": "ECDSA", "EC-HSM": "ECDSA", "oct": "AES"}.get(kty, kty)
            add_algo(ctx, src, pos, raw, "py.shell.kms",
                     key_size=int(size) if size and size.isdigit() else None, curve=curve, functions=["keygen"])
    elif cmd == "vault":
        for a in args:
            if a.startswith("type="):
                t = a.split("=", 1)[1]
                add_algo(ctx, src, pos, t, "py.shell.kms")
    elif cmd in ("kubectl",) and "secret" in args and "tls" in args:
        pass


def _handle_age(ctx, src, pos, cmd, args) -> None:
    if cmd in ("age-keygen",):
        add_algo(ctx, src, pos, "X25519", "py.shell.age", functions=["keygen"])
    elif cmd == "age":
        if _has_flag(args, "-r", "--recipient", "-i", "--identity", "-R", "-I"):
            add_algo(ctx, src, pos, "X25519", "py.shell.age")
        if _has_flag(args, "-p", "--passphrase"):
            add_algo(ctx, src, pos, "scrypt", "py.shell.age")


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

_VERIFY_BYPASS_ENV = {
    "NODE_TLS_REJECT_UNAUTHORIZED": ("0",),
    "GIT_SSL_NO_VERIFY": ("true", "1"),
    "PYTHONHTTPSVERIFY": ("0",),
    "REQUESTS_CA_BUNDLE": ("",),
    "CURL_CA_BUNDLE": ("",),
}


def _handle_command(ctx, src, pos, tokens: list[str]) -> None:
    # strip shell control keywords, env assignments and wrappers
    tokens = list(tokens)
    env_assign: list[tuple[str, str]] = []
    while tokens and tokens[0] in _SHELL_KEYWORDS:
        tokens.pop(0)
    while tokens:
        t = tokens[0]
        if t in _SHELL_KEYWORDS:
            tokens.pop(0)
            continue
        if t in ("export", "readonly", "declare", "local", "typeset"):
            tokens.pop(0)
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            k, v = t.split("=", 1)
            env_assign.append((k, v))
            tokens.pop(0)
            continue
        if t in _WRAPPERS:
            tokens.pop(0)
            # skip wrapper-specific flags simply
            while tokens and tokens[0].startswith("-"):
                tokens.pop(0)
            continue
        break
    for k, v in env_assign:
        if k in _VERIFY_BYPASS_ENV and v.strip("'\"") in _VERIFY_BYPASS_ENV[k]:
            ctx.add_finding(
                rule_id="py.shell.env.verify_bypass",
                message=f"Environment variable {k}={v} disables TLS verification",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="config-directive", location=_loc(ctx, src, pos, f"{k}={v}"),
            )
        if k == "SSL_CERT_FILE" or k == "SSL_CERT_DIR":
            pass
    if not tokens:
        return
    cmd = os.path.basename(tokens[0])
    args = tokens[1:]
    if cmd == "openssl":
        _handle_openssl(ctx, src, pos, args)
    elif cmd == "ssh-keygen":
        _handle_ssh_keygen(ctx, src, pos, args)
    elif cmd in ("ssh", "scp", "sftp"):
        _handle_ssh(ctx, src, pos, cmd, args)
    elif cmd in ("gpg", "gpg2"):
        _handle_gpg(ctx, src, pos, args)
    elif cmd == "keytool":
        _handle_keytool(ctx, src, pos, args)
    elif cmd in ("curl", "wget", "http", "httpie"):
        _handle_curl(ctx, src, pos, cmd, args)
    elif cmd in ("md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum", "sha3sum", "shasum"):
        _handle_digest_tool(ctx, src, pos, cmd, args)
    elif cmd == "htpasswd":
        _handle_htpasswd(ctx, src, pos, args)
    elif cmd == "cryptsetup":
        _handle_cryptsetup(ctx, src, pos, args)
    elif cmd == "certbot":
        _handle_certbot(ctx, src, pos, args)
    elif cmd in ("aws", "gcloud", "az", "vault"):
        _handle_kms(ctx, src, pos, cmd, args)
    elif cmd in ("age", "age-keygen"):
        _handle_age(ctx, src, pos, cmd, args)
    elif cmd == "update-crypto-policies":
        val = _opt_value(args, "--set")
        if val and val.upper() == "LEGACY":
            ctx.add_finding(
                rule_id="py.shell.openssl.tls", title="LEGACY crypto policy",
                message="update-crypto-policies --set LEGACY enables weak algorithms",
                category="Protocol", severity="medium", confidence="high",
                evidence_kind="config-directive", location=_loc(ctx, src, pos, cmd),
            )


def detect_shell(ctx: DetectionContext, src) -> None:
    text = src.text
    offset = 0
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        masked_line = src.masked[offset:offset + len(line)] if offset < len(src.masked) else ""
        if not stripped or stripped.startswith("#") or not masked_line.strip():
            offset += len(line)
            i += 1
            continue
        # join continuation lines
        full = line
        consumed = 1
        while full.rstrip().endswith("\\") and i + consumed < len(lines):
            full = full.rstrip()[:-1] + " " + lines[i + consumed]
            consumed += 1
        pos = offset
        _detect_shell_assignments(ctx, src, pos, line)
        expanded = _expand_shell_params(full)
        outer, subs = _extract_substitutions(expanded)
        # nested command substitutions are detected recursively
        for sub_pos, inner in subs:
            detect_shell_text(ctx, src, pos, inner)
        tokens = _shlex_tokens(outer)
        if tokens:
            # split into simple commands on separators
            cur: list[str] = []
            for tok in tokens:
                if tok in ("|", "||", "&&", ";", "&", "(", ")"):
                    if cur:
                        _handle_command(ctx, src, pos, cur)
                        cur = []
                else:
                    cur.append(tok)
            if cur:
                _handle_command(ctx, src, pos, cur)
        step = sum(len(lines[i + k]) for k in range(consumed))
        offset += step
        i += consumed


def _iter_tokens(text: str) -> list[list[str]]:
    tokens = _shlex_tokens(text)
    cmds: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in ("|", "||", "&&", ";", "&", "(", ")"):
            if cur:
                cmds.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        cmds.append(cur)
    return cmds


def detect_tcl(ctx: DetectionContext, src) -> None:
    """Lightweight Tcl crypto detector (TLS cipher lists and OpenSSL invocations)."""
    text = src.text
    lines = text.splitlines(keepends=True)
    # 1) logical lines (join trailing backslash continuations) containing openssl
    offset = 0
    i = 0
    while i < len(lines):
        start = offset
        logical = lines[i]
        offset += len(lines[i])
        while logical.rstrip("\r\n").endswith("\\") and i + 1 < len(lines):
            i += 1
            logical += lines[i]
            offset += len(lines[i])
        raw = logical.strip()
        if raw and not raw.lstrip().startswith("#") and any(k in raw for k in ("openssl", "ssh-keygen", "curl")):
            # strip Tcl command wrappers
            cmd_text = re.sub(r"^\s*(?:exec\s+)?(?:-ignorestderr\s+)?", "", raw)
            # drop leading Tcl words if any
            for cmd in _iter_tokens(cmd_text):
                while cmd and cmd[0] in ("exec", "-ignorestderr"):
                    cmd = cmd[1:]
                if cmd and cmd[0] in ("openssl", "ssh-keygen", "curl"):
                    _handle_command(ctx, src, start, cmd)
        i += 1

    # 2) tls-ciphers / -cipher / cipher variables (respect OpenSSL ! - + exclusions)
    for m in re.finditer(r"(?:tls-ciphersuites|tls-ciphers|--tls-ciphers|-cipher)\s+\"?([^\"\n}]+)\"?", text):
        val = m.group(1).strip().strip("'\"")
        if not val:
            continue
        for suite in parse_openssl_cipher_list(val):
            for part in suite.get("parts", []):
                add_algo(ctx, src, m.start(), part, "py.shell.algorithm")
    # variables explicitly holding cipher suites (e.g. set ecdhe_ciphers ...)
    for m in re.finditer(r"(?im)^\s*set\s+[A-Za-z0-9_]*(?:cipher|ciphers|suites)[A-Za-z0-9_]*\s+\"?([^\"\s}\n]+)\"?", text):
        val = m.group(1).strip().strip("'\"")
        if val.startswith(("-", "!", "+")):
            # parse full list tokens so -ALL:AES... works but !/- exclusions are honoured
            pass
        for suite in parse_openssl_cipher_list(val):
            for part in suite.get("parts", []):
                add_algo(ctx, src, m.start(), part, "py.shell.algorithm")
    # 3) TLS groups / protocols directives
    for m in re.finditer(r"(?:tls-groups|--tls-groups|groups|curves)\s+\"?([^\"\n}]+)\"?", text, re.I):
        val = m.group(1).strip().strip("'\"").split("]")[0].strip()
        if not val:
            continue
        for group in parse_group_list(val):
            for part in group.get("parts", []):
                add_algo(ctx, src, m.start(), part, "py.shell.algorithm", curve=group.get("curve"))
    for m in re.finditer(r"(?:tls-protocols|--tls-protocols)\s+\"?([^\"\n}]+)\"?", text, re.I):
        val = m.group(1).strip().strip("'\"")
        for tok in re.split(r"\s+", val):
            ver = {"tlsv1": "1.0", "tlsv1.0": "1.0", "tlsv1.1": "1.1", "tlsv1.2": "1.2",
                   "tlsv1.3": "1.3"}.get(tok.lower())
            if ver:
                weak = ver in ("1.0", "1.1")
                ctx.add_protocol(
                    "tls", version=ver, location=_loc(ctx, src, m.start(), "tcl tls-protocols"),
                    rule_id="py.shell.openssl.tls" if weak else "py.shell.openssl",
                    message=f"Tcl tls-protocols {tok}", severity="medium" if weak else "info",
                    evidence_kind="config-directive",
                )
    # 4) local cipher variables like: set ecdhe_ciphers ECDHE-RSA-AES128-GCM-SHA256
    for m in re.finditer(r"(?im)^\s*set\s+[A-Za-z0-9_]*(?:cipher|ciphers|suites)[A-Za-z0-9_]*\s+(\S+)", text):
        val = m.group(1).strip("'\"")
        for suite in parse_openssl_cipher_list(val):
            for part in suite.get("parts", []):
                add_algo(ctx, src, m.start(), part, "py.shell.algorithm")


def detect_shell_text(ctx: DetectionContext, src, pos: int, command_text: str, *, rule_suffix: str | None = None) -> None:
    """Detect crypto commands inside a string (e.g. Python subprocess(os.system(...)))."""
    for cmd in _iter_tokens(command_text):
        _handle_command(ctx, src, pos, cmd)
