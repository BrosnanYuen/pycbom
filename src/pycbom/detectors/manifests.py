"""Dependency manifest detector for cryptographic libraries."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..crypto import registry
from ..models import Location as ModelLocation
from ..rules import register_rule
from .base import DetectionContext

_RULES = [
    ("pycbom.dep.crypto_library", "Cryptographic library dependency", "Dependency", "info", ["cryptoscan:LIB-PY-001"]),
]
for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=None, category=_cat, severity=_sev, parity_refs=_parity, tags=("dependency",))

# name -> (ecosystem, purl type, provides [canonical algorithm names])
_PY_LIBS = {
    "cryptography": ("PyCA cryptography", ["AES-256-GCM", "SHA-256", "SHA-512", "RSA", "ECDSA", "Ed25519", "X25519", "HMAC-SHA-256", "PBKDF2"]),
    "pycryptodome": ("PyCryptodome", ["AES-256-GCM", "SHA-256", "RSA", "DES", "3DES", "RC4", "ChaCha20-Poly1305"]),
    "pycryptodomex": ("PyCryptodomex", ["AES-256-GCM", "SHA-256", "RSA", "DES", "3DES", "RC4", "ChaCha20-Poly1305"]),
    "pynacl": ("PyNaCl", ["Ed25519", "X25519", "XSalsa20-Poly1305", "SHA-512", "BLAKE2b-256"]),
    "bcrypt": ("bcrypt", ["bcrypt"]),
    "passlib": ("passlib", ["PBKDF2", "bcrypt", "Argon2id", "scrypt"]),
    "pyjwt": ("PyJWT", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "python-jose": ("python-jose", ["HMAC-SHA-256", "AES-256-GCM", "RSAES-OAEP"]),
    "authlib": ("Authlib", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256"]),
    "paramiko": ("Paramiko", ["RSA", "ECDSA", "Ed25519", "X25519", "ChaCha20-Poly1305", "AES-128-CBC"]),
    "pyopenssl": ("pyOpenSSL", ["TLS", "AES-256-GCM", "RSA"]),
    "ecdsa": ("python-ecdsa", ["ECDSA"]),
    "rsa": ("python-rsa", ["RSA"]),
    "pycryptodome": ("PyCryptodome", ["AES-256-GCM", "RSA", "SHA-256", "3DES", "RC4"]),
}
_JS_LIBS = {
    "crypto-js": ("CryptoJS", ["AES-256-CBC", "SHA-256", "MD5", "HMAC-SHA-256", "PBKDF2", "3DES", "RC4"]),
    "node-forge": ("node-forge", ["AES-128-CBC", "RSA", "SHA-256", "HMAC-SHA-256", "PBKDF2"]),
    "bcrypt": ("bcrypt", ["bcrypt"]),
    "bcryptjs": ("bcryptjs", ["bcrypt"]),
    "tweetnacl": ("tweetnacl", ["Ed25519", "X25519", "XSalsa20-Poly1305", "SHA-512"]),
    "libsodium-wrappers": ("libsodium-wrappers", ["Ed25519", "X25519", "ChaCha20-Poly1305", "XSalsa20-Poly1305", "Argon2id"]),
    "jsonwebtoken": ("jsonwebtoken", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "jose": ("jose", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256", "AES-256-GCM", "RSAES-OAEP"]),
    "jwks-rsa": ("jwks-rsa", ["RSA"]),
    "passport-jwt": ("passport-jwt", ["HMAC-SHA-256", "RSA"]),
    "express-jwt": ("express-jwt", ["HMAC-SHA-256", "RSA"]),
    "sjcl": ("sjcl", ["AES-256-CBC", "PBKDF2", "SHA-256"]),
    "elliptic": ("elliptic", ["ECDSA", "Ed25519"]),
    "secp256k1": ("secp256k1", ["ECDSA"]),
    "jsrsasign": ("jsrsasign", ["RSA", "ECDSA", "AES-256-CBC", "SHA-256"]),
    "node-rsa": ("node-rsa", ["RSA"]),
    "jsencrypt": ("jsencrypt", ["RSA"]),
    "openpgp": ("openpgp", ["RSA", "ECDSA", "Ed25519", "X25519"]),
    "argon2": ("argon2", ["Argon2id"]),
    "scrypt-js": ("scrypt-js", ["scrypt"]),
    "pbkdf2": ("pbkdf2", ["PBKDF2"]),
    "@noble/hashes": ("@noble/hashes", ["SHA-256", "SHA-512", "SHA3-256", "HMAC-SHA-256", "BLAKE2b-256", "BLAKE3"]),
    "@noble/ciphers": ("@noble/ciphers", ["AES-256-GCM", "ChaCha20-Poly1305", "Salsa20"]),
    "@noble/curves": ("@noble/curves", ["ECDSA", "Ed25519", "X25519"]),
    "crypto-browserify": ("crypto-browserify", ["AES-256-GCM", "SHA-256", "RSA"]),
    "webcrypto-core": ("webcrypto-core", ["AES-256-GCM", "SHA-256"]),
    "sigstore": ("sigstore", ["ECDSA-SHA-256", "RSA"]),
    "crypto": ("crypto (Node shim)", ["AES-256-GCM", "SHA-256"]),
}
_GO_LIBS = {
    "golang.org/x/crypto": ("golang.org/x/crypto", ["ChaCha20-Poly1305", "Ed25519", "X25519", "bcrypt", "scrypt", "PBKDF2", "HKDF", "Argon2id"]),
    "github.com/golang-jwt/jwt": ("golang-jwt/jwt", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "github.com/golang-jwt/jwt/v5": ("golang-jwt/jwt/v5", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "github.com/dgrijalva/jwt-go": ("dgrijalva/jwt-go", ["HMAC-SHA-256", "RSA"]),
    "github.com/cloudflare/circl": ("circl", ["ML-KEM-768", "ML-DSA-65", "X25519", "ECDH"]),
    "github.com/lestrrat-go/jwx/v2": ("lestrrat-go/jwx/v2", ["HMAC-SHA-256", "RSA", "ECDSA"]),
}
_MAVEN_LIBS = {
    "org.bouncycastle": ("Bouncy Castle", ["AES-256-GCM", "RSA", "ECDSA", "Ed25519", "ML-KEM-768", "ML-DSA-65"]),
    "com.nimbusds": ("Nimbus JOSE+JWT", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "io.jsonwebtoken": ("JJWT", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "com.auth0": ("java-jwt", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "org.jose4j": ("jose4j", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "com.google.crypto.tink": ("Tink", ["AES-256-GCM", "AES-GCM", "RSA", "ECDSA", "Ed25519", "ML-KEM-768", "ML-DSA-65"]),
    "org.conscrypt": ("Conscrypt", ["TLS", "AES-256-GCM", "ChaCha20-Poly1305", "ECDH", "RSA", "ECDSA"]),
    "androidx.security:security-crypto": ("Jetpack Security", ["AES-256-GCM"]),
    "org.springframework.security:spring-security-crypto": ("Spring Security Crypto", ["bcrypt", "PBKDF2", "scrypt", "Argon2id"]),
}


def _maven_lib_info(group: str, artifact: str):
    full = f"{group}:{artifact}"
    for key, val in _MAVEN_LIBS.items():
        if ":" in key:
            if full == key or full.startswith(key + ":"):
                return val
        elif group.startswith(key):
            return val
    if "bcprov" in artifact or "bcpkix" in artifact:
        return ("Bouncy Castle", ["AES-256-GCM", "RSA", "ECDSA", "Ed25519", "ML-KEM-768", "ML-DSA-65"])
    return None
_CARGO_LIBS = {
    "ring": ("ring", ["SHA-256", "HMAC-SHA-256", "AES-256-GCM", "ChaCha20-Poly1305", "ECDSA-SHA-256", "Ed25519", "X25519", "RSA"]),
    "rustls": ("rustls", ["TLS", "AES-256-GCM", "ChaCha20-Poly1305"]),
    "openssl": ("rust-openssl", ["AES-256-GCM", "RSA", "ECDSA", "SHA-256"]),
    "aes": ("aes", ["AES-256"]), "aes-gcm": ("aes-gcm", ["AES-256-GCM"]),
    "chacha20poly1305": ("chacha20poly1305", ["ChaCha20-Poly1305", "XChaCha20-Poly1305"]),
    "sha2": ("sha2", ["SHA-256", "SHA-512"]), "sha1": ("sha1", ["SHA-1"]), "md-5": ("md-5", ["MD5"]),
    "hmac": ("hmac", ["HMAC-SHA-256"]), "hkdf": ("hkdf", ["HKDF"]), "pbkdf2": ("pbkdf2", ["PBKDF2"]),
    "scrypt": ("scrypt", ["scrypt"]), "argon2": ("argon2", ["Argon2id"]), "bcrypt": ("bcrypt", ["bcrypt"]),
    "rsa": ("rsa", ["RSA"]), "ecdsa": ("ecdsa", ["ECDSA"]), "ed25519-dalek": ("ed25519-dalek", ["Ed25519"]),
    "x25519-dalek": ("x25519-dalek", ["X25519"]), "p256": ("p256", ["ECDSA"]), "p384": ("p384", ["ECDSA"]),
    "jsonwebtoken": ("jsonwebtoken", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "josekit": ("josekit", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "ml-kem": ("ml-kem", ["ML-KEM-768"]), "ml-dsa": ("ml-dsa", ["ML-DSA-65"]),
    "sequoia-openpgp": ("sequoia-openpgp", ["RSA", "Ed25519", "X25519"]),
    "age": ("age", ["X25519", "ChaCha20-Poly1305"]),
    "snow": ("snow", ["ChaCha20-Poly1305"]),
}
_COMPOSER_LIBS = {
    "phpseclib/phpseclib": ("phpseclib", ["AES-256-CBC", "RSA", "ECDSA", "ChaCha20-Poly1305"]),
    "defuse/php-encryption": ("defuse/php-encryption", ["AES-256-CTR", "HMAC-SHA-256"]),
    "paragonie/sodium_compat": ("sodium_compat", ["Ed25519", "X25519", "ChaCha20-Poly1305", "Argon2id"]),
    "firebase/php-jwt": ("firebase/php-jwt", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "lcobucci/jwt": ("lcobucci/jwt", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "web-token/jwt-framework": ("web-token/jwt-framework", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
}
_R_LIBS = {
    "openssl": ("openssl", ["AES-256-GCM", "AES-CBC", "AES-CTR", "RSA", "ECDSA", "Ed25519", "X25519", "SHA-256", "HMAC-SHA-256", "PBKDF2"]),
    "digest": ("digest", ["MD5", "SHA-1", "SHA-256", "SHA-512", "HMAC-SHA-256", "BLAKE3"]),
    "sodium": ("sodium", ["X25519", "XSalsa20-Poly1305", "Ed25519", "ChaCha20-Poly1305", "BLAKE2b-256", "scrypt", "Argon2id"]),
    "bcrypt": ("bcrypt", ["bcrypt"]),
    "argon2": ("argon2", ["Argon2id"]),
    "scrypt": ("scrypt", ["scrypt"]),
    "jose": ("jose", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256", "AES-256-GCM", "RSAES-OAEP"]),
    "jwt": ("jwt", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"]),
    "pki": ("PKI", ["RSA", "ECDSA"]),
    "x509": ("x509", ["RSA", "ECDSA"]),
    "gpg": ("gpg", ["RSA", "DSA", "Ed25519", "AES-256"]),
    "sigstore": ("sigstore", ["ECDSA-SHA-256", "RSA"]),
    "keyring": ("keyring", ["AES-256-GCM"]),
    "secret": ("secret", ["AES-256-GCM"]),
    "vaultr": ("vaultr", ["AES-256-GCM"]),
}
_CSHARP_LIBS = {
    "bouncycastle": ("BouncyCastle", ["AES-256-GCM", "RSA", "ECDSA", "Ed25519"]),
    "portable.bouncycastle": ("Portable.BouncyCastle", ["AES-256-GCM", "RSA", "ECDSA", "Ed25519"]),
    "bcrypt.net-next": ("BCrypt.Net-Next", ["bcrypt"]),
    "system.identitymodel.tokens.jwt": ("System.IdentityModel.Tokens.Jwt", ["HMAC-SHA-256", "RSASSA-PKCS1-v1_5-SHA-256"]),
    "microsoft.identitymodel.jsonwebtokens": ("Microsoft.IdentityModel.JsonWebTokens", ["HMAC-SHA-256", "RSA"]),
}
_GEM_LIBS = {
    "rbnacl": ("rbnacl", ["Ed25519", "X25519", "XSalsa20-Poly1305"]),
    "jwt": ("ruby-jwt", ["HMAC-SHA-256", "RSA", "ECDSA-SHA-256"]),
    "bcrypt": ("bcrypt", ["bcrypt"]),
    "openssl": ("ruby-openssl", ["AES-256-GCM", "RSA", "SHA-256"]),
}

# PQC readiness thresholds (first version with PQC API)
_PQC_READY = {
    "cryptography": ("48.0.0", "48.0.0"),
    "bouncycastle": ("1.79", "1.79"),
    "go": ("1.24", "1.24"),
}


def _ver_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    m = re.search(r"(\d+(?:\.\d+){0,3})", version)
    if not m:
        return None
    try:
        return tuple(int(x) for x in m.group(1).split("."))
    except Exception:
        return None


def _version_ge(version: str | None, minimum: str) -> bool | None:
    a, b = _ver_tuple(version), _ver_tuple(minimum)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) >= b + (0,) * (n - len(b))


def _record_library(ctx: DetectionContext, path: str, line: int, name: str, version: str | None,
                    ecosystem: str, purl_type: str, display: str, provides: list[str],
                    *, readiness_key: str | None = None) -> None:
    loc = ModelLocation(path=path, line=line, column=1, offset=0, symbol=f"{name}@{version or ''}",
                        context=f"{name} {version or ''}".strip())
    purl_version = version or "unknown"
    purl = f"pkg:{purl_type}/{name}" + (f"@{purl_version}" if purl_version else "")
    props: dict[str, str] = {"pycbom:ecosystem": ecosystem}
    if readiness_key and version and readiness_key in _PQC_READY:
        ready_from, _ = _PQC_READY[readiness_key]
        ge = _version_ge(version, ready_from)
        if ge is not None:
            props["cdx:crypto:pqc:libraryReadyFrom"] = ready_from
            props["cdx:crypto:pqc:libraryHasPqApi"] = "true" if ge else "false"
    alg_keys: list[str] = []
    for alg_name in provides[:12]:
        if alg_name.upper() == "TLS":
            # TLS is a protocol capability, not an algorithm asset.
            pkey = ctx.add_protocol(
                "tls", location=loc, rule_id=None, message=f"Crypto library dependency provides TLS ({display})",
                evidence_kind="manifest-dependency", tags=("dependency", ecosystem),
            )
            alg_keys.append(pkey)
            continue
        meta = registry.canonicalize_algorithm(alg_name)
        if meta.get("name") == "unknown":
            continue
        key = ctx.add_algorithm(
            None, loc, rule_id=None, meta=meta,
            properties={"pycbom:origin": "library-provides"},
        )
        alg_keys.append(key)
    lib_key = ctx.add_library(
        name, version, purl=purl, location=loc,
        rule_id="pycbom.dep.crypto_library",
        message=f"Crypto library dependency {display}{(' ' + version) if version else ''}",
        properties=props, confidence="high", evidence_kind="manifest-dependency",
        tags=("dependency", ecosystem),
    )
    for k in alg_keys:
        ctx.provides.setdefault(lib_key, set()).add(k)


def _line_of(text: str, needle: str, start: int = 0) -> int:
    idx = text.find(needle, start)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def detect_manifest(ctx: DetectionContext, path: str, text: str) -> None:
    if not ctx.config.include_dependencies or not text:
        return
    p = Path(path)
    name = p.name.lower()
    ext = p.suffix.lower()

    if name == "package.json":
        try:
            data = json.loads(text)
        except Exception:
            return
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                info = _JS_LIBS.get(pkg)
                if not info:
                    continue
                display, provides = info
                _record_library(ctx, path, _line_of(text, f'"{pkg}"'), pkg, str(ver).lstrip("^~>=< "),
                                "npm", "npm", display, provides)
        return
    if name.startswith("requirements") and ext == ".txt":
        for lineno, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:==|>=|~=|<=|>|<)?\s*([A-Za-z0-9_.\-]+)?", s)
            if not m:
                continue
            pkg = m.group(1).lower().replace("_", "-")
            info = _PY_LIBS.get(pkg)
            if info:
                display, provides = info
                _record_library(ctx, path, lineno, pkg, m.group(2), "pypi", "pypi", display, provides,
                                readiness_key=pkg if pkg in _PQC_READY else None)
        return
    if name == "pyproject.toml":
        in_deps = False
        for lineno, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s.startswith("dependencies") and "=" in s:
                in_deps = True
                m = re.search(r"([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|<=|>|<)\s*([A-Za-z0-9_.\-]+)", s)
                if m:
                    pkg = m.group(1).lower().replace("_", "-")
                    info = _PY_LIBS.get(pkg)
                    if info:
                        _record_library(ctx, path, lineno, pkg, m.group(2), "pypi", "pypi", info[0], info[1],
                                        readiness_key=pkg if pkg in _PQC_READY else None)
                continue
            if in_deps:
                if s.startswith("]"):
                    in_deps = False
                    continue
                m = re.search(r"([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|<=|>|<)\s*([A-Za-z0-9_.\-]+)", s)
                if m:
                    pkg = m.group(1).lower().replace("_", "-")
                    info = _PY_LIBS.get(pkg)
                    if info:
                        _record_library(ctx, path, lineno, pkg, m.group(2), "pypi", "pypi", info[0], info[1],
                                        readiness_key=pkg if pkg in _PQC_READY else None)
        return
    if name in ("pipfile",):
        for lineno, line in enumerate(text.splitlines(), 1):
            m = re.match(r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*["\'](?:\*|>=|==)?\s*([A-Za-z0-9_.\-]+)?', line)
            if m:
                pkg = m.group(1).lower().replace("_", "-")
                info = _PY_LIBS.get(pkg)
                if info:
                    _record_library(ctx, path, lineno, pkg, m.group(2), "pypi", "pypi", info[0], info[1])
        return
    if name == "go.mod":
        go_ver = None
        for lineno, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            gm = re.match(r"^go\s+(\d+\.\d+(?:\.\d+)?)", s)
            if gm:
                go_ver = gm.group(1)
            m = re.match(r"^(?:require\s+)?([A-Za-z0-9_.\-/]+)\s+(v?\d+\.\d+\.\d+[^\s]*)", s)
            if m:
                mod = m.group(1)
                ver = m.group(2)
                info = _GO_LIBS.get(mod)
                if not info:
                    # prefix match e.g. golang.org/x/crypto/...
                    for k, v in _GO_LIBS.items():
                        if mod.startswith(k):
                            info = v
                            mod = k
                            break
                if info:
                    _record_library(ctx, path, lineno, mod, ver, "golang", "golang", info[0], info[1])
        if go_ver:
            _record_library(ctx, path, _line_of(text, "go "), "go", go_ver, "golang", "golang",
                            "Go toolchain stdlib", ["AES-256-GCM", "SHA-256", "RSA", "ECDSA", "Ed25519", "ML-KEM-768"],
                            readiness_key="go")
        return
    if name in ("build.gradle", "build.gradle.kts") or ext == ".gradle":
        _gradle_dep = r"(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|androidTestImplementation|debugImplementation|releaseImplementation|kapt|ksp|classpath)"
        def _resolve_gradle_ver(ver):
            if not ver:
                return ver
            pm = re.fullmatch(r"\$\{?([A-Za-z_]\w*)\}?", ver.strip())
            if pm:
                vm = re.search(rf"(?m)^\s*(?:(?:def|val|var|ext\.)\s*)?{re.escape(pm.group(1))}\s*[:=]\s*[\"\']?([^\"\'\s]+)", text)
                return vm.group(1) if vm else None
            return ver
        # 'group:artifact[:version]' coordinates in Groovy or Kotlin DSL strings
        for m in re.finditer(
            rf"(?m)^\s*{_gradle_dep}\b[^\n]*?([\"\'])([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([^\"\'\s,]+))?\1",
            text,
        ):
            group, artifact = m.group(2), m.group(3)
            ver = _resolve_gradle_ver(m.group(4))
            info = _maven_lib_info(group, artifact)
            if info:
                _record_library(ctx, path, text.count("\n", 0, m.start()) + 1, f"{group}:{artifact}",
                                ver, "maven", "maven", f"{group}:{artifact}", info[1],
                                readiness_key="bouncycastle" if "bcprov" in artifact else None)
        # map notation: implementation group: 'g', name: 'a', version: 'v'
        for m in re.finditer(
            rf"(?m)^\s*{_gradle_dep}\b[^\n]*?group\s*:\s*([\"\'])([^\"\']+)\1\s*,\s*name\s*:\s*([\"\'])([^\"\']+)\3"
            r"(?:\s*,\s*version\s*:\s*([\"\'])([^\"\']+)\5)?",
            text,
        ):
            group, artifact = m.group(2), m.group(4)
            ver = _resolve_gradle_ver(m.group(6))
            info = _maven_lib_info(group, artifact)
            if info:
                _record_library(ctx, path, text.count("\n", 0, m.start()) + 1, f"{group}:{artifact}",
                                ver, "maven", "maven", f"{group}:{artifact}", info[1],
                                readiness_key="bouncycastle" if "bcprov" in artifact else None)
        return
    if name == "libs.versions.toml":
        versions: dict[str, str] = {}
        section = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("[") and s.endswith("]"):
                section = s.strip("[] ").strip()
                continue
            if section == "versions":
                m = re.match(r"([A-Za-z0-9_.-]+)\s*=\s*[\"']([^\"']+)[\"']", s)
                if m:
                    versions[m.group(1)] = m.group(2)
                continue
            if section != "libraries":
                continue
            alias_m = re.match(r"([A-Za-z0-9_.-]+)\s*=", s)
            if not alias_m:
                continue
            module = None
            ver = None
            mm = re.search(r"module\s*=\s*[\"']([^\"']+)[\"']", s)
            if mm:
                module = mm.group(1)
                vm = re.search(r"version\.ref\s*=\s*[\"']([^\"']+)[\"']", s)
                if vm:
                    ver = versions.get(vm.group(1))
                else:
                    vm2 = re.search(r"version\s*=\s*[\"']([^\"']+)[\"']", s)
                    if vm2:
                        ver = vm2.group(1)
            else:
                im = re.match(r"[A-Za-z0-9_.-]+\s*=\s*[\"']([^\"']+)[\"']", s)
                if im:
                    parts = im.group(1).split(":")
                    if len(parts) >= 2:
                        module = f"{parts[0]}:{parts[1]}"
                        if len(parts) >= 3:
                            ver = parts[2]
            if not module or ":" not in module:
                continue
            group, artifact = module.split(":", 1)
            info = _maven_lib_info(group, artifact)
            if info:
                _record_library(ctx, path, lineno, module, ver, "maven", "maven", module, info[1],
                                readiness_key="bouncycastle" if "bcprov" in artifact else None)
        return
    if name == "pom.xml":
        for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
            block = m.group(1)
            g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
            a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
            v = re.search(r"<version>\s*([^<\s]+)\s*</version>", block)
            if not g or not a:
                continue
            group, artifact = g.group(1), a.group(1)
            key = f"{group}:{artifact}"
            info = _maven_lib_info(group, artifact)
            if info:
                line = text.count("\n", 0, a.start()) + 1
                _record_library(ctx, path, line, key, v.group(1) if v else None, "maven", "maven",
                                f"{group}:{artifact}", info[1],
                                readiness_key="bouncycastle" if "bcprov" in artifact else None)
        return
    if name == "cargo.toml":
        in_deps = False
        for lineno, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s.startswith("[") and "dependencies" in s:
                in_deps = True
                continue
            if s.startswith("["):
                in_deps = False
                # [dependencies.foo]
                m = re.match(r"\[dependencies\.([A-Za-z0-9_\-]+)\]", s)
                if m and m.group(1) in _CARGO_LIBS:
                    info = _CARGO_LIBS[m.group(1)]
                    _record_library(ctx, path, lineno, m.group(1), None, "cargo", "cargo", info[0], info[1])
                continue
            if in_deps and "=" in s and not s.startswith("#"):
                m = re.match(r'([A-Za-z0-9_\-]+)\s*=\s*["\']([^"\']+)["\']', s)
                if m:
                    crate = m.group(1)
                    ver = m.group(2).lstrip("^~= ")
                    info = _CARGO_LIBS.get(crate)
                    if info:
                        _record_library(ctx, path, lineno, crate, ver, "cargo", "cargo", info[0], info[1])
        return
    if name == "composer.json":
        try:
            data = json.loads(text)
        except Exception:
            return
        for section in ("require", "require-dev"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                info = _COMPOSER_LIBS.get(pkg)
                if info:
                    _record_library(ctx, path, _line_of(text, f'"{pkg}"'), pkg, str(ver).lstrip("^~>=< "),
                                    "composer", "composer", info[0], info[1])
        return
    if name == "gemfile":
        for lineno, line in enumerate(text.splitlines(), 1):
            m = re.match(r"\s*gem\s+['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?", line)
            if m and m.group(1) in _GEM_LIBS:
                info = _GEM_LIBS[m.group(1)]
                _record_library(ctx, path, lineno, m.group(1), m.group(2), "gem", "gem", info[0], info[1])
        return
    if name == "description":
        for field in ("Imports", "Suggests", "Depends", "LinkingTo"):
            fm = re.search(rf"(?mi)^{field}:\s*(.*(?:\n[ \t]+.*)*)", text)
            if not fm:
                continue
            block = fm.group(1)
            for m in re.finditer(r"([A-Za-z][A-Za-z0-9.]*)\s*(?:\(([^)]*)\))?", block):
                pkg = m.group(1)
                if pkg in ("R", "base", "methods", "utils", "stats", "graphics", "grDevices", "datasets", "tools", "compiler", "parallel", "grid", "splines", "tcltk", "stats4"):
                    continue
                info = _R_LIBS.get(pkg.lower())
                if not info:
                    continue
                ver = None
                if m.group(2):
                    vm = re.search(r"(\d+(?:\.\d+)+)", m.group(2))
                    if vm:
                        ver = vm.group(1)
                _record_library(ctx, path, text.count("\n", 0, fm.start() + m.start()) + 1, pkg, ver,
                                "cran", "cran", info[0], info[1])
        return
    if name == "renv.lock":
        try:
            data = json.loads(text)
        except Exception:
            return
        pkgs = data.get("Packages")
        if isinstance(pkgs, dict):
            for pkg, meta in pkgs.items():
                info = _R_LIBS.get(str(pkg).lower())
                if not info:
                    continue
                ver = meta.get("Version") if isinstance(meta, dict) else None
                line = _line_of(text, f'"{pkg}"')
                _record_library(ctx, path, line, str(pkg), str(ver) if ver else None, "cran", "cran",
                                info[0], info[1],
                                readiness_key=None)
        return
    if ext in (".csproj", ".fsproj", ".vbproj") or name == "packages.config":
        for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', text):
            pkg = m.group(1)
            if pkg.lower() in _CSHARP_LIBS:
                info = _CSHARP_LIBS[pkg.lower()]
                _record_library(ctx, path, text.count("\n", 0, m.start()) + 1, pkg, m.group(2),
                                "nuget", "nuget", info[0], info[1])
        for m in re.finditer(r'<package\s+id="([^"]+)"(?:\s+version="([^"]+)")?', text, re.I):
            pkg = m.group(1)
            if pkg.lower() in _CSHARP_LIBS:
                info = _CSHARP_LIBS[pkg.lower()]
                _record_library(ctx, path, text.count("\n", 0, m.start()) + 1, pkg, m.group(2),
                                "nuget", "nuget", info[0], info[1])
        return
