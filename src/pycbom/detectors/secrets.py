"""Secret / sensitive material and cloud KMS reference detector."""

from __future__ import annotations

import re

from ..models import Location as ModelLocation
from ..rules import register_rule
from .base import DetectionContext, make_location

_RULES = [
    ("pycbom.secret.private_key", "Private key header detected", "Secret Detection", "high", ["cryptoscan:KEY-001", "cryptoscan:KEY-002", "cryptoscan:KEY-003", "cryptoscan:KEY-004", "cryptoscan:KEY-005", "cryptoscan:KEY-006"]),
    ("pycbom.secret.pgp_private_key", "PGP private key block detected", "Secret Detection", "high", ["cryptoscan:KEY-005"]),
    ("pycbom.secret.jwt", "Hardcoded JWT token detected", "Secret Detection", "medium", ["cryptoscan:SECRET-JWT-001"]),
    ("pycbom.secret.jwt_secret", "Hardcoded JWT secret detected", "Secret Detection", "high", ["cryptoscan:SECRET-JWT-001"]),
    ("pycbom.secret.hardcoded_key", "Hardcoded encryption key/secret detected", "Secret Detection", "high", ["cryptoscan:SECRET-KEY-001", "cryptoscan:SECRET-HMAC-001"]),
    ("pycbom.secret.base64_key", "Base64-encoded key material detected", "Secret Detection", "medium", ["cryptoscan:SECRET-KEY-002"]),
    ("pycbom.secret.kms_aws", "AWS KMS key reference", "Crypto Service", "info", ["cryptoscan:SECRET-KMS-001"]),
    ("pycbom.secret.kms_azure", "Azure Key Vault reference", "Crypto Service", "info", ["cryptoscan:SECRET-VAULT-001"]),
    ("pycbom.secret.kms_gcp", "GCP KMS key reference", "Crypto Service", "info", ["cryptoscan:SECRET-KMS-002"]),
    ("pycbom.secret.kms_vault", "HashiCorp Vault reference", "Crypto Service", "info", ["cryptoscan:SECRET-VAULT-002"]),
]
for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language=None, category=_cat, severity=_sev, parity_refs=_parity, tags=("secret",))

_PRIVATE_KEY_HEADERS = [
    ("-----BEGIN RSA PRIVATE KEY-----", "RSA private key header"),
    ("-----BEGIN EC PRIVATE KEY-----", "EC private key header"),
    ("-----BEGIN DSA PRIVATE KEY-----", "DSA private key header"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key header"),
    ("-----BEGIN PRIVATE KEY-----", "PKCS#8 private key header"),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "encrypted PKCS#8 private key header"),
    ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "PGP private key block"),
]

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}\b")
_JWT_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:JWT|TOKEN|SIGNING)[A-Z0-9_]*(?:SECRET|KEY|PASSWORD)[A-Z0-9_]*)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b(
      [A-Z0-9_]*(?:SECRET_KEY|ENCRYPTION_KEY|AES_KEY|HMAC_SECRET|HMAC_KEY|API_SECRET|PASSWORD|PASSWD|PRIVATE_KEY|MASTER_KEY|SIGNING_KEY|JWT_SECRET)[A-Z0-9_]*
    )\s*[:=]\s*(['"])([^'"\s]{8,})\2
    """
)
_B64_BLOB_RE = re.compile(r"(?i)\b(b64decode|base64_decode|from_base64|atob)\s*\(\s*['\"]([A-Za-z0-9+/=_-]{32,})['\"]")
_ARN_KMS_RE = re.compile(r"\barn:aws:kms:[a-z0-9-]+:\d{12}:key/[0-9a-fA-F-]{36}\b")
_AZURE_KV_RE = re.compile(r"https://[A-Za-z0-9-]+\.vault\.azure\.net/(?:secrets|certificates|keys)/[A-Za-z0-9-]+")
_GCP_KMS_RE = re.compile(r"\bprojects/[A-Za-z0-9_-]+/locations/[A-Za-z0-9_-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+\b")
_VAULT_RE = re.compile(r"\bvault:v\d+:[A-Za-z0-9+/=_-]{16,}|\b(?:secret|transit)/data/[A-Za-z0-9/_-]+")

_PLACEHOLDER_PREFIXES = ("example", "changeme", "placeholder", "your_", "your-", "dummy", "test_secret", "test-secret", "xxx", "<", "${", "%(", "null", "none", "password1")
_PLACEHOLDER_EXACT = {"12345678", "123456789", "password", "password1", "secret", "changeme"}


def _is_placeholder(value: str) -> bool:
    v = (value or "").strip().lower()
    if not v:
        return True
    if v in _PLACEHOLDER_EXACT:
        return True
    if any(v.startswith(p) for p in _PLACEHOLDER_PREFIXES):
        return True
    if set(v) <= set("x*0123456789"):
        return True
    return False


def detect_secrets(ctx: DetectionContext, path: str, text: str, *, scope: str = "production") -> None:
    if not ctx.config.include_secrets or not text:
        return
    # Skip generated/vendor/docs for high-noise secret rules? Keep docs excluded for secrets.
    if scope in ("vendor", "generated"):
        return
    lines = text.splitlines()

    def line_loc(pos: int, symbol: str) -> ModelLocation:
        line = text.count("\n", 0, pos) + 1
        return ModelLocation(path=path, line=line, column=1, offset=0, symbol=symbol)

    # private key headers (even inside comments are reported: an exposed key is an exposed key)
    for label, sym in _PRIVATE_KEY_HEADERS:
        for m in re.finditer(re.escape(label), text):
            is_pgp = "PGP" in label
            ctx.add_finding(
                rule_id="pycbom.secret.pgp_private_key" if is_pgp else "pycbom.secret.private_key",
                title=sym,
                message=f"{sym} detected (private key material; value redacted)",
                category="Secret Detection", severity="high", confidence="high",
                evidence_kind="pem-block", location=line_loc(m.start(), sym),
                remediation="Remove private keys from source control and rotate them.",
                tags=("secret", "private-key"),
            )
    # JWT tokens
    for m in _JWT_RE.finditer(text):
        ctx.add_finding(
            rule_id="pycbom.secret.jwt", title="JWT token in source",
            message="Hardcoded JWT token detected (value redacted)",
            category="Secret Detection", severity="medium", confidence="medium",
            evidence_kind="string-literal", location=line_loc(m.start(), "JWT"),
            tags=("secret", "jwt"),
        )
    # JWT secret assignments
    for m in _JWT_SECRET_RE.finditer(text):
        val = m.group(2)
        if _is_placeholder(val):
            continue
        ctx.add_finding(
            rule_id="pycbom.secret.jwt_secret", title="Hardcoded JWT secret",
            message=f"Hardcoded JWT secret assignment {m.group(1)} (value redacted)",
            category="Secret Detection", severity="high", confidence="medium",
            evidence_kind="string-literal", location=line_loc(m.start(), m.group(1)),
            tags=("secret", "jwt"),
        )
    # generic hardcoded secret assignments
    for m in _SECRET_ASSIGN_RE.finditer(text):
        name, val = m.group(1), m.group(3)
        if _is_placeholder(val):
            continue
        # skip obvious non-secrets like os.environ.get(...) (regex requires quoted literal so fine)
        if len(val) < 8:
            continue
        ctx.add_finding(
            rule_id="pycbom.secret.hardcoded_key", title="Hardcoded key/secret",
            message=f"Hardcoded secret-like value assigned to {name} (value redacted)",
            category="Secret Detection", severity="high", confidence="medium",
            evidence_kind="string-literal", location=line_loc(m.start(), name),
            remediation="Move secrets to a secret manager or environment variables and rotate.",
            tags=("secret",),
        )
    # base64 key blobs
    for m in _B64_BLOB_RE.finditer(text):
        blob = m.group(2)
        try:
            import base64 as _b64
            raw = _b64.b64decode(blob + "=" * (-len(blob) % 4))
        except Exception:
            continue
        if len(raw) in (16, 24, 32, 48, 64) or (32 <= len(raw) <= 200 and _looks_random(raw)):
            ctx.add_finding(
                rule_id="pycbom.secret.base64_key", title="Base64-encoded key material",
                message="Base64-decoded key-like value detected (value redacted)",
                category="Secret Detection", severity="medium", confidence="medium",
                evidence_kind="string-literal", location=line_loc(m.start(), "b64key"),
                tags=("secret",),
            )
    # Cloud KMS references
    for m in _ARN_KMS_RE.finditer(text):
        ctx.add_finding(
            rule_id="pycbom.secret.kms_aws", title="AWS KMS key reference",
            message="AWS KMS key reference detected", category="Crypto Service",
            severity="info", confidence="high", evidence_kind="string-literal",
            location=line_loc(m.start(), "aws-kms"), tags=("kms", "aws"),
        )
    for m in _AZURE_KV_RE.finditer(text):
        ctx.add_finding(
            rule_id="pycbom.secret.kms_azure", title="Azure Key Vault reference",
            message="Azure Key Vault reference detected", category="Crypto Service",
            severity="info", confidence="high", evidence_kind="string-literal",
            location=line_loc(m.start(), "azure-keyvault"), tags=("kms", "azure"),
        )
    for m in _GCP_KMS_RE.finditer(text):
        ctx.add_finding(
            rule_id="pycbom.secret.kms_gcp", title="GCP KMS reference",
            message="GCP KMS key reference detected", category="Crypto Service",
            severity="info", confidence="high", evidence_kind="string-literal",
            location=line_loc(m.start(), "gcp-kms"), tags=("kms", "gcp"),
        )
    for m in _VAULT_RE.finditer(text):
        ctx.add_finding(
            rule_id="pycbom.secret.kms_vault", title="HashiCorp Vault reference",
            message="HashiCorp Vault path/ciphertext reference detected", category="Crypto Service",
            severity="info", confidence="medium", evidence_kind="string-literal",
            location=line_loc(m.start(), "vault"), tags=("kms", "vault"),
        )


def _looks_random(raw: bytes) -> bool:
    if len(set(raw)) < 16:
        return False
    try:
        ascii_text = raw.decode("ascii")
        if ascii_text.isprintable() and any(ch.isalpha() for ch in ascii_text):
            # likely encoded text, not key material (unless base64-ish without spaces)
            if " " in ascii_text or len(set(raw)) < 24:
                return False
    except Exception:
        pass
    return True
