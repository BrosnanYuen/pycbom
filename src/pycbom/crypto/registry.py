"""Cryptography registry: name normalisation, OIDs, curves, strength, PQC.

The tables are loaded from ``pycbom/data`` (JSON). They are standard-derived
data: CycloneDX Cryptography Registry, NIST IR 8547 migration classes, CNSA
2.0 tables, classical security strength, and the OID table (Apache-2.0
cdxgen data — see NOTICE).
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

try:  # importlib.resources works for installed wheels; fallback for source tree
    from importlib.resources import files as _resource_files

    def _read_data(*parts: str) -> str:
        try:
            return _resource_files("pycbom").joinpath("data", *parts).read_text(encoding="utf-8")
        except Exception:
            return (Path(__file__).resolve().parent.parent / "data" / Path(*parts)).read_text(
                encoding="utf-8"
            )

except Exception:  # pragma: no cover
    def _read_data(*parts: str) -> str:
        return (Path(__file__).resolve().parent.parent / "data" / Path(*parts)).read_text(
            encoding="utf-8"
        )


def _load_json(*parts: str) -> Any:
    return json.loads(_read_data(*parts))


_COMPACT_RE = re.compile(r"[^a-z0-9]+")


def compact(value: str | None) -> str:
    return _COMPACT_RE.sub("", (value or "").lower())


def slug(value: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return s or "unknown"


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _crypto_defs() -> dict[str, Any]:
    return _load_json("schemas", "cryptography-defs.json")


@lru_cache(maxsize=1)
def algorithm_families() -> set[str]:
    schema = _load_json("schemas", "cryptography-defs.schema.json")
    try:
        return set(schema["definitions"]["algorithmFamiliesEnum"]["enum"])
    except Exception:
        return set()


@lru_cache(maxsize=1)
def elliptic_curves() -> set[str]:
    schema = _load_json("schemas", "cryptography-defs.schema.json")
    try:
        return set(schema["definitions"]["ellipticCurvesEnum"]["enum"])
    except Exception:
        return set()


@lru_cache(maxsize=1)
def oid_table() -> dict[str, dict[str, str]]:
    """Raw cdxgen OID table: table key -> {oid, description}."""
    return _load_json("crypto", "crypto-oid.json")


@lru_cache(maxsize=1)
def _oid_by_compact() -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for key, val in oid_table().items():
        if isinstance(val, dict) and val.get("oid"):
            out.setdefault(compact(key), (key, val["oid"]))
    return out


@lru_cache(maxsize=1)
def _oid_to_table() -> dict[str, str]:
    """OID -> a readable table name (prefer the shortest/simple name)."""
    out: dict[str, str] = {}
    for key, val in oid_table().items():
        if not isinstance(val, dict) or not val.get("oid"):
            continue
        oid = val["oid"]
        if oid not in out or len(key) < len(out[oid]):
            out[oid] = key
    return out


@lru_cache(maxsize=1)
def _pq_data() -> dict[str, Any]:
    raw = _load_json("crypto", "crypto-pq-algorithms.json")
    algorithms = raw.get("algorithms", [])
    by_oid: dict[str, dict] = {}
    by_compact: dict[str, dict] = {}
    by_oid = {}
    for entry in algorithms:
        oid = entry.get("oid")
        if oid:
            by_oid[oid] = entry
            by_compact.setdefault(compact(oid), entry)
        names = [
            entry.get("name"),
            entry.get("nodeType"),
            entry.get("webCryptoName"),
            entry.get("openSslName"),
            entry.get("javaName"),
            entry.get("dotNetName"),
        ]
        for name in names:
            if name:
                by_compact.setdefault(compact(name), entry)
        by_compact.setdefault(compact(entry.get("name", "").replace("-", "")), entry)
    return {"by_oid": by_oid, "by_compact": by_compact, "all": algorithms}


def pq_entry_by_oid(oid: str | None) -> dict | None:
    if not oid:
        return None
    return _pq_data()["by_oid"].get(oid)


def pq_entry_by_name(name: str | None) -> dict | None:
    c = compact(name)
    if not c:
        return None
    return _pq_data()["by_compact"].get(c)


@lru_cache(maxsize=1)
def _pq_migration() -> dict[str, Any]:
    return _load_json("crypto", "pqc-migration.json")


@lru_cache(maxsize=1)
def _cnsa_data() -> dict[str, Any]:
    return _load_json("crypto", "cnsa-algorithms.json")


@lru_cache(maxsize=1)
def _classical_strength() -> dict[str, Any]:
    return _load_json("crypto", "crypto-classical-strength.json")


@lru_cache(maxsize=1)
def _jose() -> dict[str, Any]:
    return _load_json("crypto", "jose-algorithms.json").get("algorithms", {})


@lru_cache(maxsize=1)
def trust_keys() -> list[dict[str, Any]]:
    return _load_json("crypto", "trust_keys.json").get("keys", [])


@lru_cache(maxsize=1)
def library_versions() -> list[dict[str, Any]]:
    return _load_json("crypto", "crypto-pq-library-versions.json").get("libraries", [])


@lru_cache(maxsize=1)
def runtime_api() -> list[dict[str, Any]]:
    return _load_json("crypto", "crypto-pq-runtime-api.json").get("runtimes", [])


@lru_cache(maxsize=1)
def curve_alias_map() -> dict[str, str]:
    """Map many spellings to a valid registry ellipticCurvesEnum value."""
    valid = elliptic_curves()
    out: dict[str, str] = {}
    for fam in _crypto_defs().get("ellipticCurves", []):
        family = fam.get("name")
        for curve in fam.get("curves", []):
            name = curve.get("name")
            if not name:
                continue
            full = f"{family}/{name}"
            if full in valid:
                out[compact(name)] = full
                out[compact(full)] = full
    # Common aliases; only accepted when they resolve to a valid enum entry.
    preferred = {
        "p256": "secg/secp256r1",
        "p384": "secg/secp384r1",
        "p521": "secg/secp521r1",
        "p224": "secg/secp224r1",
        "p192": "secg/secp192r1",
        "secp256r1": "secg/secp256r1",
        "prime256v1": "secg/secp256r1",
        "nistp256": "secg/secp256r1",
        "secp384r1": "secg/secp384r1",
        "nistp384": "secg/secp384r1",
        "secp521r1": "secg/secp521r1",
        "nistp521": "secg/secp521r1",
        "secp256k1": "secg/secp256k1",
        "prime239v1": "secg/prime239v1",
        "x25519": "other/Curve25519",
        "curve25519": "other/Curve25519",
        "x448": "other/Curve448",
        "curve448": "other/Curve448",
        "ed25519": "other/Ed25519",
        "ed448": "other/Ed448",
        "brainpoolp256r1": "brainpool/brainpoolP256r1",
        "brainpoolp384r1": "brainpool/brainpoolP384r1",
        "brainpoolp512r1": "brainpool/brainpoolP512r1",
        "1.2.840.10045.3.1.7": "secg/secp256r1",
        "1.3.132.0.34": "secg/secp384r1",
        "1.3.132.0.35": "secg/secp521r1",
        "1.3.132.0.10": "secg/secp256k1",
        "1.3.101.110": "other/Curve25519",
        "1.3.101.111": "other/Curve448",
        "1.3.101.112": "other/Ed25519",
        "1.3.101.113": "other/Ed448",
    }
    for k, v in preferred.items():
        if v in valid:
            out[k] = v
    return out


def canonical_curve(name: str | None) -> str | None:
    if not name:
        return None
    c = compact(name)
    if c in curve_alias_map():
        return curve_alias_map()[c]
    # try the last component for names like "nist/P-256"
    return curve_alias_map().get(compact(name.split("/")[-1]))


# ---------------------------------------------------------------------------
# OID helpers
# ---------------------------------------------------------------------------

# Hand-curated canonical metadata for the OIDs that occur in certificates,
# keys and protocol suites. Supplements the cdxgen OID table.
_SIGNATURE_OIDS: dict[str, tuple[str, str, str, str | None]] = {
    # oid -> (canonical display name, family, digest, primitive)
    "1.2.840.113549.1.1.2": ("RSASSA-PKCS1-v1_5-MD2", "RSASSA-PKCS1", "MD2", "signature"),
    "1.2.840.113549.1.1.4": ("RSASSA-PKCS1-v1_5-MD5", "RSASSA-PKCS1", "MD5", "signature"),
    "1.2.840.113549.1.1.5": ("RSASSA-PKCS1-v1_5-SHA-1", "RSASSA-PKCS1", "SHA-1", "signature"),
    "1.2.840.113549.1.1.11": ("RSASSA-PKCS1-v1_5-SHA-256", "RSASSA-PKCS1", "SHA-256", "signature"),
    "1.2.840.113549.1.1.12": ("RSASSA-PKCS1-v1_5-SHA-384", "RSASSA-PKCS1", "SHA-384", "signature"),
    "1.2.840.113549.1.1.13": ("RSASSA-PKCS1-v1_5-SHA-512", "RSASSA-PKCS1", "SHA-512", "signature"),
    "1.2.840.113549.1.1.14": ("RSASSA-PKCS1-v1_5-SHA-224", "RSASSA-PKCS1", "SHA-224", "signature"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSASSA-PSS", None, "signature"),
    # NIST id-dsa-with-sha2: 2.16.840.1.101.3.4.3.{1,2,3,4}
    "2.16.840.1.101.3.4.3.1": ("DSA-SHA-224", "DSA", "SHA-224", "signature"),
    "2.16.840.1.101.3.4.3.2": ("DSA-SHA-256", "DSA", "SHA-256", "signature"),
    "2.16.840.1.101.3.4.3.3": ("DSA-SHA-384", "DSA", "SHA-384", "signature"),
    "2.16.840.1.101.3.4.3.4": ("DSA-SHA-512", "DSA", "SHA-512", "signature"),
    # NIST id-dsa-with-sha3 / id-ecdsa-with-sha3
    "2.16.840.1.101.3.4.3.5": ("DSA-SHA3-224", "DSA", "SHA3-224", "signature"),
    "2.16.840.1.101.3.4.3.6": ("DSA-SHA3-256", "DSA", "SHA3-256", "signature"),
    "2.16.840.1.101.3.4.3.7": ("DSA-SHA3-384", "DSA", "SHA3-384", "signature"),
    "2.16.840.1.101.3.4.3.8": ("DSA-SHA3-512", "DSA", "SHA3-512", "signature"),
    "2.16.840.1.101.3.4.3.9": ("ECDSA-SHA3-224", "ECDSA", "SHA3-224", "signature"),
    "2.16.840.1.101.3.4.3.10": ("ECDSA-SHA3-256", "ECDSA", "SHA3-256", "signature"),
    "2.16.840.1.101.3.4.3.11": ("ECDSA-SHA3-384", "ECDSA", "SHA3-384", "signature"),
    "2.16.840.1.101.3.4.3.12": ("ECDSA-SHA3-512", "ECDSA", "SHA3-512", "signature"),
    "2.16.840.1.101.3.4.3.13": ("RSASSA-PKCS1-v1_5-SHA3-224", "RSASSA-PKCS1", "SHA3-224", "signature"),
    "2.16.840.1.101.3.4.3.14": ("RSASSA-PKCS1-v1_5-SHA3-256", "RSASSA-PKCS1", "SHA3-256", "signature"),
    "2.16.840.1.101.3.4.3.15": ("RSASSA-PKCS1-v1_5-SHA3-384", "RSASSA-PKCS1", "SHA3-384", "signature"),
    "2.16.840.1.101.3.4.3.16": ("RSASSA-PKCS1-v1_5-SHA3-512", "RSASSA-PKCS1", "SHA3-512", "signature"),
    "1.2.840.10045.4.1": ("ECDSA-SHA-1", "ECDSA", "SHA-1", "signature"),
    "1.2.840.10045.4.3.1": ("ECDSA-SHA-224", "ECDSA", "SHA-224", "signature"),
    "1.2.840.10045.4.3.2": ("ECDSA-SHA-256", "ECDSA", "SHA-256", "signature"),
    "1.2.840.10045.4.3.3": ("ECDSA-SHA-384", "ECDSA", "SHA-384", "signature"),
    "1.2.840.10045.4.3.4": ("ECDSA-SHA-512", "ECDSA", "SHA-512", "signature"),
    "1.2.840.10045.4.3.9": ("ECDSA-SHA3-224", "ECDSA", "SHA3-224", "signature"),
    "1.2.840.10045.4.3.10": ("ECDSA-SHA3-256", "ECDSA", "SHA3-256", "signature"),
    "1.2.840.10045.4.3.11": ("ECDSA-SHA3-384", "ECDSA", "SHA3-384", "signature"),
    "1.2.840.10045.4.3.12": ("ECDSA-SHA3-512", "ECDSA", "SHA3-512", "signature"),
    "1.2.840.10040.4.3": ("DSA-SHA-1", None, "SHA-1", "signature"),
    "1.3.101.112": ("Ed25519", "EdDSA", None, "signature"),
    "1.3.101.113": ("Ed448", "EdDSA", None, "signature"),
    "1.2.156.10197.1.501": ("SM2-SM3", None, "SM3", "signature"),
}

_KEY_OIDS: dict[str, tuple[str, str | None, str | None, str]] = {
    # oid -> (name, family, curve/None, primitive)
    "1.2.840.113549.1.1.1": ("RSA", None, None, "pke"),
    "1.2.840.113549.1.1.7": ("RSAES-OAEP", "RSAES-OAEP", None, "pke"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSASSA-PSS", None, "signature"),
    "1.2.840.10045.2.1": ("ECDSA", "ECDSA", None, "signature"),
    "1.2.840.10040.4.1": ("DSA", None, None, "signature"),
    "1.2.840.113549.1.3.1": ("DH", None, None, "key-agree"),
    "1.3.101.110": ("X25519", "ECDH", "other/Curve25519", "key-agree"),
    "1.3.101.111": ("X448", "ECDH", "other/Curve448", "key-agree"),
    "1.3.101.112": ("Ed25519", "EdDSA", "other/Ed25519", "signature"),
    "1.3.101.113": ("Ed448", "EdDSA", "other/Ed448", "signature"),
    # wolfSSL test certificates / CSRs
    "1.0.18033.2.2.7.1": ("FrodoKEM-976", None, None, "kem"),
    "1.0.18033.2.2.7.2": ("FrodoKEM-1344", None, None, "kem"),
    "1.2.156.10197.1.301": ("SM2", None, None, "signature"),
    "1.2.840.113549.1.9.16.3.18": ("ChaCha20-Poly1305", "ChaCha20", None, "ae"),
}

_DIGEST_OIDS: dict[str, str] = {
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.4": "SHA-224",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "2.16.840.1.101.3.4.2.5": "SHA-512/224",
    "2.16.840.1.101.3.4.2.6": "SHA-512/256",
    "2.16.840.1.101.3.4.2.7": "SHA3-224",
    "2.16.840.1.101.3.4.2.8": "SHA3-256",
    "2.16.840.1.101.3.4.2.9": "SHA3-384",
    "2.16.840.1.101.3.4.2.10": "SHA3-512",
    "2.16.840.1.101.3.4.2.11": "SHAKE128",
    "2.16.840.1.101.3.4.2.12": "SHAKE256",
    "1.2.840.113549.2.2": "MD2",
    "1.2.840.113549.2.4": "MD4",
    "1.3.36.3.2.2": "RIPEMD-160",
}

_CURVE_OIDS: dict[str, str] = {
    "1.2.840.10045.3.1.1": "p192",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.33": "secp224r1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
    "1.2.156.10197.1.301": "SM2",
}

_OID_TO_DIGEST = _DIGEST_OIDS


def oid_name(oid: str | None) -> str | None:
    if not oid:
        return None
    if oid in _SIGNATURE_OIDS:
        return _SIGNATURE_OIDS[oid][0]
    if oid in _KEY_OIDS:
        return _KEY_OIDS[oid][0]
    if oid in _DIGEST_OIDS:
        return _DIGEST_OIDS[oid]
    pq = pq_entry_by_oid(oid)
    if pq:
        return pq.get("name")
    return _oid_to_table().get(oid)


def curve_from_oid(oid: str | None) -> str | None:
    if not oid:
        return None
    name = _CURVE_OIDS.get(oid)
    if name:
        return canonical_curve(name)
    return None


def lookup_oid(oid: str | None, *, kind: str = "algorithm") -> dict[str, Any] | None:
    """Return canonical algorithm metadata for an OID, if known."""
    if not oid:
        return None
    pq = pq_entry_by_oid(oid)
    if pq:
        return {
            "name": pq.get("name"),
            "family": _valid_family(pq.get("family")),
            "primitive": _valid_primitive(pq.get("primitive")),
            "oid": oid,
            "parameterSetIdentifier": pq.get("parameterSet"),
            "nistQuantumSecurityLevel": pq.get("nistQuantumSecurityLevel"),
            "key_size": None,
        }
    if oid in _SIGNATURE_OIDS:
        name, family, digest, primitive = _SIGNATURE_OIDS[oid]
        return {
            "name": name,
            "family": _valid_family(family),
            "primitive": _valid_primitive(primitive),
            "oid": oid,
            "digest": digest,
            "parameterSetIdentifier": None,
            "nistQuantumSecurityLevel": None,
        }
    if oid in _KEY_OIDS:
        name, family, curve, primitive = _KEY_OIDS[oid]
        return {
            "name": name,
            "family": _valid_family(family),
            "primitive": _valid_primitive(primitive),
            "oid": oid,
            "ellipticCurve": curve,
            "parameterSetIdentifier": None,
            "nistQuantumSecurityLevel": None,
        }
    if oid in _DIGEST_OIDS:
        name = _DIGEST_OIDS[oid]
        meta = canonicalize_algorithm(name)
        meta["oid"] = oid
        return meta
    table = _oid_to_table().get(oid)
    if table:
        meta = canonicalize_algorithm(table)
        meta["oid"] = oid
        return meta
    return None


# ---------------------------------------------------------------------------
# Valid enum helpers
# ---------------------------------------------------------------------------

_VALID_PRIMITIVES = {
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke",
    "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap", "other", "unknown",
}
_VALID_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
_VALID_PADDINGS = {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"}
_VALID_FUNCTIONS = {
    "generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive",
    "sign", "verify", "encapsulate", "decapsulate", "other", "unknown",
}


def _valid_family(value: str | None) -> str | None:
    if value and value in algorithm_families():
        return value
    return None


def _valid_primitive(value: str | None) -> str | None:
    if value and value in _VALID_PRIMITIVES:
        return value
    return None


def _valid_mode(value: str | None) -> str | None:
    if value is None:
        return None
    v = str(value).lower()
    return v if v in _VALID_MODES else ("other" if v else None)


def _valid_padding(value: str | None) -> str | None:
    if value is None:
        return None
    v = str(value).lower().replace("-", "").replace("_", "")
    mapping = {
        "pkcs5": "pkcs5", "pkcs5padding": "pkcs5",
        "pkcs7": "pkcs7", "pkcs7padding": "pkcs7",
        "pkcs1": "pkcs1v15", "pkcs1v15": "pkcs1v15", "pkcs1padding": "pkcs1v15",
        "oaep": "oaep", "oaepwithsha256": "oaep",
        "pss": "other", "none": "raw", "nopadding": "raw", "raw": "raw",
    }
    return mapping.get(v, v if v in _VALID_PADDINGS else "other")


def _valid_functions(values: Any) -> list[str] | None:
    if not values:
        return None
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for v in values:
        s = str(v).lower()
        if s in _VALID_FUNCTIONS and s not in out:
            out.append(s)
    return out or None


# ---------------------------------------------------------------------------
# Canonicalisation
# ---------------------------------------------------------------------------

_DIGEST_SIZES = {
    "MD2": 128, "MD4": 128, "MD5": 128, "SHA-1": 160,
    "SHA-224": 224, "SHA-256": 256, "SHA-384": 384, "SHA-512": 512,
    "SHA-512/224": 224, "SHA-512/256": 256,
    "SHA3-224": 224, "SHA3-256": 256, "SHA3-384": 384, "SHA3-512": 512,
    "SHAKE128": 128, "SHAKE256": 256,
    "BLAKE2b-256": 256, "BLAKE2b-384": 384, "BLAKE2b-512": 512,
    "BLAKE2s-256": 256, "BLAKE3": 256, "RIPEMD-160": 160,
    "SM3": 256, "Whirlpool": 512, "SHAKE128-256": 128,
}


def _nist_level_for_classical(name: str, key_size: int | None, family: str | None) -> int | None:
    """nistQuantumSecurityLevel mirroring cdxgen's invariant-3 expectations."""
    n = name.upper()
    if n.startswith("AES"):
        bits = key_size or _digits_in(n)
        if bits in (128, 192, 256):
            return {128: 1, 192: 3, 256: 5}[bits]
        return None
    if n in ("SHA-256",):
        return 2
    if n in ("SHA-384",):
        return 4
    if n in ("SHA-512",):
        return 5
    if n.startswith("SHA3-"):
        return {"SHA3-256": 2, "SHA3-384": 4, "SHA3-512": 5}.get(n)
    if n in ("MD5", "SHA-1", "DES", "3DES", "RC4", "RC2", "MD4", "MD2"):
        return 0
    if family in ("RSASSA-PKCS1", "RSASSA-PSS", "ECDSA", "EdDSA", "ECDH", "FFDH", "RSAES-OAEP", "RSAES-PKCS1") or n.startswith((
        "RSA", "DSA", "ECDH", "ECDSA", "ED25519", "ED448", "X25519", "X448", "RSAES", "RSASSA", "DH",
    )):
        return 0
    return None


def _digits_in(text: str) -> int | None:
    m = re.search(r"(\d{3,4})", text)
    return int(m.group(1)) if m else None


def classical_security(name: str, key_size: int | None = None, curve: str | None = None) -> int | None:
    table = _classical_strength()
    n = name.upper()
    if n.startswith("AES"):
        bits = key_size or _digits_in(n)
        return bits if bits in (128, 192, 256) else None
    if "RSA" in n:
        if key_size:
            bits = key_size
        else:
            bits = _digits_in(n) or 0
        rows = {int(k): v for k, v in table.get("rsa", {}).get("modulusBits", {}).items()}
        if not bits or not rows:
            return None
        return _row_at_or_below(rows, bits)
    if n in ("DH", "FFDH", "DHE", "MQV"):
        rows = {int(k): v for k, v in table.get("ff", {}).get("modulusBits", {}).items()}
        bits = key_size or _digits_in(n)
        return _row_at_or_below(rows, bits) if bits and rows else None
    if n in ("ECDSA", "ECDH", "ECC", "EC") or curve:
        rows = {int(k): v for k, v in table.get("ec", {}).get("curveBits", {}).items()}
        bits = key_size or _curve_bits(n, curve)
        return _row_at_or_below(rows, bits) if bits and rows else None
    if n in ("ED25519", "X25519"):
        return 128
    if n in ("ED448", "X448"):
        return 224
    if n in ("SHA-256", "SHA3-256", "BLAKE2s-256", "BLAKE2b-256", "SHAKE128", "BLAKE3"):
        return 128
    if n in ("SHA-384", "SHA3-384"):
        return 192
    if n in ("SHA-512", "SHA3-512", "SHAKE256", "SHA-512/256"):
        return 256
    if n in ("SHA-224", "SHA3-224", "SHA-512/224", "SHA-1", "MD5"):
        return 112 if n.startswith("SHA") else 64
    return None


def _row_at_or_below(rows: dict[int, int], bits: int) -> int | None:
    keys = sorted(rows)
    best = None
    for k in keys:
        if k <= bits:
            best = rows[k]
    if best is None and keys:
        # first row is "<= 80" style; return the smallest bucket
        return rows[keys[0]]
    return best


def _curve_bits(name: str, curve: str | None) -> int | None:
    text = f"{name} {curve or ''}".upper()
    for label, bits in (
        ("P-521", 521), ("SECP521", 521), ("P-384", 384), ("SECP384", 384),
        ("P-256", 256), ("SECP256R1", 256), ("PRIME256V1", 256), ("SECP256K1", 256),
        ("P-224", 224), ("SECP224", 224), ("P-192", 192), ("SECP192", 192),
        ("ED25519", 256), ("X25519", 255), ("ED448", 448), ("X448", 448),
    ):
        if label in text:
            return bits
    return None


def _valid_family_or_none(value: str | None) -> str | None:
    return _valid_family(value)


_HASH_FAMILIES: list[tuple[str, str, str]] = [
    # compact name pattern logic handled in _canonical_digest
]


def _canonical_digest(raw: str) -> str | None:
    c = compact(raw)
    if not c:
        return None
    table = {
        "md2": "MD2", "md4": "MD4", "md5": "MD5",
        "sha1": "SHA-1", "sha": "SHA-1",
        "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
        "sha512224": "SHA-512/224", "sha512256": "SHA-512/256",
        "sha3224": "SHA3-224", "sha3256": "SHA3-256", "sha3384": "SHA3-384", "sha3512": "SHA3-512",
        "shake128": "SHAKE128", "shake128256": "SHAKE128", "shake256": "SHAKE256",
        "blake2b": "BLAKE2b-256", "blake2b256": "BLAKE2b-256", "blake2b512": "BLAKE2b-512",
        "blake2s": "BLAKE2s-256", "blake2s256": "BLAKE2s-256",
        "blake3": "BLAKE3",
        "ripemd160": "RIPEMD-160", "ripemd": "RIPEMD-160",
        "sm3": "SM3", "whirlpool": "Whirlpool",
    }
    if c in table:
        return table[c]
    # strip common suffixes/prefixes
    for suffix in ("digest", "hash", "withrsa", "withrsaencryption", "withdsa", "withecdsa"):
        if c.endswith(suffix) and c[: -len(suffix)] in table:
            return table[c[: -len(suffix)]]
    return None


def _canonical_digest_from_name(text: str) -> str | None:
    c = compact(text)
    if c == "sha":
        return "SHA-1"
    # longest first
    candidates = [
        ("sha3512", "SHA3-512"), ("sha3384", "SHA3-384"), ("sha3256", "SHA3-256"),
        ("sha3224", "SHA3-224"), ("sha3512224", "SHA-512/224"), ("sha3512256", "SHA-512/256"),
        ("sha512256", "SHA-512/256"), ("sha512224", "SHA-512/224"),
        ("shake128", "SHAKE128"), ("shake256", "SHAKE256"),
        ("blake2b512", "BLAKE2b-512"), ("blake2b384", "BLAKE2b-384"),
        ("blake2b", "BLAKE2b-256"), ("blake2s", "BLAKE2s-256"), ("blake3", "BLAKE3"),
        ("sha512", "SHA-512"), ("sha384", "SHA-384"), ("sha256", "SHA-256"),
        ("sha224", "SHA-224"), ("sha1", "SHA-1"), ("md5", "MD5"), ("md4", "MD4"), ("md2", "MD2"),
        ("ripemd160", "RIPEMD-160"), ("sm3", "SM3"),
    ]
    for pat, name in candidates:
        if pat in c:
            return name
    return None


def _digest_meta(name: str) -> dict[str, Any]:
    key = compact(name)
    family = None
    primitive = "hash"
    if key.startswith("sha3") or key.startswith("shake"):
        family = "SHA-3" if key.startswith("sha3") else None
        if key.startswith("shake"):
            primitive = "xof"
    elif key.startswith("sha"):
        family = "SHA-2" if key not in ("sha1", "sha") else "SHA-1"
    elif key == "md5":
        family = "MD5"
    elif key.startswith("md"):
        family = None
    elif key.startswith("blake2"):
        family = "BLAKE2"
    elif key.startswith("blake3"):
        family = "BLAKE3"
    oid = None
    for cand in (name, name.replace("-", ""), name.lower(), name.replace("-", "").lower()):
        if compact(cand) in _oid_by_compact():
            oid = _oid_by_compact()[compact(cand)][1]
            break
    # table names use sha-256 style or sha256 for sha3/shake
    fallback = {
        "md5": "md5", "md4": "md4", "sha-1": "sha-1", "sha-224": "sha-224",
        "sha-256": "sha-256", "sha-384": "sha-384", "sha-512": "sha-512",
        "sha3-224": "sha3-224", "sha3-256": "sha3-256", "sha3-384": "sha3-384",
        "sha3-512": "sha3-512", "shake128": "shake128", "shake256": "shake256",
        "blake2b-256": None, "blake2s-256": None, "blake3": None,
    }
    if not oid and name in fallback and fallback[name]:
        oid = _oid_by_compact().get(compact(fallback[name]), (None, None))[1]
    size = _DIGEST_SIZES.get(name)
    return {
        "name": name,
        "family": _valid_family(family),
        "primitive": primitive,
        "oid": oid,
        "parameterSetIdentifier": str(size) if size else None,
        "key_size": size,
        "mode": None,
        "padding": None,
        "ellipticCurve": None,
        "digest": name,
    }


def _parse_jca_transform(raw: str, key_size: int | None = None) -> dict | None:
    if "/" not in raw:
        return None
    # SHA-512/224 and SHA-512/256 are digest names, not JCA "alg/mode/padding".
    if re.fullmatch(r"(?i)\s*sha[-_]?512\s*/\s*(?:224|256)\s*", raw):
        return None
    parts = [p.strip() for p in raw.split("/") if p.strip()]
    if len(parts) < 2:
        return None
    base = parts[0]
    mode = parts[1].lower() if len(parts) > 1 else None
    padding_text = parts[2] if len(parts) > 2 else ""
    up = raw.upper()
    # RSA transformations
    if base.upper().startswith("RSA"):
        if "OAEP" in up:
            digest = _canonical_digest_from_name(padding_text) or "SHA-1"
            meta = canonicalize_algorithm("RSAES-OAEP")
            meta["padding"] = "oaep"
            meta["digest"] = digest
            if digest:
                meta["name"] = f"RSAES-OAEP-{digest}"
            return meta
        if "PSS" in up:
            digest = _canonical_digest_from_name(padding_text)
            meta = canonicalize_algorithm("RSASSA-PSS")
            meta["padding"] = "other"
            if digest:
                meta["digest"] = digest
                meta["name"] = f"RSASSA-PSS-{digest}"
            return meta
        if "PKCS1" in up or "PKCS5" in up:
            meta = canonicalize_algorithm("RSAES-PKCS1-v1_5")
            meta["padding"] = "pkcs1v15"
            return meta
    meta = canonicalize_algorithm(base, key_size=key_size)
    if mode:
        m = mode.lower()
        if m in ("ecb", "gcm", "cbc", "ctr", "ccm", "cfb", "ofb"):
            meta["mode"] = m
            base_name = meta["name"]
            if base_name.upper() == "AES" or not any(
                base_name.upper().endswith(x) for x in ("GCM", "CBC", "CTR", "CCM", "CFB", "OFB", "ECB")
            ):
                meta["name"] = f"{base_name}-{m.upper()}"
            if m in ("gcm", "ccm"):
                meta["primitive"] = "ae"
            # refresh AES OID when the name now carries bits and mode
            if meta.get("family") == "AES" and meta.get("key_size"):
                tbl = f"aes{meta['key_size']}-{m.upper()}"
                oid = _oid_by_compact().get(compact(tbl), (None, None))[1]
                if oid:
                    meta["oid"] = oid
    if padding_text:
        meta["padding"] = _valid_padding(padding_text)
    return meta




def _normalize_pqc_legacy(value: str) -> str | None:
    """Normalize legacy PQC names (Kyber/Dilithium/SPHINCS+/FN-DSA)."""
    low = (value or "").strip().lower().replace("_", "-")
    m = re.match(r"^kyber[-]?(512|768|1024)$", low)
    if m:
        return f"ML-KEM-{m.group(1)}"
    m = re.match(r"^dilithium[-]?([235])$", low)
    if m:
        return {"2": "ML-DSA-44", "3": "ML-DSA-65", "5": "ML-DSA-87"}[m.group(1)]
    if low.startswith("sphincs+"):
        s2 = re.sub(r"^sphincs\+?-?", "", low)
        m = re.match(r"(sha2|shake)?-?(128|192|256)(s|f)", s2)
        if m:
            fam = (m.group(1) or "sha2").upper()
            return f"SLH-DSA-{fam}-{m.group(2)}{m.group(3)}"
    m = re.match(r"^slh-dsa-(128|192|256)([sf])$", low)
    if m:
        return f"SLH-DSA-SHA2-{m.group(1)}{m.group(2)}"
    if low.startswith("xmss"):
        return "XMSS"
    if low.startswith(("hss", "lms")):
        return "LMS"
    m = re.match(r"^mlkem[-]?(512|768|1024)$", low)
    if m:
        return f"ML-KEM-{m.group(1)}"
    m = re.match(r"^mldsa[-]?(44|65|87)$", low)
    if m:
        return f"ML-DSA-{m.group(1)}"
    return None


def canonicalize_algorithm(
    raw: str | None,
    *,
    key_size: int | None = None,
    mode: str | None = None,
    padding: str | None = None,
    digest: str | None = None,
    curve: str | None = None,
    functions: Any = None,
) -> dict[str, Any]:
    """Return canonical algorithm metadata for a raw algorithm name."""
    if isinstance(raw, str) or raw is None:
        text = (raw or "").strip().strip("'\"").strip()
    else:
        text = str(raw).strip().strip("'\"").strip()
    if not text:
        return {
            "name": "unknown", "family": None, "primitive": None, "oid": None,
            "parameterSetIdentifier": None, "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": canonical_curve(curve),
            "digest": None, "key_size": key_size, "cryptoFunctions": _valid_functions(functions),
        }

    digest_in = _canonical_digest_from_name(digest) if digest else None

    # ElGamal: the OID table stores the lower-case key; expose the canonical spelling.
    if compact(text) in ("elgamal", "elgamalencryption"):
        return {
            "name": "ElGamal", "family": None, "primitive": None,
            "oid": "1.3.6.1.4.1.3029.1.2.1", "parameterSetIdentifier": None,
            "mode": None, "padding": None, "ellipticCurve": None,
            "digest": None, "key_size": key_size,
            **({"cryptoFunctions": _valid_functions(functions)} if functions else {}),
        }

    # OpenSSH key type spellings -> canonical algorithm names
    _low = text.lower()
    if _low in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
        return canonicalize_algorithm("RSA", key_size=key_size, functions=functions)
    if _low in ("ssh-dss", "ssh-dss-cert-v01@openssh.com"):
        return canonicalize_algorithm("DSA", key_size=key_size, functions=functions)
    if _low in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return canonicalize_algorithm("Ed25519", functions=functions)
    if _low in ("ssh-ed448",):
        return canonicalize_algorithm("Ed448", functions=functions)
    if _low.startswith("ecdsa-sha2-"):
        curve = "P-256" if "nistp256" in _low else ("P-384" if "nistp384" in _low else ("P-521" if "nistp521" in _low else None))
        return canonicalize_algorithm("ECDSA", key_size=key_size, curve=curve or curve, functions=functions)

    # FN-DSA / Composite ML-DSA (names contain "DSA" but are distinct)
    _c0 = compact(text)
    if _c0.startswith(("fndsa", "falcon")):
        return {
            "name": "FN-DSA", "family": None, "primitive": "signature", "oid": None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }
    if _c0.startswith("composite") and ("mldsa" in _c0 or "ml-dsa" in text.lower() or _c0 == "composite"):
        return {
            "name": "Composite-ML-DSA", "family": None, "primitive": "signature", "oid": None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }
    if _c0.startswith("frodokem"):
        name = "FrodoKEM-1344" if "1344" in _c0 else "FrodoKEM-976"
        return {
            "name": name, "family": None, "primitive": "kem",
            "oid": "1.0.18033.2.2.7.2" if "1344" in _c0 else "1.0.18033.2.2.7.1",
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }
    if _c0 in ("sm2", "sm2p256v1"):
        return {
            "name": "SM2", "family": None, "primitive": "signature",
            "oid": "1.2.156.10197.1.301", "parameterSetIdentifier": None,
            "mode": None, "padding": None, "ellipticCurve": None,
            "digest": None, "key_size": key_size,
        }
    if _c0.startswith("compositemlkem"):
        return {
            "name": "Composite-ML-KEM", "family": None, "primitive": "kem", "oid": None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }

    # Strip namespace-producing prefixes (module paths, library names)
    lowered = text.lower()
    for prefix in ("crypto.", "node:crypto.", "cryptography.hazmat.primitives.", "hashlib.", "hmac."):
        if lowered.startswith(prefix):
            text = text[len(prefix):]
            lowered = text.lower()

    # PQC exact match (name, aliases, OID)
    pq = _pq_data()["by_oid"].get(text) or pq_entry_by_name(text)
    if pq is None:
        _alias = _normalize_pqc_legacy(text)
        if _alias:
            pq = pq_entry_by_name(_alias) or _pq_data()["by_oid"].get(_alias)
    if pq:
        meta = {
            "name": pq.get("name"),
            "family": _valid_family(pq.get("family")),
            "primitive": _valid_primitive(pq.get("primitive")),
            "oid": pq.get("oid"),
            "parameterSetIdentifier": pq.get("parameterSet"),
            "mode": None,
            "padding": None,
            "ellipticCurve": None,
            "digest": None,
            "key_size": None,
            "nistQuantumSecurityLevel": pq.get("nistQuantumSecurityLevel"),
        }
        if functions:
            meta["cryptoFunctions"] = _valid_functions(functions)
        return meta

    # JCA transformations
    jca = _parse_jca_transform(text, key_size=key_size)
    if jca is not None:
        if functions:
            jca["cryptoFunctions"] = _valid_functions(functions)
        return jca

    c = compact(text)

    # JOSE short labels (HS256 / RS256 / ES256 / PS256) and EdDSA
    jose_short = {
        "hs256": ("HMAC", "SHA-256"), "hs384": ("HMAC", "SHA-384"), "hs512": ("HMAC", "SHA-512"),
        "rs256": ("RSASSA-PKCS1-v1_5", "SHA-256"), "rs384": ("RSASSA-PKCS1-v1_5", "SHA-384"),
        "rs512": ("RSASSA-PKCS1-v1_5", "SHA-512"),
        "ps256": ("RSASSA-PSS", "SHA-256"), "ps384": ("RSASSA-PSS", "SHA-384"),
        "ps512": ("RSASSA-PSS", "SHA-512"),
        "es256": ("ECDSA", "SHA-256"), "es384": ("ECDSA", "SHA-384"),
        "es512": ("ECDSA", "SHA-512"), "es256k": ("ECDSA", "SHA-256"),
        "eddsa": ("Ed25519", None),
    }
    if c in jose_short:
        nm, dg = jose_short[c]
        if nm == "HMAC":
            meta = canonicalize_algorithm(f"HMAC-{dg}")
        elif nm == "ECDSA":
            meta = canonicalize_algorithm(f"ECDSA-{dg}")
        elif nm == "RSASSA-PSS":
            meta = canonicalize_algorithm("RSASSA-PSS", digest=dg)
        elif nm == "Ed25519":
            meta = canonicalize_algorithm("Ed25519")
        else:
            meta = canonicalize_algorithm(f"{nm}-{dg}")
        return meta

    # --- AES -------------------------------------------------------------
    m = re.match(r"^(?:aes|rijndael|aeswrap)(?:[-_ ]?(128|192|256))?(?:[-_ ]?(ecb|cbc|ctr|gcm|ccm|cfb|ofb|xts|wrap|gmac|siv|ocb))?$", lowered)
    if m or c.startswith("aes") or c.startswith("rijndael"):
        bits = int(m.group(1)) if m and m.group(1) else key_size
        mname = (m.group(2) if m and m.group(2) else mode)
        if not m:
            dm = re.search(r"(128|192|256)", c)
            bits = key_size or (int(dm.group(1)) if dm else None)
            mm = re.search(r"(ecb|cbc|ctr|gcm|ccm|cfb|ofb|xts|wrap|gmac|siv|ocb)", c)
            mname = mode or (mm.group(1) if mm else None)
        mname = mname.lower() if mname else None
        if mname == "gcm" or mname == "ccm":
            primitive = "ae"
        else:
            primitive = "block-cipher"
        display = "AES"
        if bits:
            display += f"-{bits}"
        if mname:
            display += f"-{mname.upper()}"
        oid = None
        if bits and mname:
            tbl = f"aes{bits}-{mname.upper()}"
            oid = _oid_by_compact().get(compact(tbl), (None, None))[1]
        elif bits and not mname:
            oid = None
        if not oid and not bits and not mname:
            oid = _oid_by_compact().get("aes", (None, None))[1]
        return {
            "name": display,
            "family": _valid_family("AES"),
            "primitive": primitive,
            "oid": oid,
            "parameterSetIdentifier": str(bits) if bits else None,
            "mode": _valid_mode(mname),
            "padding": _valid_padding(padding),
            "ellipticCurve": None,
            "digest": None,
            "key_size": bits,
        }

    # --- ChaCha20 ---------------------------------------------------------
    if "chacha20poly1305" in c or "xchacha20poly1305" in c or ("chacha20" in c and "poly1305" in c):
        x = "x" if "xchacha" in c else ""
        return {
            "name": f"{x.title()}ChaCha20-Poly1305" if x else "ChaCha20-Poly1305",
            "family": _valid_family("ChaCha20"),
            "primitive": "ae",
            "oid": _oid_by_compact().get("chacha20poly1305", (None, None))[1],
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if "chacha" in c or "salsa20" in c:
        if "xsalsa20" in c:
            name = "XSalsa20-Poly1305" if "poly1305" in c else "XSalsa20"
        else:
            name = "XChaCha20" if "xchacha" in c else ("ChaCha20" if "chacha" in c else "Salsa20")
        return {
            "name": name, "family": _valid_family("ChaCha20") if "chacha" in name.lower() else None,
            "primitive": "stream-cipher", "oid": None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }

    # --- Hashes (before HMAC so hmac-sha256 doesn't look like sha256) -----
    if c.startswith("hmac") or "hmac" in c[:12] and "sha" in c or c.startswith("kmac") or c.startswith("cmac") or c == "gmac" or c.startswith("poly1305") or c.startswith("cbc-mac") or c == "cbcmac":
        if c.startswith("hmac") or ("hmac" in c and "sha" in c):
            dig = _canonical_digest_from_name(text) or digest_in
            if dig is None and "md5" in c:
                dig = "MD5"
            if dig is None and "sha1" in c:
                dig = "SHA-1"
            display = f"HMAC-{dig}" if dig else "HMAC"
            oid = None
            if dig:
                tbl = {
                    "MD5": "hmacMD5", "SHA-1": "hmacWithSHA1", "SHA-224": "hmacWithSHA224",
                    "SHA-256": "hmacWithSHA256", "SHA-384": "hmacWithSHA384", "SHA-512": "hmacWithSHA512",
                }.get(dig)
                if tbl:
                    oid = _oid_by_compact().get(compact(tbl), (None, None))[1]
            return {
                "name": display, "family": _valid_family("HMAC"), "primitive": "mac",
                "oid": oid, "parameterSetIdentifier": None, "mode": None, "padding": None,
                "ellipticCurve": None, "digest": dig, "key_size": None,
            }
        if c.startswith("kmac"):
            bits = "256" if "256" in c else ("128" if "128" in c else None)
            return {
                "name": f"KMAC{bits}" if bits else "KMAC", "family": _valid_family("KMAC") if "KMAC" in algorithm_families() else None,
                "primitive": "mac", "oid": None, "parameterSetIdentifier": bits,
                "mode": None, "padding": None, "ellipticCurve": None, "digest": None, "key_size": None,
            }
        base = "CMAC" if c.startswith("cmac") else ("GMAC" if c == "gmac" else ("Poly1305" if c.startswith("poly1305") else "CBC-MAC"))
        return {
            "name": base, "family": _valid_family(base) if base in algorithm_families() else None,
            "primitive": "mac", "oid": None, "parameterSetIdentifier": None,
            "mode": None, "padding": None, "ellipticCurve": None, "digest": None, "key_size": None,
        }

    dig = None
    if (
        c.startswith("sha") or c.startswith("md") or c.startswith("blake")
        or c.startswith("shake") or c.startswith("ripemd") or c == "sm3" or c.startswith("whirlpool")
    ) and not any(x in c for x in ("withrsa", "withdsa", "withecdsa", "withhmac")):
        dig = _canonical_digest_from_name(text)
    if dig:
        meta = _digest_meta(dig)
        if key_size is not None:
            meta["key_size"] = key_size
        return meta

    # --- KDFs --------------------------------------------------------------
    if c.startswith("pbkdf1") or c in ("pkcs12kdf", "pkcs12kdfsha1"):
        name = "PBKDF1" if c.startswith("pbkdf1") else "PKCS12-KDF"
        dig = _canonical_digest_from_name(text) or digest_in
        return {
            "name": name, "family": None, "primitive": "kdf", "oid": None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": dig, "key_size": None,
        }
    if c.startswith("pbkdf2") or c == "pbkdf":
        dig = _canonical_digest_from_name(text) or digest_in
        return {
            "name": "PBKDF2", "family": _valid_family("PBKDF2"), "primitive": "kdf",
            "oid": _oid_by_compact().get("pbkdf2", (None, None))[1],
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": dig, "key_size": None,
        }
    if c.startswith("hkdf"):
        dig = _canonical_digest_from_name(text) or digest_in
        return {
            "name": "HKDF", "family": _valid_family("HKDF"), "primitive": "kdf",
            "oid": _oid_by_compact().get("hkdfWithSha256", (None, None))[1] if not dig else None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": dig, "key_size": None,
        }
    if c.startswith("scrypt"):
        return {
            # Omit algorithmFamily here: cyclonedx-cli v0.33.1's bundled 1.7 schema
            # rejects the "scrypt"/"Argon2" family enum values (family is optional).
            "name": "scrypt", "family": None, "primitive": "kdf",
            "oid": _oid_by_compact().get("scrypt", (None, None))[1],
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if c.startswith("bcrypt"):
        return {
            "name": "bcrypt", "family": _valid_family("bcrypt"), "primitive": "kdf",
            "oid": None, "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if c.startswith("argon2"):
        kind = "Argon2id" if "id" in c else ("Argon2i" if "i" in c.replace("argon2", "", 1)[:1] else "Argon2")
        return {
            "name": kind, "family": None, "primitive": "kdf",
            "oid": None, "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }

    # --- DES / 3DES / RC4 / Blowfish / others -----------------------------
    if c in ("3des", "desede", "tripledes", "tdea", "3desede", "desede3") or c.startswith("desede") or c.startswith("tripledes") or "3des" in c:
        return {
            "name": "3DES", "family": _valid_family("3DES"), "primitive": "block-cipher",
            "oid": _oid_by_compact().get("desede3cbc", (None, None))[1] or None,
            "parameterSetIdentifier": "168", "mode": _valid_mode(mode), "padding": _valid_padding(padding),
            "ellipticCurve": None, "digest": None, "key_size": 168,
        }
    if c in ("des", "desecb", "descbc") or c.startswith("des"):
        return {
            "name": "DES", "family": _valid_family("DES"), "primitive": "block-cipher",
            "oid": _oid_by_compact().get("des", (None, None))[1],
            "parameterSetIdentifier": "56", "mode": _valid_mode(mode), "padding": _valid_padding(padding),
            "ellipticCurve": None, "digest": None, "key_size": 56,
        }
    if c.startswith("rc4") or c.startswith("arc4"):
        return {
            "name": "RC4", "family": _valid_family("RC4"), "primitive": "stream-cipher",
            "oid": _oid_by_compact().get("rc4", (None, None))[1],
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if c.startswith("rc2"):
        return {
            "name": "RC2", "family": _valid_family("RC2"), "primitive": "block-cipher",
            "oid": None, "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": _valid_mode(mode), "padding": _valid_padding(padding),
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }
    if c.startswith("blowfish"):
        return {
            "name": "Blowfish", "family": _valid_family("Blowfish"), "primitive": "block-cipher",
            "oid": None, "parameterSetIdentifier": None, "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if c.startswith("camellia"):
        return {
            "name": "Camellia", "family": _valid_family("Camellia"), "primitive": "block-cipher",
            "oid": None, "parameterSetIdentifier": None, "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": None, "digest": None, "key_size": None,
        }
    if c.startswith("sm4"):
        return {
            "name": "SM4", "family": _valid_family("SM4"), "primitive": "block-cipher",
            "oid": None, "parameterSetIdentifier": "128", "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": None, "digest": None, "key_size": 128,
        }
    if c.startswith("twofish"):
        return {
            "name": "Twofish", "family": _valid_family("Twofish"), "primitive": "block-cipher",
            "oid": None, "parameterSetIdentifier": None, "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": None, "digest": None, "key_size": None,
        }
    for fam in ("SEED", "IDEA", "CAST5", "Salsa20", "Ascon"):
        if c.startswith(compact(fam)):
            return {
                "name": fam, "family": _valid_family(fam), "primitive": "block-cipher" if fam != "Salsa20" else "stream-cipher",
                "oid": None, "parameterSetIdentifier": None, "mode": _valid_mode(mode),
                "padding": _valid_padding(padding), "ellipticCurve": None, "digest": None, "key_size": None,
            }

    # --- RSA / signature names --------------------------------------------
    if "oaep" in c or c in ("rsaoaep", "rsaesoaep"):
        dt = _canonical_digest_from_name(text) or digest
        meta = {
            "name": f"RSAES-OAEP-{dt}" if dt else "RSAES-OAEP",
            "family": _valid_family("RSAES-OAEP"), "primitive": "pke",
            "oid": "1.2.840.113549.1.1.7", "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": None, "padding": "oaep", "ellipticCurve": None, "digest": dt, "key_size": key_size,
        }
        return meta
    if "pss" in c and "rsa" in c or c in ("rsapss", "rsassapss", "pss"):
        dt = _canonical_digest_from_name(text) or digest
        return {
            "name": f"RSASSA-PSS-{dt}" if dt else "RSASSA-PSS",
            "family": _valid_family("RSASSA-PSS"), "primitive": "signature",
            "oid": "1.2.840.113549.1.1.10", "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": None, "padding": "other", "ellipticCurve": None, "digest": dt, "key_size": key_size,
        }
    if (
        "withrsa" in c
        or (c.startswith("rs") and c[2:].isdigit())
        or c.startswith("rsassapkcs1")
        or c in ("rsassapkcs1", "rsassapkcs1v15")
    ):
        dt = _canonical_digest_from_name(text) or digest
        if dt is None:
            jose_map = {"rs256": "SHA-256", "rs384": "SHA-384", "rs512": "SHA-512", "rs1": "SHA-1"}
            dt = jose_map.get(c)
        oid = {
            "MD5": "1.2.840.113549.1.1.4", "SHA-1": "1.2.840.113549.1.1.5",
            "SHA-224": "1.2.840.113549.1.1.14", "SHA-256": "1.2.840.113549.1.1.11",
            "SHA-384": "1.2.840.113549.1.1.12", "SHA-512": "1.2.840.113549.1.1.13",
            "SHA3-224": "2.16.840.1.101.3.4.3.13", "SHA3-256": "2.16.840.1.101.3.4.3.14",
            "SHA3-384": "2.16.840.1.101.3.4.3.15", "SHA3-512": "2.16.840.1.101.3.4.3.16",
        }.get(dt or "")
        return {
            "name": f"RSASSA-PKCS1-v1_5-{dt}" if dt else "RSASSA-PKCS1-v1_5",
            "family": _valid_family("RSASSA-PKCS1"), "primitive": "signature",
            "oid": oid, "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": None, "padding": "pkcs1v15", "ellipticCurve": None, "digest": dt, "key_size": key_size,
        }
    if c in ("rsaencryption", "rsa", "rsaprivatekey", "rsapublickey") or c.startswith("rsa"):
        if key_size is None:
            dm = re.search(r"(\d{3,5})", c)
            if dm and c in (f"rsa{dm.group(1)}", f"rsapss{dm.group(1)}"):
                key_size = int(dm.group(1))
        return {
            "name": "RSA", "family": None, "primitive": "pke",
            "oid": "1.2.840.113549.1.1.1", "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": _valid_mode(mode), "padding": _valid_padding(padding),
            "ellipticCurve": None, "digest": None, "key_size": key_size,
        }

    # --- EC / DSA / EdDSA / X25519 ----------------------------------------
    if "ed25519" in c:
        return {
            "name": "Ed25519", "family": _valid_family("EdDSA"), "primitive": "signature",
            "oid": "1.3.101.112", "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": "other/Ed25519", "digest": None, "key_size": 256,
        }
    if "ed448" in c:
        return {
            "name": "Ed448", "family": _valid_family("EdDSA"), "primitive": "signature",
            "oid": "1.3.101.113", "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": "other/Ed448", "digest": None, "key_size": 448,
        }
    if "x25519" in c or "curve25519" in c:
        return {
            "name": "X25519", "family": _valid_family("ECDH"), "primitive": "key-agree",
            "oid": "1.3.101.110", "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": "other/Curve25519", "digest": None, "key_size": 255,
        }
    if "x448" in c or "curve448" in c:
        return {
            "name": "X448", "family": _valid_family("ECDH"), "primitive": "key-agree",
            "oid": "1.3.101.111", "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": "other/Curve448", "digest": None, "key_size": 448,
        }
    if "ecdsa" in c or c.startswith("ec") and ("ecdsa" in c or "sha" in c or c in ("ec", "ecc", "ecpublickey")):
        dt = _canonical_digest_from_name(text) or digest
        jose_map = {"es256": "SHA-256", "es384": "SHA-384", "es512": "SHA-512", "es256k": "SHA-256"}
        if dt is None:
            dt = jose_map.get(c)
        oid = {
            "SHA-1": "1.2.840.10045.4.1", "SHA-224": "1.2.840.10045.4.3.1",
            "SHA-256": "1.2.840.10045.4.3.2", "SHA-384": "1.2.840.10045.4.3.3",
            "SHA-512": "1.2.840.10045.4.3.4",
        }.get(dt or "")
        return {
            "name": f"ECDSA-{dt}" if dt else "ECDSA",
            "family": _valid_family("ECDSA"), "primitive": "signature",
            "oid": oid, "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": canonical_curve(curve) or canonical_curve(text),
            "digest": dt, "key_size": key_size or _curve_bits("", curve),
        }
    if "ecdh" in c or c in ("ec", "ecc", "ecpublickey"):
        cv = canonical_curve(curve) or canonical_curve(text)
        return {
            "name": "ECDH", "family": _valid_family("ECDH"), "primitive": "key-agree",
            "oid": _oid_by_compact().get("idecdh", (None, None))[1] if not cv else None,
            "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": cv, "digest": None,
            "key_size": key_size or _curve_bits("", curve),
        }
    if "dsa" in c:
        dt = _canonical_digest_from_name(text) or digest
        return {
            "name": f"DSA-{dt}" if dt else "DSA", "family": None, "primitive": "signature",
            "oid": None, "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": None, "padding": None, "ellipticCurve": None, "digest": dt, "key_size": key_size,
        }
    if c.startswith("dh") or "diffie" in c or c.startswith("ffdh"):
        return {
            "name": "DH", "family": _valid_family("FFDH"), "primitive": "key-agree",
            "oid": None, "parameterSetIdentifier": str(key_size) if key_size else None,
            "mode": None, "padding": None, "ellipticCurve": None, "digest": None,
            "key_size": key_size or _digits_in(text),
        }
    if c in ("combiner", "hybrid"):
        return {
            "name": "combiner", "family": None, "primitive": "combiner",
            "oid": None, "parameterSetIdentifier": None, "mode": None, "padding": None,
            "ellipticCurve": None, "digest": None, "key_size": None,
        }

    # --- fallback: lookup OID table by compact spelling --------------------
    if c in _oid_by_compact():
        table_name, oid = _oid_by_compact()[c]
        # try canonicalise table name without risking recursion loops
        if compact(table_name) != c:
            meta = canonicalize_algorithm(table_name)
            meta["oid"] = meta.get("oid") or oid
            return meta
        return {
            "name": table_name, "family": None, "primitive": None, "oid": oid,
            "parameterSetIdentifier": None, "mode": _valid_mode(mode),
            "padding": _valid_padding(padding), "ellipticCurve": canonical_curve(curve),
            "digest": None, "key_size": key_size,
        }

    # Unknown name: keep the cleaned display name, no invented families.
    display = raw.strip().replace("_", "-")
    return {
        "name": display or "unknown", "family": None, "primitive": None, "oid": None,
        "parameterSetIdentifier": None, "mode": _valid_mode(mode),
        "padding": _valid_padding(padding), "ellipticCurve": canonical_curve(curve),
        "digest": digest, "key_size": key_size,
    }


# ---------------------------------------------------------------------------
# JOSE labels
# ---------------------------------------------------------------------------

def expand_jose_label(label: str) -> list[dict[str, Any]]:
    """Expand a JOSE alg label (HS256, A128CBC-HS256, ...) to algorithms."""
    entry = _jose().get(str(label).upper())
    if not entry:
        return []
    out: list[dict[str, Any]] = []
    table_name = entry.get("table")
    if table_name:
        meta = lookup_oid(_oid_by_compact().get(compact(table_name), (None, None))[1]) or canonicalize_algorithm(table_name)
        op = entry.get("operation")
        if op:
            meta.setdefault("cryptoFunctions", _valid_functions([op]))
        if entry.get("ellipticCurve"):
            meta["ellipticCurve"] = canonical_curve(entry["ellipticCurve"])
        if entry.get("composite"):
            meta["compositeLabel"] = label
        out.append(meta)
        for comp in entry.get("companions", []) or []:
            cname = comp.get("table")
            cmeta = lookup_oid(_oid_by_compact().get(compact(cname), (None, None))[1]) or canonicalize_algorithm(cname)
            cop = comp.get("operation")
            if cop:
                cmeta.setdefault("cryptoFunctions", _valid_functions([cop]))
            cmeta["compositeLabel"] = label
            out.append(cmeta)
    return out


# ---------------------------------------------------------------------------
# PQC / CNSA classification
# ---------------------------------------------------------------------------

def _asset_names(meta: dict[str, Any]) -> tuple[str, str, str | None]:
    name = meta.get("name") or ""
    family = meta.get("family")
    oid = meta.get("oid")
    return compact(name), compact(family or ""), oid


def classify_pqc(meta: dict[str, Any]) -> dict[str, Any] | None:
    """Classify an algorithm/key metadata dict per NIST IR 8547 classes."""
    if not meta:
        return None
    data = _pq_migration()
    classes = data.get("classes", {})
    name_c = compact(meta.get("name"))
    family_c = compact(meta.get("family") or "")
    oid = meta.get("oid")
    key_size = meta.get("key_size")
    family_key = None  # rsa / ec / ff for minimum-size checks

    # Quantum-safe families never get a class.
    if meta.get("family") in data.get("quantumSafeFamilies", []):
        return None
    if meta.get("primitive") in data.get("unclassifiedPrimitives", []):
        return None

    match_class = None
    for cname, cdef in classes.items():
        if oid and oid in (cdef.get("oids") or {}):
            match_class = (cname, (cdef.get("oids") or {}).get(oid))
            break
        if meta.get("family") and meta["family"] in (cdef.get("families") or {}):
            match_class = (cname, (cdef.get("families") or {}).get(meta["family"]))
            break
        if name_c and name_c in (cdef.get("names") or {}):
            match_class = (cname, (cdef.get("names") or {}).get(name_c))
            break
        for nk, nv in (cdef.get("names") or {}).items():
            if name_c and (name_c == nk or name_c.startswith(nk) and len(name_c) <= len(nk) + 6):
                match_class = (cname, nv)
                break
        if match_class:
            break
    if not match_class:
        return None
    cname, size_family = match_class

    # below-minimum-strength overrides when a key size is known and too small
    minimums = data.get("minimumKeySizes", {})
    if match_class and size_family and key_size:
        min_size = minimums.get(size_family)
        if min_size and key_size < min_size:
            cdef = classes.get("below-minimum-strength", {})
            return {
                "class": "below-minimum-strength",
                "deprecatedAfter": None,
                "disallowedAfter": None,
                "transition": cdef.get("transition"),
                "source": cdef.get("source") or data.get("source", {}).get("document"),
                "replacement": _replacement(cname),
                "statement": cdef.get("statement"),
            }

    cdef = classes.get(cname, {})
    out = {
        "class": cname,
        "deprecatedAfter": cdef.get("deprecatedAfter"),
        "disallowedAfter": cdef.get("disallowedAfter"),
        "disallowedIn": cdef.get("disallowedIn"),
        "transition": cdef.get("transition"),
        "source": (cdef.get("source") or "").split(";")[0] if cdef.get("source") else data.get("source", {}).get("document"),
        "replacement": _replacement(cname),
    }
    return {k: v for k, v in out.items() if v is not None}


def _replacement(cls: str | None) -> str | None:
    if cls == "quantum-vulnerable-signature":
        return "ML-DSA-65"
    if cls == "quantum-vulnerable-key-establishment":
        return "ML-KEM-768"
    if cls == "quantum-vulnerable-public-key":
        return "ML-KEM-768"
    return None


def classify_cnsa(meta: dict[str, Any]) -> str | None:
    """Return cnsa-2.0 / cnsa-1.0 / outside-cnsa or None if unknown."""
    if not meta:
        return None
    data = _cnsa_data()
    oid = meta.get("oid")
    name_c = compact(meta.get("name"))
    family = meta.get("family")
    key_size = meta.get("key_size")
    curve = meta.get("ellipticCurve")

    threshold_key = None
    # 1. explicit algorithm oids (status rows and threshold rows)
    for row in data.get("algorithms", []):
        if row.get("oid") and oid and row["oid"] == oid:
            if row.get("status"):
                return row["status"]
            if row.get("threshold"):
                threshold_key = row["threshold"]
                break
    # 2. named algorithms (e.g. aes256 prefix, sha384, mlkem1024)
    for row in data.get("names", []) or []:
        nm = compact(row.get("name"))
        if not nm:
            continue
        if row.get("prefix"):
            if name_c.startswith(nm):
                return row.get("status")
        elif name_c == nm:
            return row.get("status")
    # 3. parameter sets (ML-KEM / ML-DSA / SLH-DSA / LMS / XMSS)
    params = meta.get("parameterSetIdentifier")
    if family:
        for row in data.get("parameterSets", []):
            if row.get("family") != family:
                continue
            ps = row.get("parameterSet")
            if ps is None:
                return row.get("status")
            p = str(params or "")
            if isinstance(ps, list):
                if p in [str(x) for x in ps]:
                    return row.get("status")
            elif p == str(ps):
                return row.get("status")
    # 4. thresholds by key family
    thresholds = data.get("thresholds", {})
    fam_key = threshold_key
    if not fam_key:
        if compact(name_c).startswith("rsa") or family in ("RSASSA-PKCS1", "RSASSA-PSS", "RSAES-OAEP"):
            fam_key = "rsa"
        elif family in ("FFDH", "DH") or compact(name_c) in ("dh", "ffdh"):
            fam_key = "ff"
        elif family in ("ECDH", "ECDSA") or curve or compact(name_c) in ("ecdsa", "ecdh"):
            fam_key = "ec-curve"
    if fam_key and fam_key in thresholds and isinstance(thresholds[fam_key], dict):
        row = thresholds[fam_key]
        if row.get("minKeySize"):
            if key_size:
                return row.get("status") if key_size >= row["minKeySize"] else row.get("belowStatus", "outside-cnsa")
        elif row.get("status"):
            return row.get("status")
    # 5. curves
    for row in data.get("curves", []):
        aliases = row.get("aliases", []) or []
        if curve and (curve == row.get("curve") or compact(curve) in [compact(a) for a in aliases]):
            return row.get("status")
        if name_c and any(compact(a) == name_c for a in aliases):
            return row.get("status")
    # 6. families
    for row in data.get("families", []):
        if family and row.get("family") == family:
            return row.get("status")
    return None
