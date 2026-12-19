"""Certificate/key container parsing: PEM, DER, PKCS#7, PKCS#12, JKS, SSH, PGP."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .der import (
    DerError,
    Node,
    children,
    decode_bit_string,
    decode_int,
    decode_oid,
    decode_string,
    decode_time,
    decode_uint,
    read_node,
    rfc3339,
)
from .pem import PemBlock, parse_pem_blocks
from .x509 import _parse_algid, parse_certificate_der, parse_name, parse_spki
from ..crypto import registry
from ..crypto.symmetric import (
    aes_cbc_decrypt, des_cbc_decrypt, pbkdf2, pkcs12_kdf, unpad_pkcs7,
)

PEM_CERT_LABELS = {"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"}
PEM_CSR_LABELS = {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}
PEM_KEY_LABELS = {
    "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
    "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PUBLIC KEY", "RSA PUBLIC KEY",
}
PEM_PGP_LABELS = {"PGP PRIVATE KEY BLOCK", "PGP PUBLIC KEY BLOCK", "PGP MESSAGE"}

SSH_KEY_TYPES = (
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
)
SSH_CERT_SUFFIX = "-cert-v01@openssh.com"


@dataclass
class ParsedCrypto:
    certs: list[dict[str, Any]] = field(default_factory=list)
    keys: list[dict[str, Any]] = field(default_factory=list)
    csrs: list[dict[str, Any]] = field(default_factory=list)
    pgp: list[dict[str, Any]] = field(default_factory=list)
    unreadable: list[dict[str, Any]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Key blobs (SSH)
# ---------------------------------------------------------------------------

def _mpint_bits(raw: bytes) -> int:
    b = raw.lstrip(b"\x00")
    if not b:
        return 0
    return int.from_bytes(b, "big").bit_length()


def parse_ssh_public_blob(blob: bytes) -> dict[str, Any] | None:
    try:
        pos = 0

        def read_str() -> bytes:
            nonlocal pos
            if pos + 4 > len(blob):
                raise ValueError("short")
            ln = struct.unpack(">I", blob[pos:pos + 4])[0]
            pos += 4
            if pos + ln > len(blob):
                raise ValueError("short")
            val = blob[pos:pos + ln]
            pos += ln
            return val

        key_type = read_str().decode("latin-1")
        base_type = key_type.replace(SSH_CERT_SUFFIX, "")
        info: dict[str, Any] = {"keyType": key_type, "format": "OpenSSH", "keySize": None, "curve": None}
        if base_type == "ssh-rsa":
            e = read_str()
            n = read_str()
            info["keySize"] = _mpint_bits(n)
            info["rsaExponent"] = int.from_bytes(e, "big") if e else None
        elif base_type == "ssh-dss":
            p = read_str()
            for _ in range(3):
                read_str()
            info["keySize"] = _mpint_bits(p)
        elif base_type.startswith("ecdsa-sha2-"):
            curve = read_str().decode("latin-1")
            point = read_str()
            info["curve"] = curve
            info["keySize"] = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve, None)
        elif base_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
            read_str()
            info["keySize"] = 256
        elif base_type == "ssh-ed448":
            read_str()
            info["keySize"] = 448
        elif "ecdsa" in base_type:
            info["keySize"] = 256
        if key_type.endswith(SSH_CERT_SUFFIX):
            try:
                read_str()  # nonce
                # read key-specific fields are already consumed before nonce? For certs the
                # nonce comes first in the blob; we re-parse the blob for cert fields.
                # Cert format: type, nonce, then key fields, serial, cert type, key id...
                info["certificate"] = True
            except Exception:
                pass
        return info
    except Exception:
        return None


def _parse_ssh_cert_blob(blob: bytes) -> dict[str, Any] | None:
    try:
        pos = 0

        def read_str() -> bytes:
            nonlocal pos
            ln = struct.unpack(">I", blob[pos:pos + 4])[0]
            pos += 4
            val = blob[pos:pos + ln]
            pos += ln
            return val

        key_type = read_str().decode("latin-1")
        nonce = read_str()
        base = key_type.replace(SSH_CERT_SUFFIX, "")
        info: dict[str, Any] = {"keyType": base, "format": "OpenSSH", "certificate": True}
        if base == "ssh-rsa":
            read_str(); n = read_str(); info["keySize"] = _mpint_bits(n)
        elif base == "ssh-dss":
            p = read_str(); info["keySize"] = _mpint_bits(p)
            for _ in range(3):
                read_str()
        elif base.startswith("ecdsa-sha2-"):
            curve = read_str().decode("latin-1"); read_str()
            info["curve"] = curve
            info["keySize"] = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve)
        elif base in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
            read_str(); info["keySize"] = 256
        serial = struct.unpack(">Q", blob[pos:pos + 8])[0]; pos += 8
        cert_type = struct.unpack(">I", blob[pos:pos + 4])[0]; pos += 4
        key_id = read_str().decode("latin-1", errors="replace")
        valid_after, valid_before = struct.unpack(">QQ", blob[pos:pos + 16]); pos += 16
        info["serial"] = serial
        info["keyId"] = key_id
        info["certType"] = "user" if cert_type == 1 else ("host" if cert_type == 2 else str(cert_type))
        info["validAfter"] = datetime.fromtimestamp(valid_after, tz=timezone.utc).isoformat() if valid_after else None
        info["validBefore"] = datetime.fromtimestamp(valid_before, tz=timezone.utc).isoformat() if valid_before else None
        return info
    except Exception:
        return None


def parse_ssh_public_text(text: str) -> list[dict[str, Any]]:
    """Parse ssh public keys / authorized_keys / known_hosts lines."""
    out: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # known_hosts lines may start with host pattern(s)
        tokens = s.split()
        for i, tok in enumerate(tokens):
            if tok.startswith(("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")) and i + 1 < len(tokens):
                b64 = tokens[i + 1]
                try:
                    blob = base64.b64decode(b64, validate=True)
                except Exception:
                    continue
                if tok.endswith(SSH_CERT_SUFFIX):
                    info = _parse_ssh_cert_blob(blob)
                else:
                    info = parse_ssh_public_blob(blob)
                if info:
                    info = dict(info)
                    info.update({
                        "kind": "public-key",
                        "line": idx,
                        "fingerprintSha256": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("="),
                        "name": f"{info.get('keyType', 'ssh')}-{info.get('keySize') or ''}".rstrip("-"),
                    })
                    out.append(info)
                break
    return out


# ---------------------------------------------------------------------------
# JKS / JCEKS
# ---------------------------------------------------------------------------

def parse_jks(data: bytes) -> dict[str, Any] | None:
    if len(data) < 12:
        return None
    magic = struct.unpack(">I", data[:4])[0]
    if magic == 0xFEEDFEED:
        fmt = "JKS"
    elif magic == 0xCECECECE:
        fmt = "JCEKS"
    else:
        return None
    result: dict[str, Any] = {
        "format": fmt, "certs": [], "privateKeyEntries": 0, "secretKeyEntries": 0,
        "complete": False, "issues": [],
    }
    try:
        version = struct.unpack(">I", data[4:8])[0]
        count = struct.unpack(">I", data[8:12])[0]
        if version not in (1, 2) or count > 100000:
            return result
        pos = 12

        def u2() -> int:
            nonlocal pos
            v = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            return v

        def u4() -> int:
            nonlocal pos
            v = struct.unpack(">I", data[pos:pos + 4])[0]
            pos += 4
            return v

        def u8() -> int:
            nonlocal pos
            pos += 8
            return 0

        def utf() -> str:
            nonlocal pos
            ln = u2()
            val = data[pos:pos + ln].decode("utf-8", errors="replace")
            pos += ln
            return val

        for _ in range(count):
            if pos >= len(data):
                break
            tag = u4()
            if tag == 1:  # private key entry
                alias = utf()
                u8()  # timestamp
                keylen = u4()
                pos += keylen
                chain_count = u4()
                result["privateKeyEntries"] += 1
                for ci in range(chain_count):
                    if version == 2:
                        ctype = utf()
                    clen = u4()
                    cbytes = data[pos:pos + clen]
                    pos += clen
                    result["certs"].append({"der": cbytes, "alias": alias, "chainIndex": ci})
            elif tag == 2:  # trusted cert
                alias = utf()
                u8()
                if version == 2:
                    ctype = utf()
                clen = u4()
                cbytes = data[pos:pos + clen]
                pos += clen
                result["certs"].append({"der": cbytes, "alias": alias, "trusted": True})
            elif tag == 3 and fmt == "JCEKS":
                alias = utf()
                u8()
                keylen = u4()
                pos += keylen
                result["secretKeyEntries"] += 1
            else:
                result["issues"].append("jks:unknown-entry")
                break
        result["complete"] = pos >= len(data) - 20 or pos <= len(data)
    except Exception:
        result["issues"].append("jks:truncated")
    return result


# ---------------------------------------------------------------------------
# PKCS#7 / PKCS#12
# ---------------------------------------------------------------------------

def parse_pkcs7_der(data: bytes) -> list[bytes]:
    """Extract certificate DER blobs from a PKCS#7/CMS SignedData."""
    certs: list[bytes] = []
    try:
        outer = read_node(data, 0)
        items = children(data, outer)
        if len(items) < 2:
            return certs
        content_type = decode_oid(data, items[0])
        if content_type != "1.2.840.113549.1.7.2":
            return certs
        explicit = items[1]
        content_items = children(data, explicit) if explicit.constructed else []
        if not content_items:
            explicit_bits = explicit.content(data)
            sd = read_node(explicit_bits, 0)
            sd_items = children(explicit_bits, sd)
            sd_data, sd_node = explicit_bits, sd
        else:
            sd_data, sd_node = data, content_items[0]
        sd_items = children(sd_data, sd_node)
        # SignedData ::= SEQUENCE {version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT, ...}
        for it in sd_items:
            if it.cls == 2 and it.tag == 0:
                for c in children(sd_data, it):
                    if c.tag == 0x10:
                        certs.append(c.raw(sd_data))
                break
    except DerError:
        return certs
    return certs


_PKCS12_PRF_HASH = {
    "SHA-1": "sha1", "SHA-224": "sha224", "SHA-256": "sha256",
    "SHA-384": "sha384", "SHA-512": "sha512",
}


def _pkcs12_try_decrypt(buf: bytes, alg_node: Node, ciphertext: bytes) -> bytes | None:
    """Decrypt an empty-password PKCS#12 EncryptedData SafeContents.

    Supports PBES2 (PBKDF2 + AES-CBC) and the legacy PKCS#12
    pbeWithSHA1And3-KeyTripleDES-CBC scheme. Returns unpadded plaintext DER bytes
    or None if unsupported/undecryptable. Never outputs secrets.
    """
    try:
        oid, params = _parse_algid(buf, alg_node)
        if oid == "1.2.840.113549.1.5.13" and params is not None:  # PBES2
            pits = children(buf, params)
            if len(pits) < 2:
                return None
            kdf_oid, kdf_params = _parse_algid(buf, pits[0])
            if kdf_oid != "1.2.840.113549.1.5.12" or kdf_params is None:
                return None
            kitems = children(buf, kdf_params)
            if len(kitems) < 2 or kitems[0].tag != 0x04 or kitems[1].tag != 0x02:
                return None
            salt = kitems[0].content(buf)
            iterations = decode_uint(buf, kitems[1])
            prf = "sha1"
            klen = None
            for it in kitems[2:]:
                if it.tag == 0x02:
                    klen = decode_uint(buf, it)
                elif it.tag == 0x10:
                    prf_oid, _ = _parse_algid(buf, it)
                    prf = _PKCS12_PRF_HASH.get(_PBKDF2_PRF_OIDS.get(prf_oid, ""), "sha1")
            enc_oid, enc_params = _parse_algid(buf, pits[1])
            cipher = _ENCRYPTION_OIDS.get(enc_oid)
            if not cipher or not cipher.startswith("AES-"):
                return None
            if enc_params is None or enc_params.tag != 0x04:
                return None
            iv = enc_params.content(buf)
            keylen = {"AES-128-CBC": 16, "AES-192-CBC": 24, "AES-256-CBC": 32}.get(cipher)
            if keylen is None:
                return None
            if klen and klen != keylen:
                keylen = int(klen)
            key = pbkdf2(b"", salt, iterations, keylen, prf)
            return unpad_pkcs7(aes_cbc_decrypt(key, iv, ciphertext), 16)
        if oid in ("1.2.840.113549.1.12.1.3", "1.2.840.113549.1.12.1.4") and params is not None:
            pits = children(buf, params)
            if len(pits) < 2 or pits[0].tag != 0x04 or pits[1].tag != 0x02:
                return None
            salt = pits[0].content(buf)
            iterations = decode_uint(buf, pits[1])
            # Empty password: PKCS#12 KDF uses an empty BMPString body.
            key = pkcs12_kdf(b"", salt, iterations, 1, 24, "sha1")
            iv = pkcs12_kdf(b"", salt, iterations, 2, 8, "sha1")
            return unpad_pkcs7(des_cbc_decrypt(key, iv, ciphertext, triple=True), 8)
    except Exception:
        return None
    return None


def _pkcs12_collect_certs(data: bytes) -> tuple[list[bytes], dict[str, Any]]:
    certs: list[bytes] = []
    info: dict[str, Any] = {}
    saw_bag = [False]

    def walk_safe_contents(seq_node: Node, buf: bytes, depth: int = 0) -> None:
        if depth > 8:
            return
        for bag in children(buf, seq_node):
            if bag.tag != 0x10:
                continue
            items = children(buf, bag)
            if not items:
                continue
            bag_oid = decode_oid(buf, items[0]) if items[0].tag == 0x06 else ""
            if bag_oid in ("1.2.840.113549.1.12.10.1.1", "1.2.840.113549.1.12.10.1.2",
                           "1.2.840.113549.1.12.10.1.3", "1.2.840.113549.1.12.10.1.6"):
                saw_bag[0] = True
            if bag_oid == "1.2.840.113549.1.12.10.1.3":  # certBag
                if len(items) >= 2 and items[1].cls == 2 and items[1].tag == 0:
                    cits = children(buf, items[1])
                    if cits:
                        cb = cits[0]
                        cbits = children(buf, cb)
                        if len(cbits) >= 2:
                            # certValue is [0] EXPLICIT OCTET STRING
                            val_node = cbits[1]
                            vbits = children(buf, val_node) if val_node.constructed else []
                            if vbits and vbits[0].tag == 0x04:
                                certs.append(vbits[0].content(buf))
                            elif val_node.tag == 0x04:
                                certs.append(val_node.content(buf))
            elif bag_oid in ("1.2.840.113549.1.12.10.1.1", "1.2.840.113549.1.12.10.1.2"):
                info["keys"] = int(info.get("keys", 0)) + 1
                if bag_oid.endswith(".2"):
                    info["encrypted"] = True
            elif bag_oid == "1.2.840.113549.1.12.10.1.6":  # safeContentsBag
                if len(items) >= 2 and items[1].cls == 2 and items[1].tag == 0:
                    sub = children(buf, items[1])
                    if sub:
                        subseq_items = children(buf, sub[0])
                        if subseq_items and subseq_items[0].tag == 0x10:
                            walk_safe_contents(subseq_items[0], buf, depth + 1)

    try:
        outer = read_node(data, 0)
        top = children(data, outer)
        if not top:
            return certs, info
        ci_node = None
        is_pfx = False
        if top[0].tag == 0x06:
            ci_node = outer
        elif len(top) >= 2 and top[0].tag == 0x02 and top[1].tag == 0x10:
            # PKCS#12 PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo, ... }
            ci_node = top[1]
            is_pfx = True
        if ci_node is None:
            return certs, info
        ci_items = children(data, ci_node)
        if not ci_items or ci_items[0].tag != 0x06:
            return certs, info
        ct = decode_oid(data, ci_items[0])
        if ct in ("1.2.840.113549.1.7.3", "1.2.840.113549.1.7.6"):  # encryptedData
            if is_pfx:
                info.update({"format": "PKCS12", "encrypted": True, "keys": 0})
            return certs, info
        if ct != "1.2.840.113549.1.7.1":  # data
            return certs, info
        if len(ci_items) < 2:
            if is_pfx:
                info.update({"format": "PKCS12", "encrypted": False, "keys": 0})
            return certs, info
        explicit = children(data, ci_items[1]) if ci_items[1].constructed else []
        if not explicit:
            return certs, info
        octet_node = explicit[0]
        if octet_node.tag != 0x04:
            return certs, info
        auth_safe_bytes = octet_node.content(data)
        auth_safe = read_node(auth_safe_bytes, 0)
        for ci in children(auth_safe_bytes, auth_safe):
            its = children(auth_safe_bytes, ci)
            if len(its) < 2:
                continue
            content_type = decode_oid(auth_safe_bytes, its[0]) if its[0].tag == 0x06 else ""
            if content_type == "1.2.840.113549.1.7.1":
                ex = children(auth_safe_bytes, its[1]) if its[1].constructed else []
                if not ex:
                    continue
                if ex[0].tag != 0x04:
                    continue
                inner_bytes = ex[0].content(auth_safe_bytes)
                inner = read_node(inner_bytes, 0)
                if inner.tag == 0x10:
                    walk_safe_contents(inner, inner_bytes)
            elif content_type in ("1.2.840.113549.1.7.3", "1.2.840.113549.1.7.6"):
                info["encrypted"] = True
                decrypted: bytes | None = None
                try:
                    ex = children(auth_safe_bytes, its[1]) if its[1].constructed else []
                    if ex:
                        ed = ex[0]
                        eits = children(auth_safe_bytes, ed)
                        eci = next((x for x in eits if x.tag == 0x10), None)
                        if eci is not None:
                            eci_items = children(auth_safe_bytes, eci)
                            alg_node = next((x for x in eci_items if x.tag == 0x10), None)
                            enc_node = eci_items[2] if len(eci_items) > 2 else None
                            if alg_node is not None and enc_node is not None:
                                decrypted = _pkcs12_try_decrypt(
                                    auth_safe_bytes, alg_node, enc_node.content(auth_safe_bytes)
                                )
                except (DerError, IndexError):
                    decrypted = None
                if decrypted:
                    try:
                        sub = read_node(decrypted, 0)
                        if sub.tag == 0x10:
                            walk_safe_contents(sub, decrypted)
                    except DerError:
                        pass
        if is_pfx or saw_bag[0] or certs or info.get("keys"):
            info.update({"format": "PKCS12", "encrypted": bool(info.get("encrypted")), "keys": int(info.get("keys", 0))})
    except (DerError, IndexError):
        pass
    return certs, info


# ---------------------------------------------------------------------------
# PGP
# ---------------------------------------------------------------------------

PGP_ALGOS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA",
             22: "EdDSA", 25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
             30: "Composite-ML-DSA", 35: "Composite-ML-KEM", 100: "Composite-ML-KEM"}


def _pgp_mpi_bits(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(buf):
        return 0, offset
    bits = struct.unpack(">H", buf[offset:offset + 2])[0]
    nbytes = (bits + 7) // 8
    return bits, offset + 2 + nbytes


def parse_pgp_packets(buf: bytes) -> list[dict[str, Any]]:
    """Minimal OpenPGP public/secret key packet parser (RFC 4880/9580)."""
    out: list[dict[str, Any]] = []
    pos = 0
    while pos < len(buf):
        try:
            b = buf[pos]
            if not (b & 0x80):
                break
            if b & 0x40:  # new format
                tag = b & 0x3F
                pos += 1
                if pos >= len(buf):
                    break
                lbyte = buf[pos]; pos += 1
                if lbyte < 192:
                    length = lbyte
                elif lbyte < 224:
                    length = ((lbyte - 192) << 8) + buf[pos] + 192
                    pos += 1
                elif lbyte == 255:
                    length = struct.unpack(">I", buf[pos:pos + 4])[0]
                    pos += 4
                else:
                    length = 1 << (lbyte & 0x1F)
            else:  # old format
                tag = (b >> 2) & 0x0F
                ltype = b & 0x03
                pos += 1
                if ltype == 0:
                    length = buf[pos]; pos += 1
                elif ltype == 1:
                    length = struct.unpack(">H", buf[pos:pos + 2])[0]; pos += 2
                elif ltype == 2:
                    length = struct.unpack(">I", buf[pos:pos + 4])[0]; pos += 4
                else:
                    length = len(buf) - pos
            body = buf[pos:pos + length]
            pos += length
            if tag in (5, 6, 7, 14) and len(body) >= 6:
                version = body[0]
                created = None
                algo = None
                if version in (2, 3):
                    created = struct.unpack(">I", body[1:5])[0]
                    algo = body[5]
                    key_off = 6
                elif version == 4:
                    created = struct.unpack(">I", body[1:5])[0]
                    algo = body[5]
                    key_off = 6
                elif version == 6:
                    created = struct.unpack(">I", body[1:5])[0]
                    algo = body[5]
                    key_off = 6
                else:
                    continue
                key_bits = None
                curve = None
                if algo in (1, 2, 3, 17):
                    # first MPI is n/p; second is e/q
                    key_bits, _ = _pgp_mpi_bits(body, key_off)
                elif algo in (18, 19, 22):
                    # OID length + OID for ECC
                    if key_off < len(body):
                        oid_len = body[key_off]
                        oid_bytes = body[key_off + 1:key_off + 1 + oid_len]
                        curve = _pgp_curve_oid(oid_bytes)
                        key_bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521, "ed25519": 256, "curve25519": 256, "ed448": 448, "x448": 448}.get(curve or "")
                if version == 4:
                    prefix = b"\x99" + struct.pack(">H", len(body))
                    fp = hashlib.sha1(prefix + body).hexdigest().upper()
                elif version == 6:
                    prefix = b"\x9b" + struct.pack(">I", len(body))
                    fp = hashlib.sha256(prefix + body).hexdigest().upper()
                else:
                    fp = None
                out.append({
                    "tag": tag,
                    "kind": "private-key" if tag in (5, 7) else "public-key",
                    "version": version,
                    "algorithm": PGP_ALGOS.get(algo) or (f"OpenPGP-{algo}" if algo is not None else None),
                    "keySize": key_bits,
                    "curve": curve,
                    "created": rfc3339(datetime.fromtimestamp(created, tz=timezone.utc)) if created else None,
                    "fingerprint": fp,
                    "keyId": fp[-16:] if fp else None,
                })
        except Exception:
            break
    return out


def _pgp_curve_oid(raw: bytes) -> str | None:
    # Try decode as DER OID body (without tag/len)
    try:
        oid = decode_oid(raw, None)  # type: ignore[arg-type]
    except Exception:
        return None
    return {
        "1.2.840.10045.3.1.7": "nistp256",
        "1.3.132.0.34": "nistp384",
        "1.3.132.0.35": "nistp521",
        "1.3.6.1.4.1.11591.15.1": "ed25519",
        "1.3.6.1.4.1.3029.1.5.1": "curve25519",
        "1.3.101.113": "ed448",
        "1.3.101.111": "x448",
    }.get(oid)


def parse_pgp_armor(text: str) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    for m in re.finditer(r"-----BEGIN PGP ([A-Z ]+)-----([\s\S]*?)-----END PGP \1-----", text):
        label = m.group(1).strip()
        body = m.group(2)
        # strip armor headers
        lines = body.splitlines()
        i = 0
        while i < len(lines):
            if lines[i].strip() == "":
                i += 1
                break
            if ":" in lines[i]:
                i += 1
            else:
                break
        b64 = "".join(
            ln.strip() for ln in lines[i:]
            if ln.strip() and not ln.strip().startswith("=")
        )
        try:
            raw = base64.b64decode(b64)
        except Exception:
            continue
        packets = parse_pgp_packets(raw)
        if packets:
            blocks.extend(packets)
    return blocks


# ---------------------------------------------------------------------------
# DER key description
# ---------------------------------------------------------------------------

def _algid_key_facts(alg_oid: str, params: Node | None, buf: bytes) -> dict[str, Any]:
    facts: dict[str, Any] = {"algorithmOid": alg_oid, "keyType": None, "keySize": None, "curve": None}
    pq = registry.pq_entry_by_oid(alg_oid)
    if pq:
        facts["keyType"] = pq.get("name")
        return facts
    if alg_oid == "1.2.840.113549.1.1.10":
        facts["keyType"] = "RSASSA-PSS"
    elif alg_oid == "1.2.840.113549.1.1.1":
        facts["keyType"] = "RSA"
    elif alg_oid == "1.2.840.10045.2.1":
        facts["keyType"] = "ECDSA"
        if params is not None and params.tag == 0x06:
            curve_oid = decode_oid(buf, params)
            facts["curveOid"] = curve_oid
            curve_name = registry.oid_name(curve_oid) or registry._CURVE_OIDS.get(curve_oid)
            facts["curve"] = curve_name
            facts["curveRegistry"] = registry.curve_from_oid(curve_oid) or registry.canonical_curve(curve_name)
    elif alg_oid == "1.2.840.10040.4.1":
        facts["keyType"] = "DSA"
    elif alg_oid == "1.2.840.113549.1.3.1":
        facts["keyType"] = "DH"
    elif alg_oid == "1.3.101.110":
        facts["keyType"] = "X25519"; facts["keySize"] = 256
    elif alg_oid == "1.3.101.111":
        facts["keyType"] = "X448"; facts["keySize"] = 448
    elif alg_oid == "1.3.101.112":
        facts["keyType"] = "Ed25519"; facts["keySize"] = 256
    elif alg_oid == "1.3.101.113":
        facts["keyType"] = "Ed448"; facts["keySize"] = 448
    elif alg_oid in ("1.0.18033.2.2.7.1", "1.0.18033.2.2.7.2"):
        facts["keyType"] = "FrodoKEM-976" if alg_oid.endswith(".1") else "FrodoKEM-1344"
    elif alg_oid == "1.2.156.10197.1.301":
        facts["keyType"] = "SM2"
        facts["keySize"] = 256
        facts["curve"] = "SM2"
        facts["curveRegistry"] = registry.canonical_curve("SM2") or "oscaa/SM2"
    return facts


_ENCRYPTION_OIDS = {
    "2.16.840.1.101.3.4.1.2": "AES-128-CBC", "2.16.840.1.101.3.4.1.22": "AES-192-CBC",
    "2.16.840.1.101.3.4.1.42": "AES-256-CBC", "2.16.840.1.101.3.4.1.6": "AES-128-GCM",
    "2.16.840.1.101.3.4.1.26": "AES-192-GCM", "2.16.840.1.101.3.4.1.46": "AES-256-GCM",
    "1.2.840.113549.3.7": "3DES-CBC", "1.2.840.113549.3.2": "RC2-CBC",
    "1.3.14.3.2.7": "DES-CBC",
}
_SCRYPT_KDF_OID = "1.3.6.1.4.1.11591.4.11"
_PBKDF2_PRF_OIDS = {
    "1.2.840.113549.2.7": "SHA-1", "1.2.840.113549.2.8": "SHA-224",
    "1.2.840.113549.2.9": "SHA-256", "1.2.840.113549.2.10": "SHA-384",
    "1.2.840.113549.2.11": "SHA-512",
}
# PBES1 (PKCS#5) and PKCS#12 PBE algorithms: oid -> (kdf, digest, cipher)
_PBE1_OIDS = {
    "1.2.840.113549.1.5.3": ("PBKDF1", "MD5", "DES-CBC"),
    "1.2.840.113549.1.5.4": ("PBKDF1", "MD5", "RC2-CBC"),
    "1.2.840.113549.1.5.6": ("PBKDF1", "SHA-1", "DES-CBC"),
    "1.2.840.113549.1.5.10": ("PBKDF1", "SHA-1", "RC2-CBC"),
    "1.2.840.113549.1.5.11": ("PBKDF1", "SHA-1", "RC2-CBC"),
    "1.2.840.113549.1.12.1.1": ("PKCS12-KDF", "SHA-1", "RC4"),
    "1.2.840.113549.1.12.1.2": ("PKCS12-KDF", "SHA-1", "RC4"),
    "1.2.840.113549.1.12.1.3": ("PKCS12-KDF", "SHA-1", "3DES-CBC"),
    "1.2.840.113549.1.12.1.4": ("PKCS12-KDF", "SHA-1", "3DES-CBC"),
    "1.2.840.113549.1.12.1.5": ("PKCS12-KDF", "SHA-1", "RC2-CBC"),
    "1.2.840.113549.1.12.1.6": ("PKCS12-KDF", "SHA-1", "RC2-CBC"),
}


def _describe_encrypted_pkcs8(der: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "ENCRYPTED-PKCS8", "keyEncrypted": True}
    try:
        outer = read_node(der, 0)
        items = children(der, outer)
        if items and items[0].tag == 0x10:
            aoid, aparams = _parse_algid(der, items[0])
            if aoid == "1.2.840.113549.1.5.13" and aparams is not None:  # PBES2
                pits = children(der, aparams)
                if pits and pits[0].tag == 0x10:
                    kdf_oid, kdf_params = _parse_algid(der, pits[0])
                    if kdf_oid == "1.2.840.113549.1.5.12":
                        info["kdf"] = "PBKDF2"
                        info["kdfDigest"] = "SHA-1"
                        if kdf_params is not None:
                            kitems = children(der, kdf_params)
                            # PBKDF2-params ::= SEQUENCE { salt OCTET STRING,
                            #   iterationCount INTEGER, keyLength INTEGER OPTIONAL,
                            #   prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
                            if len(kitems) >= 2 and kitems[1].tag == 0x02:
                                try:
                                    info["kdfIterations"] = str(decode_uint(der, kitems[1]))
                                except Exception:
                                    pass
                            for it in kitems[2:]:
                                if it.tag == 0x10:
                                    prf_oid, _ = _parse_algid(der, it)
                                    if prf_oid in _PBKDF2_PRF_OIDS:
                                        info["kdfDigest"] = _PBKDF2_PRF_OIDS[prf_oid]
                                    break
                    elif kdf_oid == _SCRYPT_KDF_OID:
                        info["kdf"] = "scrypt"
                        if kdf_params is not None:
                            kitems = children(der, kdf_params)
                            # scrypt-params ::= SEQUENCE { salt OCTET STRING,
                            #   costParameter INTEGER, blockSize INTEGER,
                            #   parallelizationParameter INTEGER, keyLength OPTIONAL }
                            try:
                                if len(kitems) >= 4 and kitems[1].tag == 0x02:
                                    info["kdfCost"] = str(decode_uint(der, kitems[1]))
                                if len(kitems) >= 4 and kitems[2].tag == 0x02:
                                    info["kdfBlockSize"] = str(decode_uint(der, kitems[2]))
                                if len(kitems) >= 4 and kitems[3].tag == 0x02:
                                    info["kdfParallelization"] = str(decode_uint(der, kitems[3]))
                            except Exception:
                                pass
                if len(pits) > 1 and pits[1].tag == 0x10:
                    enc_oid, _ = _parse_algid(der, pits[1])
                    info["cipher"] = _ENCRYPTION_OIDS.get(enc_oid, enc_oid)
            elif aoid in _ENCRYPTION_OIDS:
                info["cipher"] = _ENCRYPTION_OIDS[aoid]
            elif aoid in _PBE1_OIDS:
                kdf, digest, cipher = _PBE1_OIDS[aoid]
                info.update({"kdf": kdf, "kdfDigest": digest, "cipher": cipher})
                if aparams is not None and aparams.tag == 0x10:
                    pits = children(der, aparams)
                    if len(pits) >= 2 and pits[1].tag == 0x02:
                        try:
                            info["kdfIterations"] = str(decode_uint(der, pits[1]))
                        except Exception:
                            pass
    except DerError:
        pass
    return info


def describe_key_der(der: bytes, label: str = "", *, encrypted: bool = False) -> dict[str, Any]:
    """Describe a DER private/public key without exposing key material."""
    lab = label.upper()
    if lab in ("PUBLIC KEY", "RSA PUBLIC KEY"):
        info: dict[str, Any] = {
            "kind": "public-key",
            "format": "SPKI" if lab == "PUBLIC KEY" else "PKCS1",
            "keyEncrypted": False,
        }
    elif lab == "RSA PRIVATE KEY":
        info = {"kind": "private-key", "format": "PKCS1", "keyEncrypted": bool(encrypted)}
    elif lab == "EC PRIVATE KEY":
        info = {"kind": "private-key", "format": "SEC1", "keyEncrypted": bool(encrypted)}
    elif lab == "DSA PRIVATE KEY":
        info = {"kind": "private-key", "format": "PKCS1", "keyEncrypted": bool(encrypted)}
    elif lab == "OPENSSH PRIVATE KEY":
        info = {"kind": "private-key", "format": "OpenSSH", "keyEncrypted": bool(encrypted)}
    elif lab == "ENCRYPTED PRIVATE KEY":
        info = {"kind": "private-key", "format": "ENCRYPTED-PKCS8", "keyEncrypted": True}
    elif lab == "PRIVATE KEY":
        info = {"kind": "private-key", "format": "PKCS8", "keyEncrypted": bool(encrypted)}
    else:
        info = {"kind": "private-key", "format": "DER", "keyEncrypted": bool(encrypted)}
    try:
        if not der:
            return info
        outer = read_node(der, 0)
        if lab == "ENCRYPTED PRIVATE KEY" or encrypted and lab == "PRIVATE KEY":
            info.update(_describe_encrypted_pkcs8(der))
            return info
        if lab == "RSA PRIVATE KEY":
            info["format"] = "PKCS1"
            its = children(der, outer)
            if len(its) >= 2 and its[1].tag == 0x02:
                info["keyType"] = "RSA"
                info["keySize"] = decode_uint(der, its[1]).bit_length()
            return info
        if lab == "EC PRIVATE KEY":
            info["format"] = "SEC1"
            its = children(der, outer)
            info["keyType"] = "ECDSA"
            for it in its:
                if it.cls == 2 and it.tag == 0:
                    cits = children(der, it)
                    if cits and cits[0].tag == 0x06:
                        coid = decode_oid(der, cits[0])
                        info["curveOid"] = coid
                        info["curve"] = registry.oid_name(coid)
                        info["curveRegistry"] = registry.curve_from_oid(coid)
                        info["keySize"] = {"P-256": 256, "P-384": 384, "P-521": 521}.get(info["curve"] or "", None)
            return info
        if lab == "DSA PRIVATE KEY":
            info["format"] = "PKCS1"
            info["keyType"] = "DSA"
            its = children(der, outer)
            # DSAPrivateKey ::= SEQUENCE { version, p, q, g, pubKey, privKey }
            if len(its) >= 2 and its[1].tag == 0x02:
                info["keySize"] = decode_uint(der, its[1]).bit_length()
            return info
        if lab in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            info["kind"] = "public-key"
            info["format"] = "SPKI" if lab == "PUBLIC KEY" else "PKCS1"
            if lab == "PUBLIC KEY":
                its = children(der, outer)
                if its and its[0].tag == 0x10:
                    key = parse_spki(der, outer, der)
                    info["algorithmOid"] = key.get("algorithmOid")
                    facts = _algid_key_facts(key.get("algorithmOid", ""), None, der)
                    info.update({k: v for k, v in facts.items() if v is not None})
                    info["keySize"] = key.get("keySize")
                    info["keyName"] = key.get("keyName")
                    info["keyType"] = key.get("keyName")
                    info["spkiSha256"] = key.get("spkiSha256")
                    info["keyDerB64"] = key.get("keyDerB64")
                    info["spkiDerB64"] = key.get("spkiDerB64")
                    info["curveRegistry"] = key.get("curveRegistry")
                    info["rsaExponent"] = key.get("rsaExponent")
                    return info
            return info
        its = children(der, outer)
        # SPKI public key without label: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        if len(its) == 2 and its[0].tag == 0x10 and its[1].tag == 0x03:
            key = parse_spki(der, outer, der)
            info["kind"] = "public-key"
            info["format"] = "SPKI"
            info["algorithmOid"] = key.get("algorithmOid")
            info["keyType"] = key.get("keyName")
            info["keyName"] = key.get("keyName")
            info["keySize"] = key.get("keySize")
            info["curveOid"] = key.get("curveOid")
            info["curve"] = key.get("curve")
            info["curveRegistry"] = key.get("curveRegistry")
            info["rsaExponent"] = key.get("rsaExponent")
            info["spkiSha256"] = key.get("spkiSha256")
            info["spkiDerB64"] = key.get("spkiDerB64")
            info["keyDerB64"] = key.get("keyDerB64")
            return info
        # EncryptedPrivateKeyInfo (DER, no label): SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        if len(its) == 2 and its[0].tag == 0x10 and its[1].tag == 0x04:
            enc = _describe_encrypted_pkcs8(der)
            info.update(enc)
            info["kind"] = "private-key"
            return info
        # PKCS#8 PrivateKeyInfo: SEQUENCE {version, algid, octet string}
        if len(its) >= 3 and its[0].tag == 0x02 and its[1].tag == 0x10:
            info["format"] = "PKCS8"
            aoid, aparams = _parse_algid(der, its[1])
            facts = _algid_key_facts(aoid, aparams, der)
            info.update({k: v for k, v in facts.items() if v is not None})
            inner = its[2].content(der) if its[2].tag == 0x04 else b""
            if inner and info.get("keyType") in ("RSA", "RSASSA-PSS"):
                try:
                    ri = read_node(inner, 0)
                    rits = children(inner, ri)
                    if len(rits) >= 2 and rits[1].tag == 0x02:
                        info["keySize"] = decode_uint(inner, rits[1]).bit_length()
                except DerError:
                    pass
            if info.get("keyType") == "ECDSA" and info.get("curve") and not info.get("keySize"):
                info["keySize"] = {"P-256": 256, "P-384": 384, "P-521": 521}.get(info["curve"], None)
            return info
        # PKCS#1 RSAPublicKey without label: SEQUENCE { n INTEGER, e INTEGER }.
        # Require a plausible odd RSA exponent; DH parameters are also a pair of
        # INTEGERs but commonly have generator 2, and 3-item parameter sets are
        # not RSA keys.
        if len(its) == 2 and its[0].tag == 0x02 and its[1].tag == 0x02:
            n_bits = decode_uint(der, its[0]).bit_length()
            e_val = decode_uint(der, its[1])
            if n_bits >= 512 and (e_val == 3 or (e_val >= 17 and e_val % 2 == 1)):
                info["kind"] = "public-key"
                info["format"] = "PKCS1"
                info["keyType"] = "RSA"
                info["keySize"] = n_bits
                info["rsaExponent"] = e_val
                info["keyDerB64"] = base64.b64encode(der).decode("ascii")
                return info
            return info
        # Traditional DSA private key without label:
        # SEQUENCE { version, p, q, g, pub, priv } (6 INTEGERs)
        if len(its) == 6 and all(x.tag == 0x02 for x in its):
            info["format"] = "PKCS1"
            info["keyType"] = "DSA"
            info["keySize"] = decode_uint(der, its[1]).bit_length()
            return info
        # PKCS#1 RSAPrivateKey (no label): SEQUENCE {version, n, e, d, p, q, ...} (>=9 INTEGERs)
        if len(its) >= 9 and all(x.tag == 0x02 for x in its):
            info["format"] = "PKCS1"
            info["keyType"] = "RSA"
            info["keySize"] = decode_uint(der, its[1]).bit_length()
            return info
        # SEC1 without label: SEQUENCE {version(1), octet string, [0] params}
        if len(its) >= 2 and its[0].tag == 0x02 and its[1].tag == 0x04:
            info["format"] = "SEC1"
            info["keyType"] = "ECDSA"
            return info
    except (DerError, IndexError, ValueError):
        pass
    return info


def _parse_openssh_private(der: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"kind": "private-key", "format": "OpenSSH", "keyEncrypted": False}
    try:
        marker = b"openssh-key-v1\x00"
        if not der.startswith(marker):
            return info
        pos = len(marker)

        def read_str() -> bytes:
            nonlocal pos
            ln = struct.unpack(">I", der[pos:pos + 4])[0]
            pos += 4
            val = der[pos:pos + ln]
            pos += ln
            return val

        cipher = read_str().decode("latin-1")
        kdf = read_str().decode("latin-1")
        kdfopts = read_str()
        nkeys = struct.unpack(">I", der[pos:pos + 4])[0]
        pos += 4
        info["cipher"] = cipher
        info["kdf"] = kdf if kdf != "none" else None
        if cipher != "none":
            info["keyEncrypted"] = True
            info["format"] = "OpenSSH"
        if nkeys >= 1:
            pub = read_str()
            parsed = parse_ssh_public_blob(pub)
            if parsed:
                info["keyType"] = parsed.get("keyType")
                info["keySize"] = parsed.get("keySize")
                info["curve"] = parsed.get("curve")
    except Exception:
        pass
    return info


def _parse_csr_der(der: bytes) -> dict[str, Any] | None:
    try:
        outer = read_node(der, 0)
        its = children(der, outer)
        if len(its) < 2:
            return None
        tbs = its[0]
        tits = children(der, tbs)
        if len(tits) < 3:
            return None
        idx = 1 if tits[0].tag == 0x02 else 0
        subject = parse_name(der, tits[idx]) if tits[idx].tag == 0x10 else ""
        spki_node = tits[idx + 1] if idx + 1 < len(tits) else None
        key = parse_spki(der, spki_node, spki_node.raw(der)) if spki_node is not None else {}
        sig_oid = ""
        if len(its) > 1 and its[1].tag == 0x10:
            sig_oid, _ = _parse_algid(der, its[1])
        return {
            "subjectName": subject,
            "key": key,
            "signatureAlgorithmOid": sig_oid,
            "signatureAlgorithm": registry.lookup_oid(sig_oid) if sig_oid else None,
            "derSha256": hashlib.sha256(der).hexdigest(),
        }
    except (DerError, IndexError):
        return None


# ---------------------------------------------------------------------------
# Top-level parsing
# ---------------------------------------------------------------------------

def _explode_cert_bag(parsed: ParsedCrypto, ders: list[bytes], ext: str | None, ctx: dict[str, Any] | None = None) -> None:
    for der in ders:
        rec = parse_certificate_der(der, file_extension=ext)
        if ctx:
            rec = {**rec, **ctx}
        if rec.get("readable"):
            parsed.certs.append(rec)
        else:
            parsed.unreadable.append({
                "sha256": rec.get("derSha256") or hashlib.sha256(der).hexdigest(),
                "name": (ctx or {}).get("name") or "certificate",
                "reason": ",".join(rec.get("parseIssues") or ["malformed-encoding"]),
            })


def parse_crypto_text(text: str, path: str, ext: str | None = None) -> ParsedCrypto:
    parsed = ParsedCrypto()
    blocks = parse_pem_blocks(text)
    line_starts = [0]
    for m in re.finditer("\n", text):
        line_starts.append(m.end())

    def line_at(pos: int) -> int:
        import bisect
        return bisect.bisect_right(line_starts, pos)

    saw_pem = False
    for blk in blocks:
        label = blk.label
        line = line_at(blk.start)
        # PGP armor (-----BEGIN PGP ...-----) is not PEM/X.509; it is parsed below
        if label.upper().startswith("PGP "):
            continue
        saw_pem = True
        if blk.der is None:
            if label in PEM_CERT_LABELS or label in PEM_CSR_LABELS or label in PEM_KEY_LABELS:
                parsed.issues.append("malformed-encoding")
                parsed.unreadable.append({
                    "sha256": hashlib.sha256(blk.text.encode("utf-8", errors="replace")).hexdigest(),
                    "name": f"{label} line {line}", "reason": "malformed-encoding", "line": line,
                })
            continue
        if label in PEM_CERT_LABELS:
            if label == "TRUSTED CERTIFICATE":
                # OpenSSL trusted cert: first DER TLV is the certificate
                try:
                    node = read_node(blk.der, 0)
                    der = blk.der[:node.end]
                except DerError:
                    der = blk.der
            else:
                der = blk.der
            rec = parse_certificate_der(der, file_extension=ext)
            rec["pemLine"] = line
            rec["pemLabel"] = label
            if rec.get("readable"):
                parsed.certs.append(rec)
            else:
                parsed.unreadable.append({
                    "sha256": rec.get("derSha256") or hashlib.sha256(der).hexdigest(),
                    "name": f"certificate line {line}", "reason": ",".join(rec.get("parseIssues") or []), "line": line,
                })
        elif label in ("PKCS7", "CMS"):
            ders = parse_pkcs7_der(blk.der)
            _explode_cert_bag(parsed, ders, ext, {"pemLine": line})
        elif label in PEM_CSR_LABELS:
            csr = _parse_csr_der(blk.der)
            if csr:
                csr["pemLine"] = line
                parsed.csrs.append(csr)
        elif label in PEM_KEY_LABELS:
            if not blk.der:
                continue
            if label == "OPENSSH PRIVATE KEY":
                info = _parse_openssh_private(blk.der)
            else:
                info = describe_key_der(blk.der, label, encrypted=blk.encrypted)
            info = dict(info)
            # Unparseable public-key blocks (e.g. empty header/footer constants
            # in source code) must not be reported as private key material.
            if label in ("PUBLIC KEY", "RSA PUBLIC KEY") and not (
                info.get("keyType") or info.get("algorithmOid") or info.get("keySize")
                or info.get("spkiSha256")
            ):
                continue
            if not (info.get("keyType") or info.get("algorithmOid") or info.get("keySize")
                    or info.get("keyEncrypted") or info.get("spkiSha256")):
                continue
            # Legacy OpenSSL encrypted PEM: Proc-Type / DEK-Info headers carry the
            # symmetric cipher name in plaintext even though the key DER is encrypted.
            for hname, hval in (blk.headers or {}).items():
                if hname.lower() == "dek-info" and hval:
                    ciph = hval.split(",", 1)[0].strip()
                    clow = ciph.lower()
                    if clow.startswith("des-ede3") or clow.startswith("des3"):
                        ciph = "3DES-CBC"
                    elif clow.startswith("des"):
                        ciph = "DES-CBC"
                    elif clow.startswith("aes-"):
                        ciph = ciph.upper()
                    info["cipher"] = ciph
                    info["keyEncrypted"] = True
                    break
            info["line"] = line
            info["pemLabel"] = label
            info["encrypted"] = bool(blk.encrypted or info.get("keyEncrypted"))
            parsed.keys.append(info)
        elif label in PEM_PGP_LABELS:
            # Armored PGP inside a "-----BEGIN PGP ..." block was already matched by our PEM
            # regex if the label matches; the body is armor text, not DER.
            pass
        else:
            # Other PEM blocks (e.g. DH PARAMETERS, X509 CRL) are ignored for key output.
            pass

    # PGP armor is not standard PEM; parse separately.
    pgp_blocks = parse_pgp_armor(text)
    for p in pgp_blocks:
        parsed.pgp.append(p)

    # SSH public key lines (can appear in authorized_keys / *.pub / known_hosts or any text)
    if any(tok in text for tok in ("ssh-rsa ", "ssh-dss ", "ssh-ed25519 ", "ecdsa-sha2-", "sk-ssh-")):
        for sshk in parse_ssh_public_text(text):
            parsed.keys.append({
                **sshk,
                "kind": "public-key",
                "format": "OpenSSH",
                "keyType": sshk.get("keyType"),
                "keySize": sshk.get("keySize"),
                "line": sshk.get("line"),
                "ssh": True,
            })

    return parsed


def parse_crypto_binary(data: bytes, path: str, ext: str | None = None) -> ParsedCrypto:
    parsed = ParsedCrypto()
    if not data:
        return parsed
    # JKS / JCEKS
    jks = parse_jks(data)
    if jks is not None:
        _explode_cert_bag(parsed, [c["der"] for c in jks.get("certs", [])], ext)
        for k in range(jks.get("privateKeyEntries", 0)):
            parsed.keys.append({
                "kind": "private-key", "format": jks["format"], "keyEncrypted": True,
                "keyType": None, "line": None, "keystore": jks["format"],
            })
        if jks.get("secretKeyEntries"):
            parsed.keys.append({
                "kind": "secret-key", "format": jks["format"], "keyEncrypted": True,
                "line": None, "keystore": jks["format"],
            })
        return parsed
    if data[:1] == b"\x30":
        # X.509 certificate or concatenated DER certificate bundle (e.g. CA roots bundle.der)
        bundle: list[dict[str, Any]] = []
        bad_cert: dict[str, Any] | None = None
        off = 0
        while off < len(data):
            while off < len(data) and data[off] in (0x00, 0x09, 0x0A, 0x0D, 0x20):
                off += 1
            if off >= len(data):
                break
            try:
                node = read_node(data, off)
            except DerError:
                break
            if node.tag != 0x10:
                break
            der_slice = data[off:node.end]
            rec = parse_certificate_der(der_slice, file_extension=ext)
            if not rec.get("readable"):
                # Preserve malformed certificate files as unreadable certificate
                # entries (certificate-like TBS fields observed), while CRLs,
                # keys and parameter blobs (no tbsSha256/serial) stay ignored.
                if rec.get("tbsSha256") and rec.get("serialNumber") is not None:
                    bad_cert = rec
                break
            bundle.append(rec)
            off = node.end
        if bundle:
            parsed.certs.extend(bundle)
            return parsed
        if bad_cert is not None:
            parsed.unreadable.append({
                "sha256": bad_cert.get("derSha256") or hashlib.sha256(data).hexdigest(),
                "name": "certificate",
                "reason": ",".join(bad_cert.get("parseIssues") or ["malformed-encoding"]),
                "line": None,
            })
            return parsed
        # PKCS#12 (PFX wrapper) / ContentInfo PKCS#7
        try:
            ders12, info12 = _pkcs12_collect_certs(data)
            if info12.get("format") == "PKCS12":
                _explode_cert_bag(parsed, ders12, ext)
                nkeys = min(int(info12.get("keys", 0) or 0), 1000)
                for _ in range(nkeys):
                    parsed.keys.append({
                        "kind": "private-key", "format": "PKCS12",
                        "keyEncrypted": bool(info12.get("encrypted")),
                        "line": None, "keystore": "PKCS12",
                    })
                if nkeys == 0:
                    parsed.keys.append({
                        "kind": "other", "format": "PKCS12",
                        "keyEncrypted": bool(info12.get("encrypted")),
                        "line": None, "keystore": "PKCS12",
                    })
                return parsed
            outer = read_node(data, 0)
            items = children(data, outer)
            if items and items[0].tag == 0x06:
                ct = decode_oid(data, items[0])
                if ct == "1.2.840.113549.1.7.2":
                    _explode_cert_bag(parsed, parse_pkcs7_der(data), ext)
                    return parsed
        except DerError:
            pass
        # DER private key (PKCS#8/PKCS#1/SEC1/encrypted)
        info = describe_key_der(data, "", encrypted=False)
        if info.get("keyType") or info.get("format") in ("PKCS8", "PKCS1", "SEC1", "ENCRYPTED-PKCS8", "SPKI"):
            parsed.keys.append({**info, "line": None})
            return parsed
    # PGP binary packet stream
    if data[0] & 0x80:
        packets = parse_pgp_packets(data)
        if packets:
            parsed.pgp.extend(packets)
            return parsed
    return parsed


def parse_crypto_file(data: bytes, text: str | None, path: str, ext: str | None = None) -> ParsedCrypto:
    parsed = ParsedCrypto()
    if text is not None:
        parsed = parse_crypto_text(text, path, ext=ext)
    # Also try binary containers if the file has no PEM blocks and looks binary
    if not parsed.certs and not parsed.keys and not parsed.pgp and data[:1] in (b"\x30", b"\xfe", b"\xce") or (
        data[:1] and (data[0] & 0x80)
    ):
        if not parsed.certs and not parsed.keys and not parsed.pgp:
            parsed = parse_crypto_binary(data, path, ext=ext)
    return parsed


# ---------------------------------------------------------------------------
# JWK
# ---------------------------------------------------------------------------

def parse_jwk(obj: Any) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    if isinstance(obj, dict) and "keys" in obj and isinstance(obj["keys"], list):
        items = obj["keys"]
        jwks = True
    elif isinstance(obj, dict) and "kty" in obj:
        items = [obj]
        jwks = False
    else:
        return keys
    for item in items:
        if not isinstance(item, dict) or "kty" not in item:
            continue
        kty = item.get("kty")
        size = None
        alg_name = None
        if kty == "RSA" and item.get("n"):
            try:
                n = base64.urlsafe_b64decode(item["n"] + "=" * (-len(item["n"]) % 4))
                size = int.from_bytes(n, "big").bit_length()
            except Exception:
                pass
            alg_name = "RSA"
        elif kty == "EC":
            crv = item.get("crv")
            size = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(crv)
            alg_name = "ECDSA"
        elif kty == "OKP":
            crv = item.get("crv")
            alg_name = crv
            size = {"Ed25519": 256, "Ed448": 448, "X25519": 256, "X448": 448}.get(crv)
        elif kty == "oct":
            if item.get("k"):
                try:
                    raw = base64.urlsafe_b64decode(item["k"] + "=" * (-len(item["k"]) % 4))
                    size = len(raw) * 8
                except Exception:
                    pass
            alg_name = "secret"
        private = any(k in item for k in ("d", "p", "q", "dp", "dq", "qi", "oth")) or (
            kty == "oct" and "k" in item
        )
        keys.append({
            "kind": "private-key" if private else "public-key",
            "format": "JWK",
            "keyType": alg_name or kty,
            "kty": kty,
            "keySize": size,
            "curve": item.get("crv"),
            "kid": item.get("kid"),
            "use": item.get("use"),
            "alg": item.get("alg"),
            "privateParamsPresent": private if kty != "oct" else False,
            "source": "jwks" if jwks else "jwk",
        })
    return keys
