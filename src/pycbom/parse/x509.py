"""X.509 certificate parsing on top of the minimal DER reader."""

from __future__ import annotations

import base64
import hashlib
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
    iter_tree,
    read_node,
    rfc3339,
)
from ..crypto import registry

ATTR_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.42": "GN",
    "2.5.4.43": "initials",
    "2.5.4.45": "generationQualifier",
    "2.5.4.46": "dnQualifier",
    "2.5.4.65": "pseudonym",
    "0.9.2342.19200300.100.1.1": "UID",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.1": "emailAddress",
}

SIG_OID_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "id-RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "2.16.840.1.101.3.4.3.9": "id-ecdsa-with-sha3-224",
    "2.16.840.1.101.3.4.3.10": "id-ecdsa-with-sha3-256",
    "2.16.840.1.101.3.4.3.11": "id-ecdsa-with-sha3-384",
    "2.16.840.1.101.3.4.3.12": "id-ecdsa-with-sha3-512",
    "2.16.840.1.101.3.4.3.13": "id-rsassa-pkcs1-v1_5-with-sha3-224",
    "2.16.840.1.101.3.4.3.14": "id-rsassa-pkcs1-v1_5-with-sha3-256",
    "2.16.840.1.101.3.4.3.15": "id-rsassa-pkcs1-v1_5-with-sha3-384",
    "2.16.840.1.101.3.4.3.16": "id-rsassa-pkcs1-v1_5-with-sha3-512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

KEY_OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.10": "id-RSASSA-PSS",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10040.4.1": "id-dsa",
    "1.2.840.113549.1.3.1": "dhKeyAgreement",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

KU_BITS = [
    "digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
    "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly",
]
EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "1.3.6.1.4.1.311.10.3.4": "microsoftEncryptedFileSystem",
    "1.3.6.1.4.1.311.20.2.2": "microsoftSmartcardLogon",
}


def _hex_colons(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def parse_name(data: bytes, node: Node) -> str:
    """Format an X.501 Name as RFC 4514-like string."""
    rdns: list[str] = []
    try:
        for rdn in children(data, node):
            if not rdn.constructed:
                continue
            parts: list[str] = []
            for atv in children(data, rdn):
                if not atv.constructed:
                    continue
                vals = children(data, atv)
                if len(vals) < 2:
                    continue
                oid = decode_oid(data, vals[0])
                val_node = vals[1]
                if val_node.tag in (0x0C, 0x13, 0x16, 0x14, 0x1E, 0x1C, 0x12):
                    value = decode_string(data, val_node)
                else:
                    value = "#" + val_node.raw(data).hex()
                name = ATTR_NAMES.get(oid, oid)
                parts.append(f"{name}={value}")
            if parts:
                rdns.append("+".join(parts))
    except DerError:
        return ""
    return ", ".join(reversed(rdns))


def _parse_algid(data: bytes, node: Node) -> tuple[str, Node | None]:
    items = children(data, node)
    if not items:
        return "", None
    oid = decode_oid(data, items[0])
    params = items[1] if len(items) > 1 else None
    return oid, params


def _curve_bits(curve: str | None) -> int | None:
    if not curve:
        return None
    text = curve.upper()
    for needle, bits in (
        ("P-521", 521), ("SECP521", 521), ("P-384", 384), ("SECP384", 384),
        ("P-256", 256), ("SECP256R1", 256), ("PRIME256V1", 256), ("SECP256K1", 256),
        ("P-224", 224), ("SECP224", 224), ("P-192", 192), ("SECP192", 192),
        ("CURVE25519", 255), ("CURVE448", 448), ("ED25519", 256), ("ED448", 448),
    ):
        if needle in text:
            return bits
    return None


def _ec_key_name(curve_registry: str | None, curve_oid: str) -> str:
    if not curve_registry:
        return "ECDSA"
    name = curve_registry.split("/")[-1]
    low = name.lower()
    for pname, label in (("p-256", "ECDSA-P256"), ("p-384", "ECDSA-P384"), ("p-521", "ECDSA-P521"),
                         ("p-224", "ECDSA-P224"), ("p-192", "ECDSA-P192")):
        if low == pname or low == "secp" + pname[2:] + "r1":
            return label
    if low == "secp256r1":
        return "ECDSA-P256"
    if low == "secp384r1":
        return "ECDSA-P384"
    if low == "secp521r1":
        return "ECDSA-P521"
    return f"ECDSA-{name}"


def parse_spki(data: bytes, spki_node: Node, spki_raw: bytes) -> dict[str, Any]:
    items = children(data, spki_node)
    alg_oid, alg_params = _parse_algid(data, items[0]) if items else ("", None)
    key_bits = b""
    if len(items) > 1:
        _, key_bits = decode_bit_string(data, items[1])
    info: dict[str, Any] = {
        "algorithmOid": alg_oid,
        "keyDerB64": base64.b64encode(key_bits).decode("ascii"),
        "spkiDerB64": base64.b64encode(spki_raw).decode("ascii"),
        "spkiSha256": hashlib.sha256(spki_raw).hexdigest(),
        "keySize": None,
        "curveOid": None,
        "curve": None,
        "curveRegistry": None,
        "rsaExponent": None,
        "keyName": algs_oid_fallback_name(alg_oid),
    }
    try:
        if alg_oid == "1.2.840.113549.1.1.1" or alg_oid == "1.2.840.113549.1.1.10":
            rsa = read_node(key_bits, 0)
            ritems = children(key_bits, rsa)
            if len(ritems) >= 2 and ritems[0].tag == 0x02:
                modulus = decode_uint(key_bits, ritems[0])
                exponent = decode_uint(key_bits, ritems[1])
                bits = modulus.bit_length()
                info["keySize"] = bits
                info["rsaExponent"] = exponent
                info["keyName"] = ("RSA-PSS-" if alg_oid.endswith(".10") else "RSA-") + str(bits)
        elif alg_oid == "1.2.840.10045.2.1":
            curve_oid = ""
            if alg_params is not None and alg_params.tag == 0x06:
                curve_oid = decode_oid(data, alg_params)
            info["curveOid"] = curve_oid or None
            curve_name = registry.oid_name(curve_oid) or registry._CURVE_OIDS.get(curve_oid)
            curve_reg = registry.curve_from_oid(curve_oid) or registry.canonical_curve(curve_name)
            info["curve"] = curve_name
            info["curveRegistry"] = curve_reg
            bits = _curve_bits(curve_reg or curve_name)
            info["keySize"] = bits
            info["keyName"] = _ec_key_name(curve_reg, curve_oid)
        elif alg_oid == "1.2.840.10040.4.1":
            p_bits = None
            if alg_params is not None:
                try:
                    pitems = children(data, alg_params)
                    if pitems:
                        p_bits = decode_uint(data, pitems[0]).bit_length()
                except DerError:
                    p_bits = None
            info["keySize"] = p_bits
            info["keyName"] = f"DSA-{p_bits}" if p_bits else "DSA"
        elif alg_oid == "1.3.101.112":
            info["keySize"] = 256
            info["keyName"] = "Ed25519"
            info["curveRegistry"] = registry.canonical_curve("Ed25519")
        elif alg_oid == "1.3.101.113":
            info["keySize"] = 448
            info["keyName"] = "Ed448"
            info["curveRegistry"] = registry.canonical_curve("Ed448")
        elif alg_oid == "1.3.101.110":
            info["keySize"] = 256
            info["keyName"] = "X25519"
            info["curveRegistry"] = registry.canonical_curve("x25519")
        elif alg_oid == "1.3.101.111":
            info["keySize"] = 448
            info["keyName"] = "X448"
            info["curveRegistry"] = registry.canonical_curve("x448")
        elif alg_oid in ("1.0.18033.2.2.7.1", "1.0.18033.2.2.7.2"):
            info["keyName"] = "FrodoKEM-976" if alg_oid.endswith(".1") else "FrodoKEM-1344"
        elif alg_oid == "1.2.156.10197.1.301":
            info["keyName"] = "SM2"
            info["keySize"] = 256
            info["curve"] = "SM2"
            info["curveRegistry"] = registry.canonical_curve("SM2") or "oscaa/SM2"
        else:
            pq = registry.pq_entry_by_oid(alg_oid)
            if pq:
                info["keyName"] = pq.get("name") or pq.get("family")
            elif alg_oid.startswith("1.2.840.113549.1.3.1"):
                info["keyName"] = "DH"
            else:
                info["keyName"] = alg_oid or "unknown"
    except (DerError, IndexError, ValueError):
        pass
    return info


def algs_oid_fallback_name(oid: str) -> str:
    if oid in KEY_OID_NAMES:
        return KEY_OID_NAMES[oid]
    pq = registry.pq_entry_by_oid(oid)
    if pq:
        return pq.get("name", oid)
    return oid


def _parse_basic_constraints(data: bytes, node: Node) -> tuple[bool, int | None, str]:
    is_ca = False
    path_len = None
    try:
        items = children(data, node)
        idx = 0
        if idx < len(items) and items[idx].tag == 0x01:
            is_ca = bool(items[idx].content(data)[0]) if items[idx].content(data) else False
            idx += 1
        if idx < len(items) and items[idx].tag == 0x02:
            path_len = decode_uint(data, items[idx])
    except (DerError, IndexError):
        pass
    val = "CA:TRUE" if is_ca else "CA:FALSE"
    if path_len is not None:
        val += f", pathlen:{path_len}"
    return is_ca, path_len, val


def _parse_key_usage(data: bytes, node: Node) -> str:
    try:
        _, raw = decode_bit_string(data, node)
        bits = "".join(f"{b:08b}" for b in raw)
        names = [KU_BITS[i] for i, b in enumerate(bits) if i < len(KU_BITS) and b == "1"]
        return ", ".join(names)
    except Exception:
        return ""


def _parse_eku(data: bytes, node: Node) -> str:
    names: list[str] = []
    try:
        for child in children(data, node):
            if child.tag == 0x06:
                oid = decode_oid(data, child)
                names.append(EKU_NAMES.get(oid, oid))
    except DerError:
        pass
    return ", ".join(names)


def _parse_general_names(data: bytes, node: Node) -> list[str]:
    out: list[str] = []
    try:
        for gn in children(data, node):
            tag = gn.tag
            if gn.cls != 2:
                continue
            if tag == 2:  # dNSName
                out.append("DNS:" + gn.content(data).decode("latin-1", errors="replace"))
            elif tag == 6:  # URI
                out.append("URI:" + gn.content(data).decode("latin-1", errors="replace"))
            elif tag == 1:  # rfc822Name
                out.append("email:" + gn.content(data).decode("latin-1", errors="replace"))
            elif tag == 7:  # iPAddress
                raw = gn.content(data)
                if len(raw) == 4:
                    out.append("IP:" + ".".join(str(b) for b in raw))
                elif len(raw) == 16:
                    import ipaddress

                    out.append("IP:" + str(ipaddress.IPv6Address(raw)))
                else:
                    out.append("IP:" + raw.hex())
            elif tag == 0:  # otherName
                out.append("otherName:" + gn.content(data).hex()[:32])
    except DerError:
        pass
    return out


def _parse_aki(data: bytes, node: Node) -> str | None:
    try:
        for child in children(data, node):
            if child.cls == 2 and child.tag == 0:  # [0] keyIdentifier implicit OCTET STRING
                return _hex_colons(child.content(data))
    except DerError:
        pass
    return None


def _parse_cert_policies(data: bytes, node: Node) -> str:
    names: list[str] = []
    try:
        for info in children(data, node):
            if not info.constructed:
                continue
            its = children(data, info)
            if its and its[0].tag == 0x06:
                names.append("Policy: " + decode_oid(data, its[0]))
    except DerError:
        pass
    return ", ".join(names)


def _parse_crl_dp(data: bytes, node: Node) -> str:
    uris: list[str] = []
    for nd in iter_tree(data, node):
        if nd.tag == 6 and nd.cls == 2:
            uris.append("URI:" + nd.content(data).decode("latin-1", errors="replace"))
    return ", ".join(uris)


def _parse_aia(data: bytes, node: Node) -> str:
    parts: list[str] = []
    try:
        for ad in children(data, node):
            if not ad.constructed:
                continue
            its = children(data, ad)
            if len(its) < 2:
                continue
            method = decode_oid(data, its[0])
            uri = ""
            try:
                gn_its = children(data, its[1])
                if gn_its:
                    g = gn_its[0]
                    if g.cls == 2 and g.tag == 6:
                        uri = g.content(data).decode("latin-1", errors="replace")
            except DerError:
                pass
            label = {
                "1.3.6.1.5.5.7.48.1": "OCSP",
                "1.3.6.1.5.5.7.48.2": "CA Issuers",
            }.get(method, method)
            parts.append(f"{label} - URI:{uri}" if uri else label)
    except DerError:
        pass
    return ", ".join(parts)


def _parse_extensions(data: bytes, node: Node) -> tuple[list[dict], list[str], dict[str, Any]]:
    exts: list[dict] = []
    issues: list[str] = []
    facts: dict[str, Any] = {}
    try:
        ext_seq = None
        # [3] EXPLICIT Extensions
        for child in children(data, node):
            ext_seq = child
            break
        if ext_seq is None:
            return exts, issues, facts
        for ext in children(data, ext_seq):
            if not ext.constructed:
                continue
            items = children(data, ext)
            if len(items) < 2:
                continue
            oid = decode_oid(data, items[0])
            critical = False
            val_node = items[-1]
            if len(items) >= 3 and items[1].tag == 0x01:
                critical = bool(items[1].content(data)[0]) if items[1].content(data) else False
                val_node = items[2]
            if val_node.tag != 0x04:
                continue
            value_bytes = val_node.content(data)
            try:
                inner = read_node(value_bytes, 0)
            except DerError:
                inner = None
            common_name = None
            rendered = ""
            if oid == "2.5.29.19" and inner is not None:
                common_name = "basicConstraints"
                is_ca, plen, rendered = _parse_basic_constraints(value_bytes, inner)
                facts["isCA"] = is_ca
                facts["pathLen"] = plen
            elif oid == "2.5.29.15" and inner is not None:
                common_name = "keyUsage"
                rendered = _parse_key_usage(value_bytes, inner)
            elif oid == "2.5.29.37" and inner is not None:
                common_name = "extendedKeyUsage"
                rendered = _parse_eku(value_bytes, inner)
            elif oid == "2.5.29.17" and inner is not None:
                common_name = "subjectAlternativeName"
                rendered = ", ".join(_parse_general_names(value_bytes, inner))
            elif oid == "2.5.29.14" and inner is not None:
                common_name = "subjectKeyIdentifier"
                rendered = _hex_colons(inner.content(value_bytes))
                facts["subjectKeyId"] = rendered
            elif oid == "2.5.29.35" and inner is not None:
                common_name = "authorityKeyIdentifier"
                aki = _parse_aki(value_bytes, inner)
                rendered = aki or ""
                if aki:
                    facts["authorityKeyId"] = aki
            elif oid == "1.3.6.1.5.5.7.1.1" and inner is not None:
                common_name = "authorityInformationAccess"
                rendered = _parse_aia(value_bytes, inner)
            elif oid == "2.5.29.32" and inner is not None:
                common_name = "certificatePolicies"
                rendered = _parse_cert_policies(value_bytes, inner)
            elif oid == "2.5.29.31" and inner is not None:
                common_name = "crlDistributionPoints"
                rendered = _parse_crl_dp(value_bytes, inner)
            elif oid == "1.3.6.1.4.1.11129.2.4.2":
                common_name = "signedCertificateTimestamp"
                rendered = "present" if value_bytes else ""
            elif oid == "2.5.29.19" or oid == "2.5.29.15":
                common_name = None
            if common_name:
                exts.append({"commonExtensionName": common_name, "commonExtensionValue": rendered[:1000]})
            else:
                exts.append({
                    "customExtensionName": oid,
                    "customExtensionValue": value_bytes.hex()[:256],
                })
    except DerError:
        issues.append("invalid-extension")
    return exts, issues, facts


def _parse_validity(data: bytes, node: Node) -> tuple[str | None, str | None, list[str]]:
    issues: list[str] = []
    not_before = not_after = None
    try:
        items = children(data, node)
        if len(items) >= 2:
            not_before = rfc3339(decode_time(data, items[0]))
            not_after = rfc3339(decode_time(data, items[1]))
    except DerError:
        issues.append("malformed-validity")
    return not_before, not_after, issues


def _serial_hex(raw: bytes) -> str:
    b = raw
    if b.startswith(b"\x00") and len(b) > 1:
        b = b[1:]
    return b.hex().upper()


def parse_certificate_der(der: bytes, *, file_extension: str | None = None) -> dict[str, Any]:
    """Parse an X.509 DER certificate into a plain profile dict."""
    der_sha = hashlib.sha256(der).hexdigest()
    issues: list[str] = []
    record: dict[str, Any] = {
        "readable": False,
        "derSha256": der_sha,
        "tbsSha256": None,
        "serialNumber": None,
        "subjectName": "",
        "issuerName": "",
        "notValidBefore": None,
        "notValidAfter": None,
        "signatureAlgorithmOid": None,
        "signatureAlgorithmName": None,
        "signatureAlgorithm": None,
        "keyAlgorithm": None,
        "key": None,
        "extensions": [],
        "parseIssues": issues,
        "certificateFormat": "X.509",
        "fileExtension": file_extension,
        "isCA": False,
        "pathLen": None,
        "subjectKeyId": None,
        "authorityKeyId": None,
        "selfIssued": False,
        "role": "leaf",
    }
    try:
        outer = read_node(der, 0)
        if outer.end != len(der):
            issues.append("trailing-data")
        if not outer.constructed or outer.tag != 0x10:
            issues.append("malformed-encoding")
            return record
        parts = children(der, outer)
        if len(parts) < 3:
            issues.append("malformed-encoding")
            return record
        tbs, sig_alg, sig_val = parts[0], parts[1], parts[2]
        if tbs.tag != 0x10 or sig_alg.tag != 0x10 or sig_val.tag != 0x03:
            issues.append("malformed-encoding")
            return record
        tbs_items = children(der, tbs)
        idx = 0
        version = 1
        if tbs_items and tbs_items[0].cls == 2 and tbs_items[0].tag == 0:
            v_children = children(der, tbs_items[0])
            if v_children and v_children[0].tag == 0x02:
                version = decode_uint(der, v_children[0]) + 1
            idx = 1
        if version not in (1, 2, 3):
            issues.append("invalid-version")

        def need(i: int) -> Node:
            if i >= len(tbs_items):
                raise DerError("truncated tbsCertificate")
            return tbs_items[i]

        serial_node = need(idx); idx += 1
        serial_raw = serial_node.content(der) if serial_node.tag == 0x02 else b""
        if serial_node.tag != 0x02:
            issues.append("malformed-encoding")
            return record
        if serial_node.tag == 0x02:
            if len(serial_raw) > 1 and serial_raw[0] == 0 and not (serial_raw[1] & 0x80):
                issues.append("malformed-serial")
            record["serialNumber"] = _serial_hex(serial_raw)
        tbs_sig_node = need(idx); idx += 1
        tbs_sig_oid = None
        if tbs_sig_node.tag == 0x10:
            tbs_sig_oid, _ = _parse_algid(der, tbs_sig_node)
        issuer_node = need(idx); idx += 1
        validity_node = need(idx); idx += 1
        subject_node = need(idx); idx += 1
        spki_node = need(idx); idx += 1
        # X.509 Certificate structure requires SEQUENCE for signature, issuer,
        # validity, subject and subjectPublicKeyInfo; this rejects CRLs and
        # other arbitrary DER SEQUENCEs that share the outer container shape.
        if any(n.tag != 0x10 for n in (tbs_sig_node, issuer_node, validity_node, subject_node, spki_node)):
            issues.append("malformed-encoding")
            return record

        record["tbsSha256"] = hashlib.sha256(tbs.raw(der)).hexdigest()
        record["subjectName"] = parse_name(der, subject_node)
        record["issuerName"] = parse_name(der, issuer_node)
        nb, na, v_issues = _parse_validity(der, validity_node)
        record["notValidBefore"] = nb
        record["notValidAfter"] = na
        issues.extend(v_issues)

        spki_raw = spki_node.raw(der)
        key = parse_spki(der, spki_node, spki_raw)
        record["key"] = key
        key_oid = key.get("algorithmOid")

        # signature algorithm (outer used for verification; inner compared)
        sig_oid, _ = _parse_algid(der, sig_alg) if sig_alg.tag == 0x10 else ("", None)
        if tbs_sig_oid and sig_oid and tbs_sig_oid != sig_oid:
            issues.append("signature-algorithm-mismatch")
        record["signatureAlgorithmOid"] = sig_oid or None
        record["signatureAlgorithmName"] = SIG_OID_NAMES.get(sig_oid) or registry.oid_name(sig_oid) or sig_oid
        sig_meta = registry.lookup_oid(sig_oid) if sig_oid else None
        record["signatureAlgorithm"] = sig_meta

        # key algorithm metadata
        key_meta = registry.lookup_oid(key_oid) if key_oid else None
        if key_meta is None:
            key_meta = registry.canonicalize_algorithm(key.get("keyName"), key_size=key.get("keySize"))
        key_meta = dict(key_meta or {})
        key_meta["ellipticCurve"] = key.get("curveRegistry") or key_meta.get("ellipticCurve")
        if key.get("keySize"):
            key_meta["key_size"] = key.get("keySize")
            if key_meta.get("name") in ("RSA", "ECDSA", "DSA") and key_meta.get("family") in ("RSASSA-PKCS1", "RSASSA-PSS", None):
                pass
        record["keyAlgorithm"] = key_meta

        # extensions
        ext_issues: list[str] = []
        for child in tbs_items[idx:]:
            if child.cls == 2 and child.tag == 3:
                exts, e_issues, facts = _parse_extensions(der, child)
                record["extensions"] = exts
                ext_issues.extend(e_issues)
                record["isCA"] = bool(facts.get("isCA", False))
                record["pathLen"] = facts.get("pathLen")
                record["subjectKeyId"] = facts.get("subjectKeyId")
                record["authorityKeyId"] = facts.get("authorityKeyId")
                break
        issues.extend(ext_issues)

        record["selfIssued"] = bool(record["subjectName"]) and record["subjectName"] == record["issuerName"]
        record["role"] = "root" if record["selfIssued"] else ("intermediate" if record["isCA"] else "leaf")
        record["readable"] = True
        return record
    except (DerError, IndexError, ValueError) as exc:
        issues.append("malformed-encoding")
        # best-effort diagnostic-free unreadable record
        return record


def detect_pss_issues(record: dict[str, Any]) -> list[str]:
    return []
