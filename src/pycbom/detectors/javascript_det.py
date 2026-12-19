"""JavaScript / TypeScript source detector."""

from __future__ import annotations

import re
from typing import Any

from ..crypto import registry
from ..crypto.tls import parse_group_list, parse_openssl_cipher_list
from ..rules import register_rule
from .base import DetectionContext, make_location
from .common import (
    add_algo,
    arg_value,
    call_args,
    const_strings,
    detect_literal_arg,
    find_int,
    first_arg,
    split_top_level,
    unquote,
)

_LANGS = ("javascript", "typescript")

_RULES = [
    ("py.js.node.crypto.hash", "Node.js crypto hash", "Hash Function", "info", ["cryptoscan:MD5-001", "cryptoscan:SHA1-001", "cryptoscan:SHA2-001"]),
    ("py.js.node.crypto.hmac", "Node.js crypto HMAC", "Message Authentication Code", "info", ["cryptoscan:MAC-HMAC-SHA2-001"]),
    ("py.js.node.crypto.cipher", "Node.js crypto cipher", "Symmetric Encryption", "info", ["cdxgen:js.node.crypto.createCipheriv"]),
    ("py.js.node.crypto.sign", "Node.js crypto sign/verify", "Asymmetric Encryption", "info", ["cdxgen:js.node.crypto.createSign"]),
    ("py.js.node.crypto.keygen", "Node.js crypto key generation", "Asymmetric Encryption", "info", ["cdxgen:js.node.crypto.generateKeyPairSync"]),
    ("py.js.node.crypto.kdf", "Node.js crypto KDF", "Key Derivation Function", "info", ["cryptoscan:KDF-PBKDF2-001", "cryptoscan:KDF-SCRYPT-001", "cryptoscan:KDF-HKDF-001"]),
    ("py.js.node.crypto.keyobject", "Node.js key object import", "Key material", "info", ["cdxgen:js.node.crypto.createPrivateKey"]),
    ("py.js.webcrypto", "WebCrypto API", "Cryptography", "info", ["cdxgen:js.webcrypto"]),
    ("py.js.jwt", "JavaScript JWT/JOSE", "Asymmetric Encryption", "info", ["cdxgen:js.jose", "cdxgen:js.jwt"]),
    ("py.js.crypto-js", "crypto-js library", "Cryptography", "info", []),
    ("py.js.node-forge", "node-forge library", "Cryptography", "info", []),
    ("py.js.bcrypt", "bcrypt password hashing", "Key Derivation Function", "info", []),
    ("py.js.nacl", "tweetnacl / libsodium", "Cryptography", "info", []),
    ("py.js.noble", "@noble cryptography", "Cryptography", "info", []),
    ("py.js.other", "JavaScript crypto library", "Cryptography", "info", []),
    ("py.js.tls.protocol", "Node.js TLS configuration", "Protocol", "info", ["cdxgen:js.tls.options"]),
    ("py.js.tls.verify_bypass", "Node.js TLS verification disabled", "Configuration", "high", ["cryptoscan:CERT-VALIDATION-BYPASS-001"]),
    ("py.js.tls.weak", "Node.js TLS weak protocol configuration", "Protocol", "medium", ["cryptoscan:TLS-001"]),
    ("py.js.weak.random", "JavaScript weak random", "Random Number Generation", "low", ["cryptoscan:RNG-WEAK-001"]),
    ("py.js.pqc", "Post-quantum cryptography usage", "Post-Quantum Cryptography", "info", ["cryptoscan:PQC-MLKEM-001", "cryptoscan:PQC-MLDSA-001", "cryptoscan:HYBRID-001"]),
    ("py.js.import", "JavaScript crypto library import", "Library Import", "low", ["cryptoscan:LIB-NODE-001"]),
]

for _rid, _title, _cat, _sev, _parity in _RULES:
    register_rule(_rid, _title, language="javascript", category=_cat, severity=_sev,
                  parity_refs=_parity, tags=("javascript", "typescript"))

NODE_CRYPTO_METHODS = {
    "createHash", "hash", "createHmac", "createCipheriv", "createDecipheriv", "createCipher", "createDecipher",
    "createSign", "createVerify", "sign", "verify", "publicEncrypt", "privateDecrypt", "privateEncrypt",
    "publicDecrypt", "generateKeyPair", "generateKeyPairSync", "generateKey", "generateKeySync",
    "hkdf", "hkdfSync", "pbkdf2", "pbkdf2Sync", "scrypt", "scryptSync", "createECDH",
    "createDiffieHellman", "createDiffieHellmanGroup", "getDiffieHellman", "diffieHellman",
    "encapsulate", "decapsulate", "createPrivateKey", "createPublicKey", "createSecretKey",
}

WEBCRYPTO_METHODS = {
    "encrypt": "encrypt", "decrypt": "decrypt", "digest": "digest", "generateKey": "keygen",
    "deriveKey": "keyderive", "deriveBits": "keyderive", "sign": "sign", "verify": "verify",
    "importKey": None, "exportKey": None, "wrapKey": "encrypt", "unwrapKey": "decrypt",
    "encapsulateBits": "encapsulate", "encapsulateKey": "encapsulate",
    "decapsulateBits": "decapsulate", "decapsulateKey": "decapsulate",
}
WEBCRYPTO_ALG_ARG = {"importKey": 2, "unwrapKey": 3, "wrapKey": 3, "exportKey": None}
WEBCRYPTO_EXTRA_ALG_ARGS = {"unwrapKey": [4]}


# ---------------------------------------------------------------------------
# JS import parsing
# ---------------------------------------------------------------------------

def _parse_import_clause(clause: str) -> tuple[str | None, str | None, dict[str, str]]:
    """Return (default_local, namespace_local, {named_local: imported_name})."""
    clause = clause.strip()
    default_local = None
    namespace_local = None
    named: dict[str, str] = {}
    # namespace: * as X
    ns = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
    if ns:
        namespace_local = ns.group(1)
        clause = clause[:ns.start()] + clause[ns.end():]
    # named: { a, b as c }
    nm = re.search(r"\{([^}]*)\}", clause)
    if nm:
        for part in nm.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            if " as " in part:
                orig, local = [x.strip() for x in part.split(" as ", 1)]
            else:
                orig = local = part
            named[local] = orig
        clause = clause[:nm.start()] + clause[nm.end():]
    rest = clause.strip().strip(",").strip()
    if rest and re.match(r"^[A-Za-z_$][\w$]*$", rest):
        default_local = rest
    return default_local, namespace_local, named


def _js_imports(src) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Return (namespace_map local->module, named_map local->(module, original))."""
    text = src.text
    namespaces: dict[str, str] = {}
    named: dict[str, tuple[str, str]] = {}
    for m in re.finditer(r"\bimport\s+(?:type\s+)?([^;\n]+?)\s+from\s+['\"]([^'\"]+)['\"]", text):
        clause, mod = m.group(1), m.group(2)
        default, ns, named_items = _parse_import_clause(clause)
        if ns:
            namespaces[ns] = mod
        if default:
            namespaces[default] = mod
        for local, orig in named_items.items():
            named[local] = (mod, orig)
    for m in re.finditer(r"\b(?:const|let|var)\s+([^;\n=]+?)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", text):
        lhs, mod = m.group(1).strip(), m.group(2)
        if lhs.startswith("{"):
            inner = lhs.strip().strip("{}")
            for part in inner.split(","):
                part = part.strip()
                if not part:
                    continue
                if ":" in part:
                    orig, local = [x.strip() for x in part.split(":", 1)]
                else:
                    orig = local = part
                named[local] = (mod, orig)
        elif re.match(r"^[A-Za-z_$][\w$]*$", lhs):
            namespaces[lhs] = mod
    # promisify(require('crypto').method)
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*promisify\s*\(\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\)", text):
        named[m.group(1)] = (m.group(2), m.group(3))
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*promisify\s*\(\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\)", text):
        ns_mod = namespaces.get(m.group(2))
        if ns_mod:
            named[m.group(1)] = (ns_mod, m.group(3))
    return namespaces, named


# ---------------------------------------------------------------------------
# Node crypto call handling
# ---------------------------------------------------------------------------

def _norm_node_sig_alg(name: str) -> str:
    low = name.strip().lower()
    dig = registry._canonical_digest_from_name(name)
    if dig and re.match(r"^(?:sha1|sha224|sha256|sha384|sha512|sha3[-_]?\d+|md5|md4)$", low):
        return f"RSASSA-PKCS1-v1_5-{dig}"
    m = re.match(r"^rsa[-_]?sha[-_]?(1|224|256|384|512)$", low)
    if m:
        return f"RSASSA-PKCS1-v1_5-SHA-{m.group(1)}"
    m = re.match(r"^sha[-_]?(1|224|256|384|512)[-_]?with[-_]?rsa$", low)
    if m:
        return f"RSASSA-PKCS1-v1_5-SHA-{m.group(1)}"
    m = re.match(r"^ecdsa[-_]?with[-_]?sha[-_]?(1|224|256|384|512)$", low)
    if m:
        return f"ECDSA-SHA-{m.group(1)}"
    return name


def _handle_node_call(ctx: DetectionContext, src, pos: int, open_pos: int, method: str, consts: dict[str, str]) -> None:
    args, start, end = call_args(src, open_pos)
    span = src.text[max(0, pos - 20):min(len(src.text), end + 20)]

    def arglit(idx: int = 0) -> str | None:
        return arg_value(first_arg(args, idx), consts)

    def add(raw: str | None, rule: str, **kw):
        if not raw:
            return
        return add_algo(ctx, src, pos, raw, rule, symbol=f"crypto.{method}", **kw)

    if method in ("createHash", "hash"):
        alg = arglit(0)
        if alg:
            add(alg, "py.js.node.crypto.hash", functions=["digest"])
    elif method == "createHmac":
        alg = arglit(0)
        if not alg:
            return
        name = alg if alg.upper().startswith("HMAC") else f"HMAC-{alg}"
        add(name, "py.js.node.crypto.hmac", digest=alg, functions=["tag"])
    elif method in ("createCipheriv", "createDecipheriv", "createCipher", "createDecipher"):
        alg = arglit(0)
        add(alg, "py.js.node.crypto.cipher",
            functions=["encrypt"] if "Cipher" in method else ["decrypt"])
    elif method in ("createSign", "createVerify"):
        alg = arglit(0)
        if alg:
            add(_norm_node_sig_alg(alg), "py.js.node.crypto.sign",
                functions=["sign"] if method == "createSign" else ["verify"])
    elif method in ("sign", "verify"):
        alg = arglit(0)
        if alg:
            add(_norm_node_sig_alg(alg), "py.js.node.crypto.sign",
                functions=[method])
    elif method in ("publicEncrypt", "privateDecrypt", "privateEncrypt", "publicDecrypt"):
        fn = {"publicEncrypt": "encrypt", "privateDecrypt": "decrypt", "privateEncrypt": "sign", "publicDecrypt": "verify"}[method]
        add("RSAES-PKCS1-v1_5", "py.js.node.crypto.cipher", functions=[fn], padding="pkcs1v15")
    elif method in ("generateKeyPair", "generateKeyPairSync", "generateKey", "generateKeySync"):
        typ = arglit(0)
        # options may be object literal in args
        bits = find_int(args, [r"modulusLength\s*:\s*(\d+)", r"length\s*:\s*(\d+)", r"(\d{3,4})"])
        curvem = re.search(r"namedCurve\s*:\s*['\"]([^'\"]+)['\"]", args)
        curve = curvem.group(1) if curvem else None
        if not curve:
            cm = re.search(r"\b(P-256|P-384|P-521|secp256r1|secp384r1|secp521r1|ed25519|ed448|x25519|x448)\b", args, re.I)
            if cm:
                curve = cm.group(1)
        if typ:
            t = typ.strip().lower()
            if t in ("rsa", "rsa-pss", "rsa-oaep"):
                add("RSA", "py.js.node.crypto.keygen", key_size=bits, functions=["keygen"])
            elif t in ("ec", "ecdsa", "ecdh"):
                add("ECDH" if method == "generateKey" and "ecdh" in t else "ECDSA", "py.js.node.crypto.keygen",
                    curve=curve, functions=["keygen"])
            elif t in ("ed25519", "ed448", "x25519", "x448"):
                add(t, "py.js.node.crypto.keygen", functions=["keygen"])
            elif t.startswith(("ml-kem", "ml-dsa", "slh-dsa")):
                add(typ, "py.js.node.crypto.keygen", key_size=None, functions=["keygen"])
            elif t in ("aes", "hmac"):
                if t == "aes":
                    add("AES", "py.js.node.crypto.keygen", key_size=bits, functions=["keygen"])
                else:
                    add("HMAC", "py.js.node.crypto.keygen", functions=["keygen"])
            elif t in ("hkdf", "pbkdf2", "scrypt"):
                add(t, "py.js.node.crypto.keygen", functions=["keygen"])
    elif method in ("hkdf", "hkdfSync"):
        dig = arglit(0) or "sha256"
        add("HKDF", "py.js.node.crypto.kdf", digest=dig, functions=["keyderive"])
    elif method in ("pbkdf2", "pbkdf2Sync"):
        dig = None
        for a in split_top_level(args):
            v = arg_value(a, consts)
            if v and re.match(r"^(sha\d+|sha-\d+|md5|sha3-\d+)$", v.lower()):
                dig = v
                break
        if not dig:
            lit_matches = re.findall(r"['\"]([^'\"]+)['\"]", args)
            for v in lit_matches:
                if re.match(r"^(sha\d+|sha-\d+|md5)$", v.lower()):
                    dig = v
                    break
        add("PBKDF2", "py.js.node.crypto.kdf", digest=dig, functions=["keyderive"])
    elif method in ("scrypt", "scryptSync"):
        add("scrypt", "py.js.node.crypto.kdf", functions=["keyderive"])
    elif method == "createECDH":
        curve = arglit(0)
        add("ECDH", "py.js.node.crypto.keygen", curve=curve)
    elif method in ("createDiffieHellman", "createDiffieHellmanGroup", "getDiffieHellman", "diffieHellman"):
        bits = find_int(args, [r"(\d{3,4})"]) if method == "createDiffieHellman" else None
        add("DH", "py.js.node.crypto.keygen", key_size=bits)
    elif method in ("encapsulate", "decapsulate"):
        literals = [l.value for l in src.literals_between(start, end)]
        for val in literals:
            if "ml-kem" in val.lower():
                add(val, "py.js.node.crypto.keygen", functions=[method])
                break
    elif method in ("createPrivateKey", "createPublicKey"):
        # raw-seed / asymmetricKeyType option, or PEM with algorithm
        am = re.search(r"asymmetricKeyType\s*:\s*([^,\n}]+)", args)
        raw = None
        if am:
            raw = arg_value(am.group(1), consts)
        if not raw:
            for val in [l.value for l in src.literals_between(start, end)]:
                if re.match(r"^(?:ml-kem|ml-dsa|slh-dsa|ed25519|ed448|x25519|x448|rsa|ec)\b", val, re.I):
                    raw = val
                    break
        if not raw:
            # PEM block literal containing an OID we can map
            for val in [l.value for l in src.literals_between(start, end)]:
                if "-----BEGIN" in val:
                    from ..parse.certs import describe_key_der
                    from ..parse.pem import parse_pem_blocks

                    for blk in parse_pem_blocks(val):
                        if blk.der:
                            info = describe_key_der(blk.der, blk.label)
                            if info.get("keyType") or info.get("algorithmOid"):
                                raw = info.get("keyName") or info.get("keyType")
                                break
                if raw:
                    break
        if raw:
            add(raw, "py.js.node.crypto.keyobject",
                functions=["keygen"] if "Private" in method or "Public" in method else None)
    elif method == "createSecretKey":
        pass


# ---------------------------------------------------------------------------
# WebCrypto
# ---------------------------------------------------------------------------

def _parse_js_object_arg(arg: str, consts: dict[str, str], src=None, open_pos: int | None = None) -> dict[str, Any]:
    """Parse a WebCrypto algorithm argument (literal or object literal)."""
    out: dict[str, Any] = {}
    a = arg.strip()
    lit = arg_value(a, consts)
    if lit is not None and "{" not in a:
        out["name"] = lit
        return out
    if a.startswith("{"):
        body = a

        def get(prop: str) -> str | None:
            m = re.search(rf"\b{prop}\s*:\s*([^,\n}}]+)", body)
            if not m:
                return None
            return arg_value(m.group(1), consts)

        name = get("name")
        if name:
            out["name"] = name
        for p in ("length", "modulusLength", "publicExponent", "iterations", "tagLength"):
            m = re.search(rf"\b{p}\s*:\s*(\d+)", body)
            if m:
                out[p] = int(m.group(1))
        for p in ("namedCurve", "hash", "enc"):
            v = get(p)
            if v:
                out[p] = v
            elif p == "hash":
                hm = re.search(r"hash\s*:\s*\{[^}]*name\s*:\s*['\"]([^'\"]+)['\"]", body)
                if hm:
                    out["hash"] = hm.group(1)
        # jwk import keys
        if "{" in body and not name:
            # nested { name: 'AES-GCM', length: 256 } first simple object found by regex above
            pass
        return out
    # e.g. "importKey" algorithm arg is variable name → consts
    if a in consts:
        return {"name": consts[a]}
    # member expression: ALGS.aes
    if "." in a:
        v = arg_value(a, consts)
        if v:
            return {"name": v}
    return out


def _meta_from_webcrypto_alg(alg: dict[str, Any], method: str, functions: str | None) -> dict[str, Any] | None:
    name = alg.get("name")
    if not name:
        return None
    up = str(name).upper()
    key_size = alg.get("length") or alg.get("modulusLength")
    curve = alg.get("namedCurve")
    hashv = alg.get("hash")
    kwargs: dict[str, Any] = {"functions": [functions] if functions else None}
    if up in ("AES-GCM", "AES-CBC", "AES-CTR", "AES-KW", "AES-CCM"):
        mode = up.split("-")[1].lower()
        if mode == "kw":
            meta = registry.canonicalize_algorithm("AES", key_size=key_size, functions=kwargs["functions"])
            meta["name"] = f"AES-{key_size}-WRAP" if key_size else "AES-WRAP"
            meta["primitive"] = "key-wrap"
            return meta
        return registry.canonicalize_algorithm(up, key_size=key_size, functions=kwargs["functions"])
    if up in ("HMAC", "HKDF", "PBKDF2"):
        if up == "HMAC":
            dig = registry._canonical_digest_from_name(str(hashv)) if hashv else None
            return registry.canonicalize_algorithm(f"HMAC-{dig}" if dig else "HMAC", digest=dig, functions=kwargs["functions"])
        return registry.canonicalize_algorithm(up, digest=(registry._canonical_digest_from_name(str(hashv)) if hashv else None),
                                               functions=kwargs["functions"])
    if up.startswith("RSA-OAEP"):
        dig = registry._canonical_digest_from_name(str(hashv)) if hashv else None
        meta = registry.canonicalize_algorithm("RSAES-OAEP", key_size=key_size, functions=kwargs["functions"])
        if dig:
            meta["digest"] = dig
            meta["name"] = f"RSAES-OAEP-{dig}"
        meta["key_size"] = key_size
        meta["padding"] = "oaep"
        return meta
    if up.startswith("RSA-PSS"):
        dig = registry._canonical_digest_from_name(str(hashv)) if hashv else None
        meta = registry.canonicalize_algorithm("RSASSA-PSS", key_size=key_size, functions=kwargs["functions"])
        if dig:
            meta["digest"] = dig
            meta["name"] = f"RSASSA-PSS-{dig}"
        meta["key_size"] = key_size
        return meta
    if up.startswith("RSASSA-PKCS1"):
        dig = registry._canonical_digest_from_name(str(hashv)) if hashv else None
        raw = f"RSASSA-PKCS1-v1_5-{dig}" if dig else "RSASSA-PKCS1-v1_5"
        meta = registry.canonicalize_algorithm(raw, key_size=key_size, functions=kwargs["functions"])
        meta["key_size"] = key_size
        return meta
    if up == "ECDSA" or up == "ECDH":
        dig = registry._canonical_digest_from_name(str(hashv)) if hashv else None
        raw = f"{up}-{dig}" if (up == "ECDSA" and dig) else up
        meta = registry.canonicalize_algorithm(raw, curve=curve, functions=kwargs["functions"], digest=dig)
        return meta
    if up in ("ED25519", "ED448", "X25519", "X448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
              "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-256S"):
        return registry.canonicalize_algorithm(up, functions=kwargs["functions"])
    return registry.canonicalize_algorithm(name, key_size=key_size, curve=curve, digest=(registry._canonical_digest_from_name(str(hashv)) if hashv else None), functions=kwargs["functions"])


def _detect_webcrypto(ctx: DetectionContext, src, consts: dict[str, str]) -> None:
    masked = src.masked
    for m in re.finditer(r"\b(?:subtle|webCrypto)\s*\.\s*(\w+)\s*\(", masked):
        method = m.group(1)
        if method not in WEBCRYPTO_METHODS:
            continue
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        arg_index = WEBCRYPTO_ALG_ARG.get(method, 0)
        if arg_index is None:
            continue
        parts = split_top_level(args)
        indices = [arg_index] + list(WEBCRYPTO_EXTRA_ALG_ARGS.get(method, []))
        fn = WEBCRYPTO_METHODS.get(method)
        for idx in indices:
            arg_text = parts[idx] if idx < len(parts) else ""
            if not arg_text:
                continue
            alg = _parse_js_object_arg(arg_text, consts)
            if not alg:
                continue
            meta = _meta_from_webcrypto_alg(alg, method, fn) if alg else None
            if meta and meta.get("name") and meta.get("name") != "unknown":
                add_algo(ctx, src, m.start(), None, "py.js.webcrypto", meta=meta,
                         functions=[fn] if fn else None, symbol=f"subtle.{method}")
            # also hash within derive algorithms
            if alg.get("hash"):
                dig = registry._canonical_digest_from_name(str(alg["hash"]))
                if dig and method in ("generateKey", "deriveKey", "deriveBits"):
                    add_algo(ctx, src, m.start(), dig, "py.js.webcrypto", functions=["digest"])


# ---------------------------------------------------------------------------
# JWT/JOSE
# ---------------------------------------------------------------------------

_JOSE_FN_RE = re.compile(
    r"\b(SignJWT|CompactSign|FlattenedSign|GeneralSign|EncryptJWT|CompactEncrypt|FlattenedEncrypt|GeneralEncrypt|"
    r"jwtVerify|compactVerify|jwtDecrypt|importPKCS8|importSPKI|importX509|importJWK|generateKeyPair|generateSecret)\s*\("
)
_JOSE_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{2,24}$")


def _detect_jose(ctx: DetectionContext, src, consts: dict[str, str]) -> None:
    masked = src.masked
    text = src.text
    # jose library calls
    for m in _JOSE_FN_RE.finditer(masked):
        jfn = m.group(1)
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        window = text[max(0, m.start() - 60):min(len(text), end + 350)]
        labels: list[str] = []
        for am in re.finditer(r"\balg\s*:\s*['\"]([A-Za-z0-9_-]+)['\"]", window):
            lab = am.group(1)
            if lab.upper() in registry._jose():
                labels.append(lab)
        # direct algorithm arguments (importPKCS8(key, 'RS256'), jwtVerify(token, key, {algorithms:['RS256']}))
        for lit in src.literals_between(start, min(len(text), end + 200)):
            v = lit.value
            up = v.upper()
            if up in registry._jose():
                labels.append(v)
        # de-dup preserving order
        seen = set()
        for lab in labels:
            if lab in seen:
                continue
            seen.add(lab)
            from ..crypto.registry import expand_jose_label

            for meta in expand_jose_label(lab):
                if meta.get("name") and meta.get("name") != "unknown":
                    add_algo(ctx, src, m.start(), None, "py.js.jwt", meta=meta,
                             functions=["sign", "verify"], symbol=f"jose.{jfn}")

    # JOSE algorithm tables and type unions: { ES384: ..., 'ML-DSA-87': ... }
    from ..crypto.registry import expand_jose_label

    jose_labels_seen: set[str] = set()
    jose_keys = registry._jose()
    for tok in re.finditer(r"\b([A-Za-z][A-Za-z0-9_-]{1,23})\s*:", masked):
        key = tok.group(1)
        if key.upper() in jose_keys:
            jose_labels_seen.add(key)
    for lit in src.literals:
        if lit.value.upper() in jose_keys and ":" in text[lit.end:lit.end + 4]:
            jose_labels_seen.add(lit.value)
    for lab in sorted(jose_labels_seen):
        for meta in expand_jose_label(lab):
            if meta.get("name") and meta.get("name") != "unknown":
                add_algo(ctx, src, 0, None, "py.js.jwt", meta=meta,
                         functions=["sign", "verify"], symbol=f"jose:{lab}")


def _detect_jsonwebtoken(ctx: DetectionContext, src, namespaces: dict[str, str], named: dict[str, tuple[str, str]], consts: dict[str, str]) -> None:
    masked = src.masked
    targets: list[tuple[int, str, int]] = []  # (pos, method, open_pos)
    for local, mod in namespaces.items():
        is_jwt = mod in ("jsonwebtoken", "jose", "jwt-simple", "jose-node-cjs-runtime")
        if mod.startswith(".") and local.lower() in ("jwt", "jsonwebtoken", "jose"):
            # library tests often require the local package entrypoint (`../index`)
            is_jwt = True
        if is_jwt:
            for m in re.finditer(rf"\b{re.escape(local)}\s*\.\s*(sign|verify|decode|encrypt|decrypt)\s*\(", masked):
                targets.append((m.start(), m.group(1), m.end() - 1))
    for local, (mod, orig) in named.items():
        if mod in ("jsonwebtoken", "jwt-simple") and orig in ("sign", "verify", "decode", "encrypt", "decrypt"):
            for m in re.finditer(rf"\b{re.escape(local)}\s*\(", masked):
                targets.append((m.start(), orig, m.end() - 1))
    for pos, method, open_pos in targets:
        args, start, end = call_args(src, open_pos)
        labels: list[str] = []
        for am in re.finditer(r"algorithm\s*:\s*['\"]([A-Za-z0-9_-]+)['\"]", args):
            labels.append(am.group(1))
        for am in re.finditer(r"algorithms\s*:\s*\[([^\]]*)\]", args):
            for lm in re.finditer(r"['\"]([A-Za-z0-9_-]+)['\"]", am.group(1)):
                labels.append(lm.group(1))
        # direct literal args e.g. jwt.sign(payload, 'HS256') or algorithm passed
        for lit in src.literals_between(start, end):
            if lit.value.upper() in registry._jose():
                labels.append(lit.value)
        mods = " ".join(list(namespaces.values()) + [m for m, _ in named.values()])
        if not labels and method in ("sign", "decode") and (
            "jsonwebtoken" in mods or any(k.lower() in ("jwt", "jsonwebtoken") for k in namespaces)
        ):
            labels = ["HS256"]
        from ..crypto.registry import expand_jose_label

        for lab in dict.fromkeys(labels):
            for meta in expand_jose_label(lab):
                if meta.get("name") and meta.get("name") != "unknown":
                    add_algo(ctx, src, pos, None, "py.js.jwt", meta=meta,
                             functions=["sign"] if method in ("sign",) else ["verify"], symbol="jwt." + method)


# ---------------------------------------------------------------------------
# Other JS libraries
# ---------------------------------------------------------------------------

def _detect_js_libraries(ctx: DetectionContext, src, namespaces: dict[str, str], named: dict[str, tuple[str, str]], consts: dict[str, str]) -> None:
    masked = src.masked
    text = src.text
    # CryptoJS (direct, imported, or aliased: var C = CryptoJS; C.AES.encrypt(...))
    cryptojs_aliases: set[str] = set()
    if "CryptoJS" in text:
        cryptojs_aliases.add("CryptoJS")
        for am in re.finditer(r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*CryptoJS\b", masked):
            cryptojs_aliases.add(am.group(1))
    for local, mod in namespaces.items():
        if mod == "crypto-js":
            cryptojs_aliases.add(local)
    for local, (mod, orig) in named.items():
        if mod == "crypto-js" and orig in ("CryptoJS", "default"):
            cryptojs_aliases.add(local)
    raw_map = {
        "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
        "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3": "SHA3-256",
        "RIPEMD160": "RIPEMD-160",
        "HmacMD5": "HMAC-MD5", "HmacSHA1": "HMAC-SHA-1", "HmacSHA224": "HMAC-SHA-224",
        "HmacSHA256": "HMAC-SHA-256", "HmacSHA384": "HMAC-SHA-384", "HmacSHA512": "HMAC-SHA-512",
        "HmacSHA3": "HMAC-SHA3-256",
        "PBKDF2": "PBKDF2", "EvpKDF": "EvpKDF", "CMAC": "CMAC",
        "AES": "AES", "DES": "DES", "TripleDES": "3DES", "RC4": "RC4", "RC4Drop": "RC4",
        "Rabbit": "Rabbit", "RabbitLegacy": "Rabbit", "Blowfish": "Blowfish",
    }
    mode_re = re.compile(
        r"(?:mode\s*:\s*)?(?:[A-Za-z_$][\w$]*\s*\.\s*)*mode\s*\.\s*(CBC|GCM|ECB|CTR|OFB|CFB|CFB8|CTRGladman)",
        re.I,
    )
    pad_re = re.compile(
        r"(?:padding\s*:\s*)?(?:[A-Za-z_$][\w$]*\s*\.\s*)*pad\s*\.\s*(Pkcs7|NoPadding|AnsiX923|Iso10126|Iso97971|ZeroPadding)",
        re.I,
    )
    pad_map = {"pkcs7": "pkcs7", "nopadding": None, "ansix923": "ansix923",
               "iso10126": "iso10126", "iso97971": "iso97971", "zeropadding": "zero"}
    if cryptojs_aliases:
        for alias in sorted(cryptojs_aliases, key=len, reverse=True):
            a = re.escape(alias)
            # calls: C.AES.encrypt(...), C.MD5(...), C.algo.AES.createEncryptor(...)
            for m in re.finditer(
                rf"\b{a}\s*\.\s*(?:algo\s*\.\s*)?([A-Za-z0-9_]+)(?:\s*\.\s*([A-Za-z0-9_]+))?\s*\(",
                masked,
            ):
                name = m.group(1)
                method = m.group(2)
                raw = raw_map.get(name)
                if not raw:
                    continue
                # skip library namespace calls like C.lib.WordArray.create(...)
                args, start, end = call_args(src, m.end() - 1)
                mode = None
                mm = mode_re.search(args)
                if mm:
                    mode = mm.group(1).lower()
                pad = None
                pm = pad_re.search(args)
                if pm:
                    pad = pad_map.get(pm.group(1).lower())
                fn = None
                if method:
                    if "encrypt" in method.lower():
                        fn = "encrypt"
                    elif "decrypt" in method.lower():
                        fn = "decrypt"
                elif name.startswith("Hmac") or name == "CMAC":
                    fn = "tag"
                elif name in ("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3", "RIPEMD160"):
                    fn = "digest"
                elif name in ("PBKDF2", "EvpKDF"):
                    fn = "keyderive"
                add_algo(ctx, src, m.start(), raw, "py.js.crypto-js", mode=mode,
                         padding=pad, functions=[fn] if fn else None)
            # definitions/assignments in crypto-js library sources: C.AES = ..., C.algo.SHA256 = ...
            for m in re.finditer(
                rf"\b{a}\s*\.\s*(?:algo\s*\.\s*)?([A-Za-z0-9_]+)\s*=",
                masked,
            ):
                name = m.group(1)
                raw = raw_map.get(name)
                if not raw:
                    continue
                fn = "digest" if name in ("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3", "RIPEMD160") else None
                add_algo(ctx, src, m.start(), raw, "py.js.crypto-js", functions=[fn] if fn else None)
    # node-forge
    for m in re.finditer(r"\bforge\s*\.\s*cipher\s*\.\s*(createCipher|createDecipher)\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        v = arg_value(first_arg(args, 0), consts) or detect_literal_arg(src, m.end() - 1, consts)
        if v:
            add_algo(ctx, src, m.start(), v, "py.js.node-forge", functions=["encrypt" if "Cipher" in m.group(1) or m.group(1) == "createCipher" else "decrypt"])
    for m in re.finditer(r"\bforge\s*\.\s*md\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*create\s*\(", masked):
        raw = m.group(1).upper().replace("SHA1", "SHA1").replace("SHA256", "SHA256").replace("SHA512", "SHA512")
        add_algo(ctx, src, m.start(), raw, "py.js.node-forge", functions=["digest"])
    for m in re.finditer(r"\bforge\s*\.\s*pki\s*\.\s*rsa\s*\.\s*(generateKeyPair|encrypt|decrypt|sign)\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        bits = find_int(args, [r"(\d{3,4})"])
        fn = {"generateKeyPair": "keygen", "encrypt": "encrypt", "decrypt": "decrypt", "sign": "sign"}[m.group(1)]
        add_algo(ctx, src, m.start(), "RSA", "py.js.node-forge", key_size=bits, functions=[fn])
    for m in re.finditer(r"\bforge\s*\.\s*(?:pki\s*\.\s*)?(ed25519|ecdsa|x25519)\b", masked):
        raw = {"ed25519": "Ed25519", "ecdsa": "ECDSA", "x25519": "X25519"}[m.group(1)]
        add_algo(ctx, src, m.start(), raw, "py.js.node-forge")
    for m in re.finditer(r"\bforge\s*\.\s*hmac\s*\.\s*create\s*\(", masked):
        args, _, _ = call_args(src, m.end() - 1)
        win = text[max(0, m.start() - 250):min(len(text), m.end() + 350)]
        dm = re.search(r"forge\.md\.(sha1|sha256|sha384|sha512|md5)", args)
        if not dm:
            dm = re.search(r"forge\.md\.(sha1|sha256|sha384|sha512|md5)", win)
        dig = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384",
               "sha512": "SHA-512", "md5": "MD5"}.get(dm.group(1)) if dm else None
        add_algo(ctx, src, m.start(), f"HMAC-{dig}" if dig else "HMAC", "py.js.node-forge", digest=dig)
    if "forge" in text:
        tm = re.search(r"\b(3DES|DES-EDE3(?:-CBC)?|TripleDES)\b", text)
        if tm:
            add_algo(ctx, src, tm.start(), "3DES", "py.js.node-forge")

    # bcrypt
    for m in re.finditer(r"\bbcrypt(?:js)?\s*\.\s*(?:hash|hashSync|compare|compareSync|genSalt|genSaltSync)\s*\(", masked):
        add_algo(ctx, src, m.start(), "bcrypt", "py.js.bcrypt", functions=["keyderive"])

    # tweetnacl / libsodium
    for pm in re.finditer(r"\b[Pp]oly1305[\w]*", masked):
        add_algo(ctx, src, pm.start(), "Poly1305", "py.js.nacl" if "nacl" in text.lower() else "py.js.other",
                 functions=["tag"])
        break
    for m in re.finditer(r"\bnacl\s*\.\s*(secretbox|box|sign|scalarMult|hash|verify)\b", masked):
        kind = m.group(1)
        raw = {"secretbox": "XSalsa20-Poly1305", "box": "X25519", "sign": "Ed25519",
               "scalarMult": "X25519", "hash": "SHA-512", "verify": "Ed25519"}[kind]
        add_algo(ctx, src, m.start(), raw, "py.js.nacl")
    for m in re.finditer(r"\bsodium\s*\.\s*(crypto_\w+)", masked):
        fn = m.group(1)
        raw = None
        if "secretbox" in fn:
            raw = "XSalsa20-Poly1305"
        elif "xchacha20poly1305" in fn:
            raw = "XChaCha20-Poly1305"
        elif "chacha20poly1305" in fn:
            raw = "ChaCha20-Poly1305"
        elif "aes256gcm" in fn:
            raw = "AES-256-GCM"
        elif "sign" in fn:
            raw = "Ed25519"
        elif "box" in fn or "kx" in fn:
            raw = "X25519"
        elif "pwhash" in fn:
            raw = "Argon2id"
        elif "generichash" in fn or "kdf" in fn:
            raw = "BLAKE2b-256"
        elif "randombytes" in fn:
            raw = None
        if raw:
            add_algo(ctx, src, m.start(), raw, "py.js.nacl")

    # @noble imports (hashes, ciphers, curves, post-quantum)
    def _noble_add(local: str, mod: str, orig: str, pos: int) -> None:
        lo = orig.lower()
        if mod.startswith("@noble/hashes"):
            dig = registry._canonical_digest_from_name(orig)
            if dig:
                add_algo(ctx, src, pos, dig, "py.js.noble", functions=["digest"])
        elif mod.startswith("@noble/post-quantum"):
            raw = None
            if "ml_kem" in lo or "mlkem" in lo:
                sm = re.search(r"(512|768|1024)", lo)
                raw = f"ML-KEM-{sm.group(1) if sm else '768'}"
            elif "ml_dsa" in lo or "mldsa" in lo:
                sm = re.search(r"(44|65|87)", lo)
                raw = f"ML-DSA-{sm.group(1) if sm else '65'}"
            elif "slh_dsa" in lo or "slhdsa" in lo:
                raw = "SLH-DSA-SHA2-128s"
            if raw:
                add_algo(ctx, src, pos, raw, "py.js.noble", functions=["keygen"])
        elif mod.startswith("@noble/ciphers"):
            modlow = mod.lower()
            if "chacha" in lo or "chacha" in modlow:
                if "poly1305" in lo or "poly1305" in modlow:
                    raw = "XChaCha20-Poly1305" if "xchacha" in lo or "xchacha" in modlow else "ChaCha20-Poly1305"
                else:
                    raw = "XChaCha20" if "xchacha" in lo or "xchacha" in modlow else "ChaCha20"
                add_algo(ctx, src, pos, raw, "py.js.noble", functions=["encrypt", "decrypt"])
            elif "salsa" in lo or "salsa" in modlow:
                raw = "XSalsa20-Poly1305" if "poly1305" in lo or "poly1305" in modlow else "Salsa20"
                add_algo(ctx, src, pos, raw, "py.js.noble", functions=["encrypt", "decrypt"])
            elif lo in ("unsafe", "utils"):
                return
            elif "aeskw" in lo or "aes_kw" in lo or "kw" in lo:
                meta = registry.canonicalize_algorithm("AES")
                meta.update({"name": "AES-WRAP", "primitive": "key-wrap", "mode": None})
                add_algo(ctx, src, pos, None, "py.js.noble", meta=meta,
                         functions=["encrypt", "decrypt"])
            elif "aes" in lo or "aes" in modlow or any(x in lo for x in ("gcm", "cbc", "ctr", "cfb", "ofb", "ocb", "ccm", "siv", "eax")):
                mode = None
                for cand in ("gcm", "cbc", "ctr", "cfb", "ofb", "ocb", "ccm", "siv", "eax"):
                    if cand in lo or cand in modlow:
                        mode = cand
                        break
                if mode in ("gcm", "cbc", "ctr", "cfb", "ofb", "ocb", "ccm"):
                    add_algo(ctx, src, pos, f"AES-{mode.upper()}", "py.js.noble",
                             functions=["encrypt", "decrypt"])
                elif mode in ("siv", "eax"):
                    meta = registry.canonicalize_algorithm("AES")
                    meta.update({"name": f"AES-{mode.upper()}", "primitive": "ae" if mode == "eax" else "block-cipher",
                                 "mode": "other"})
                    add_algo(ctx, src, pos, None, "py.js.noble", meta=meta,
                             functions=["encrypt", "decrypt"])
                else:
                    add_algo(ctx, src, pos, "AES", "py.js.noble", functions=["encrypt", "decrypt"])
        elif mod.startswith("@noble/curves"):
            raw = None
            curve = None
            if "ed25519" in lo:
                raw = "Ed25519"
            elif "ed448" in lo:
                raw = "Ed448"
            elif "x25519" in lo:
                raw = "X25519"
            elif "x448" in lo:
                raw = "X448"
            elif "brainpoolp256" in lo:
                raw, curve = "ECDSA", "brainpoolP256r1"
            elif "brainpoolp384" in lo:
                raw, curve = "ECDSA", "brainpoolP384r1"
            elif "brainpoolp512" in lo:
                raw, curve = "ECDSA", "brainpoolP512r1"
            elif "p256" in lo or "p384" in lo or "p521" in lo or "secp256k1" in lo or "k256" in lo:
                curve = {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}.get(lo, lo)
                raw = "ECDSA"
            if raw:
                add_algo(ctx, src, pos, raw, "py.js.noble", curve=curve)

    for local, (mod, orig) in named.items():
        if not mod.startswith("@noble/"):
            continue
        m_use = re.search(rf"\b{re.escape(local)}\b", masked)
        _noble_add(local, mod, orig, m_use.start() if m_use else 0)
    # `export { ml_kem768 } from '@noble/post-quantum/ml-kem.js'` and similar re-exports
    for em in re.finditer(r"\bexport\s*\{([^}]*)\}\s*from\s*['\"](@noble/[^'\"]+)['\"]", text):
        for part in em.group(1).split(","):
            orig = part.strip().split(" as ")[0].strip()
            if orig:
                _noble_add(orig, em.group(2), orig, em.start())

    # scrypt-js, argon2, pbkdf2, elliptic, jsrsasign, node-rsa, jsencrypt, sjcl
    for m in re.finditer(r"\b(?:scrypt|scryptSync|syncScrypt)\s*\(", masked):
        if "scrypt" in src.path.lower() or "scrypt" in masked[max(0, m.start() - 200):m.start()]:
            add_algo(ctx, src, m.start(), "scrypt", "py.js.other", functions=["keyderive"])
    for local, (mod, orig) in named.items():
        if mod in ("argon2", "argon2-browser") and orig in ("hash", "verify", "argon2id", "argon2i", "argon2d"):
            for m in re.finditer(rf"\b{re.escape(local)}\s*\(", masked):
                raw = "Argon2id" if "id" in orig or mod == "argon2" else "Argon2"
                add_algo(ctx, src, m.start(), raw, "py.js.other", functions=["keyderive"])
    for m in re.finditer(r"\b(?:argon2|argon2id)\s*\.\s*(?:hash|verify)\s*\(", masked):
        add_algo(ctx, src, m.start(), "Argon2id", "py.js.other", functions=["keyderive"])
    for m in re.finditer(r"\b(?:pbkdf2|pbkdf2Sync)\s*\(", masked):
        if "pbkdf2" in src.text and ("require('pbkdf2')" in src.text or 'require("pbkdf2")' in src.text or "from 'pbkdf2'" in src.text):
            add_algo(ctx, src, m.start(), "PBKDF2", "py.js.other", functions=["keyderive"])
    for m in re.finditer(r"\bnew\s+(?:elliptic\s*\.\s*)?(?:ec|eddsa)\s*\(\s*['\"]([^'\"]+)['\"]", src.text):
        curve_raw = m.group(1)
        if "ed" in src.text[max(0, m.start() - 30):m.start()]:
            add_algo(ctx, src, m.start(), "Ed25519", "py.js.other", curve=curve_raw)
        else:
            add_algo(ctx, src, m.start(), "ECDSA", "py.js.other", curve=curve_raw)
    for m in re.finditer(r"\b(?:KJUR\s*\.\s*crypto\s*\.\s*Signature|Signature)\s*\(\s*\{[^}]*alg\s*:\s*['\"]([^'\"]+)['\"]", src.text):
        add_algo(ctx, src, m.start(), m.group(1), "py.js.other", functions=["sign", "verify"])
    for m in re.finditer(r"\bKEYUTIL\s*\.\s*generateKeypair\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*(\d+)", src.text):
        alg, bits = m.group(1), int(m.group(2))
        add_algo(ctx, src, m.start(), alg, "py.js.other", key_size=bits, functions=["keygen"])
    for m in re.finditer(r"\bnew\s+(?:NodeRSA|JSEncrypt)\s*\(", masked):
        add_algo(ctx, src, m.start(), "RSA", "py.js.other")
    # SJCL is handled comprehensively in _detect_js_crypto_implementations()
    # (including its custom primitives and namespace layout).
    for m in re.finditer(r"\b(?:jose|jwt)\s*\.\s*(?:sign|verify|encode|decode)\s*\(", masked):
        pass


_JS_IDENT_ALGO_PATTERNS = (
    ("tripledes", "3DES"), ("desede", "3DES"), ("3des", "3DES"),
    ("blowfish", "Blowfish"), ("cast5", "CAST5"), ("twofish", "Twofish"),
    ("chacha20poly1305", "ChaCha20-Poly1305"), ("xchacha20poly1305", "XChaCha20-Poly1305"),
    ("chacha20", "ChaCha20"), ("salsa20", "Salsa20"), ("rc4", "RC4"),
    ("cmac", "CMAC"), ("hkdf", "HKDF"), ("pbkdf2", "PBKDF2"),
    ("scrypt", "scrypt"), ("argon2", "Argon2id"), ("ripemd160", "RIPEMD-160"),
    ("sha3_512", "SHA3-512"), ("sha3512", "SHA3-512"),
    ("sha3_256", "SHA3-256"), ("sha3256", "SHA3-256"),
    ("sha512", "SHA-512"), ("sha384", "SHA-384"), ("sha256", "SHA-256"),
    ("sha224", "SHA-224"), ("sha1", "SHA-1"), ("md5", "MD5"),
)

_JS_FILE_STEM_ALGOS = {
    "aes": "AES", "des": "DES", "tripledes": "3DES", "blowfish": "Blowfish",
    "cast5": "CAST5", "twofish": "Twofish", "rc4": "RC4", "chacha20": "ChaCha20",
    "chacha20poly1305": "ChaCha20-Poly1305", "salsa20": "Salsa20", "cmac": "CMAC",
    "hkdf": "HKDF", "pbkdf2": "PBKDF2", "scrypt": "scrypt", "argon2": "Argon2id",
    "argon2id": "Argon2id", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha3_226": "SHA3-256",
    "sha3_256": "SHA3-256", "sha3_512": "SHA3-512", "md5": "MD5", "ripemd160": "RIPEMD-160",
}

_JS_ENUM_ALGOS = {
    "symmetric": {
        "tripledes": "3DES", "cast5": "CAST5", "blowfish": "Blowfish", "twofish": "Twofish",
        "aes128": "AES", "aes192": "AES", "aes256": "AES",
    },
    "hash": {
        "md5": "MD5", "sha1": "SHA-1", "ripemd": "RIPEMD-160", "sha224": "SHA-224",
        "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
        "sha3_256": "SHA3-256", "sha3_512": "SHA3-512",
    },
    "publicKey": {
        "rsa": "RSA", "dsa": "DSA", "elgamal": "ElGamal", "ecdsa": "ECDSA", "ecdh": "ECDH",
        "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448",
        "mldsa65Ed25519": "Composite-ML-DSA", "mlkem768X25519": "Composite-ML-KEM",
    },
    "s2k": {"argon2": "Argon2id"},
}


def _js_algo_from_identifier(name: str) -> str | None:
    if not name:
        return None
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    # EC cipher token "des" needs word/name boundaries; "descriptor" etc. must not match.
    for tok, raw in _JS_IDENT_ALGO_PATTERNS:
        if tok == "sha1":
            if compact == "sha1" or compact.startswith("sha1") or compact.endswith("sha1"):
                return raw
            continue
        if tok == "des":
            continue
        if tok in compact:
            return raw
    if compact == "des" or re.match(r"^des(?:$|[A-Z_])", name):
        return "DES"
    if re.match(r"^aes(?:$|[A-Z_])", name) or compact in ("aes", "aes128", "aes192", "aes256"):
        return "AES"
    return None


def _detect_js_crypto_implementations(ctx: DetectionContext, src, namespaces: dict[str, str],
                                      named: dict[str, tuple[str, str]], consts: dict[str, str]) -> None:
    """Detect self-contained JS crypto implementations (SJCL, OpenPGP.js, etc.)."""
    masked = src.masked
    text = src.text
    emitted: set[str] = set()

    def emit(raw: str, pos: int = 0, rule: str = "py.js.other", functions: list[str] | None = None,
             mode: str | None = None) -> None:
        if not raw or raw in emitted:
            return
        emitted.add(raw)
        add_algo(ctx, src, pos, raw, rule, functions=functions, mode=mode)

    # --- SJCL namespace ----------------------------------------------------
    if "sjcl" in masked:
        specs = (
            (r"\bsjcl\s*\.\s*cipher\s*\.\s*aes\b", "AES"),
            (r"\bsjcl\s*\.\s*(?:encrypt|decrypt)\s*\(", "AES"),
            (r"\bsjcl\s*\.\s*mode\s*\.\s*ccm\b", "AES-CCM"),
            (r"\bsjcl\s*\.\s*mode\s*\.\s*gcm\b", "AES-GCM"),
            (r"\bsjcl\s*\.\s*mode\s*\.\s*cbc\b", "AES-CBC"),
            (r"\bsjcl\s*\.\s*mode\s*\.\s*ctr\b", "AES-CTR"),
            (r"\bsjcl\s*\.\s*mode\s*\.\s*ocb2\b", "AES-OCB"),
            (r"\bsjcl\s*\.\s*hash\s*\.\s*sha1\b", "SHA-1"),
            (r"\bsjcl\s*\.\s*hash\s*\.\s*sha256\b", "SHA-256"),
            (r"\bsjcl\s*\.\s*hash\s*\.\s*sha512\b", "SHA-512"),
            (r"\bsjcl\s*\.\s*hash\s*\.\s*ripemd160\b", "RIPEMD-160"),
            (r"\bsjcl\s*\.\s*misc\s*\.\s*hmac\b", "HMAC-SHA-256"),
            (r"\bsjcl\s*\.\s*misc\s*\.\s*(?:pbkdf2|cachedPbkdf2)\b", "PBKDF2"),
            (r"\bsjcl\s*\.\s*misc\s*\.\s*scrypt\b", "scrypt"),
            (r"\bsjcl\s*\.\s*misc\s*\.\s*hkdf\b", "HKDF"),
            (r"\bsjcl\s*\.\s*ecc\s*\.\s*ecdsa\b", "ECDSA"),
            (r"\bsjcl\s*\.\s*ecc\s*\.\s*elGamal\b", "ECDH"),
        )
        for pat, raw in specs:
            m = re.search(pat, masked)
            if m:
                emit(raw, m.start(), functions=["digest"] if raw.startswith(("SHA", "MD5", "RIPEMD")) else None)

    # --- Classic function/class declarations named after algorithms --------
    for m in re.finditer(r"\b(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function|class)\s+([A-Za-z_$][\w$]*)", masked):
        raw = _js_algo_from_identifier(m.group(1))
        if raw:
            emit(raw, m.start(), functions=["digest"] if raw.startswith(("SHA", "MD5", "RIPEMD")) else None)

    # --- File basenames of self-contained cipher/hash implementations ------
    # Emit after declarations so the finding points at real code rather than the
    # first comment/license line of the file.
    stem = src.path.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
    stem_raw = _JS_FILE_STEM_ALGOS.get(stem)
    if stem_raw and stem_raw not in emitted:
        code_pos = 0
        for _ln in src.lines:
            _st = _ln.strip()
            if _st and not _st.startswith(("//", "/*", "*", "*/")):
                _idx = text.find(_ln)
                code_pos = _idx if _idx >= 0 else 0
                break
        emitted.add(stem_raw)
        add_algo(ctx, src, code_pos, stem_raw, "py.js.other",
                 functions=["digest"] if stem_raw.startswith(("SHA", "MD5", "RIPEMD")) else None)

    # --- OpenPGP.js-style algorithm enums ----------------------------------
    for m in re.finditer(r"\benums\s*\.\s*(symmetric|hash|publicKey|s2k)\s*\.\s*([A-Za-z0-9_]+)", masked):
        grp, tok = m.group(1), m.group(2)
        raw = _JS_ENUM_ALGOS.get(grp, {}).get(tok)
        if raw:
            emit(raw, m.start(), rule="py.js.other",
                 functions=["digest"] if raw.startswith(("SHA", "MD5", "RIPEMD")) else None)

    # --- Hash wrapper calls with algorithm string literals -----------------
    for m in re.finditer(r"\b(?:nodeHash|nobleHash|createHash)\s*\(\s*['\"]([^'\"]+)['\"]", text):
        ls = text.rfind("\n", 0, m.start()) + 1
        if text[ls:m.start()].lstrip().startswith(("//", "/*", "*")):
            continue
        dig = registry._canonical_digest_from_name(m.group(1))
        if dig:
            emit(dig, m.start(), rule="py.js.other", functions=["digest"])

    # --- Dynamic / package imports of Argon2 -------------------------------
    for m in re.finditer(r"(?:import|require)\s*\(\s*['\"](argon2(?:id)?)['\"]|from\s+['\"](argon2(?:id)?)['\"]", text):
        ls = text.rfind("\n", 0, m.start()) + 1
        if text[ls:m.start()].lstrip().startswith(("//", "/*", "*")):
            continue
        emit("Argon2id", m.start(), functions=["keyderive"])


# ---------------------------------------------------------------------------
# TLS options
# ---------------------------------------------------------------------------

def _detect_js_tls(ctx: DetectionContext, src, consts: dict[str, str]) -> None:
    masked = src.masked
    text = src.text
    call_re = re.compile(
        r"\b(?:tls|https|http2|net)\s*\.\s*(createSecureContext|connect|createServer|request|get|Agent|createServer)\s*\("
    )
    seen_calls: set[int] = set()
    for m in call_re.finditer(masked):
        open_pos = m.end() - 1
        args, start, end = call_args(src, open_pos)
        span = args
        location = make_location(src, m.start(), symbol=m.group(0)[:60])
        # rejectUnauthorized: false
        if re.search(r"\brejectUnauthorized\s*:\s*false\b", span):
            ctx.add_finding(
                rule_id="py.js.tls.verify_bypass",
                message="TLS certificate verification disabled (rejectUnauthorized: false)",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="call", location=location,
                remediation="Do not disable TLS certificate verification.",
            )
        if re.search(r"\bcheckServerIdentity\s*:\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:undefined|null|true)\b", span):
            ctx.add_finding(
                rule_id="py.js.tls.verify_bypass",
                message="TLS server identity check disabled (checkServerIdentity override)",
                category="Configuration", severity="high", confidence="high",
                evidence_kind="call", location=location,
            )
        # minVersion / maxVersion
        for vm in re.finditer(r"\b(minVersion|maxVersion|secureProtocol)\s*:\s*['\"]([^'\"]+)['\"]", span):
            key, val = vm.group(1), vm.group(2)
            vlow = val.lower().replace("_", ".")
            ver = None
            if "tlsv1.3" in vlow:
                ver = "1.3"
            elif "tlsv1.2" in vlow:
                ver = "1.2"
            elif "tlsv1.1" in vlow:
                ver = "1.1"
            elif "tlsv1_" in val.lower() and "1_1" in val:
                ver = "1.1"
            elif "tlsv1_method" in vlow or "tlsv1" in vlow or "ssl" in vlow:
                ver = "1.0" if "ssl" not in vlow else "SSL"
            if ver:
                weak = ver in ("1.0", "1.1", "SSL")
                ctx.add_protocol(
                    "tls", version=(ver if ver not in ("SSL",) else None), location=location,
                    rule_id="py.js.tls.weak" if weak else "py.js.tls.protocol",
                    message=f"Node.js TLS setting {key}={val}",
                    severity="medium" if weak else "info",
                    evidence_kind="protocol-config",
                )
        # ciphers
        cm = re.search(r"\bciphers\s*:\s*['\"]([^'\"]+)['\"]", span)
        if cm:
            suites = parse_openssl_cipher_list(cm.group(1))
            parts_for_proto: list[dict] = []
            for suite in suites:
                parts_for_proto.append({"name": cm.group(1)[:120]})
                for part in suite.get("parts", []):
                    if part == "ECDH":
                        add_algo(ctx, src, start, "ECDH", "py.js.tls.protocol")
                    elif part == "DH":
                        add_algo(ctx, src, start, "DH", "py.js.tls.protocol")
                    else:
                        add_algo(ctx, src, start, part, "py.js.tls.protocol")
            ctx.add_protocol(
                "tls", location=location, cipher_suites=parts_for_proto,
                rule_id="py.js.tls.protocol", message="Node.js TLS cipher configuration",
                evidence_kind="protocol-config",
            )
        # ecdhCurve groups
        gm = re.search(r"\becdhCurve\s*:\s*['\"]([^'\"]+)['\"]", span)
        if gm:
            for group in parse_group_list(gm.group(1)):
                if group.get("combiner"):
                    add_algo(ctx, src, start, "combiner", "py.js.tls.protocol",
                             functions=["keyderive"])
                    for part in group.get("parts", []):
                        add_algo(ctx, src, start, part, "py.js.tls.protocol", functions=["keyderive"])
                else:
                    for part in group.get("parts", []):
                        add_algo(ctx, src, start, part, "py.js.tls.protocol", curve=group.get("curve"),
                                 functions=["keyderive"])
    # TLS option objects assigned to variables: { minVersion: 'TLSv1.3', ecdhCurve: 'X25519' }
    for km in re.finditer(r"\b(minVersion|maxVersion|ecdhCurve|ciphers|rejectUnauthorized)\s*:\s*(?=['\"`])", masked):
        lit = src.literal_near(km.end(), max_gap=4)
        key = km.group(1)
        loc = make_location(src, km.start(), symbol=key)
        if key in ("minVersion", "maxVersion") and lit:
            val = lit.value
            vlow = val.lower().replace("_", ".")
            ver = "1.3" if "1.3" in vlow else ("1.2" if "1.2" in vlow else ("1.1" if "1.1" in vlow else ("1.0" if "tlsv1" in vlow else None)))
            if ver:
                weak = ver in ("1.0", "1.1")
                ctx.add_protocol("tls", version=ver, location=loc,
                                 rule_id="py.js.tls.weak" if weak else "py.js.tls.protocol",
                                 message=f"Node.js TLS option {key}={val}",
                                 severity="medium" if weak else "info", evidence_kind="protocol-config")
        elif key == "ecdhCurve" and lit:
            for group in parse_group_list(lit.value):
                if group.get("combiner"):
                    add_algo(ctx, src, km.start(), "combiner", "py.js.tls.protocol", functions=["keyderive"])
                for part in group.get("parts", []):
                    add_algo(ctx, src, km.start(), part, "py.js.tls.protocol", curve=group.get("curve"),
                             functions=["keyderive"])
        elif key == "ciphers" and lit:
            suites = parse_openssl_cipher_list(lit.value)
            for suite in suites:
                for part in suite.get("parts", []):
                    add_algo(ctx, src, km.start(), part, "py.js.tls.protocol")
        elif key == "rejectUnauthorized" and lit is None:
            # false/true literal handled below via raw text
            pass
    for rm in re.finditer(r"\brejectUnauthorized\s*:\s*false\b", masked):
        ctx.add_finding(
            rule_id="py.js.tls.verify_bypass",
            message="TLS certificate verification disabled (rejectUnauthorized: false)",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="protocol-config", location=make_location(src, rm.start(), symbol="rejectUnauthorized"),
            remediation="Do not disable TLS certificate verification.",
        )

    # NODE_TLS_REJECT_UNAUTHORIZED=0
    for m in re.finditer(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?", text):
        if m.start() < len(masked) and masked[m.start():m.start() + 5] == "     ":
            pass
        ctx.add_finding(
            rule_id="py.js.tls.verify_bypass",
            message="NODE_TLS_REJECT_UNAUTHORIZED=0 disables all Node.js TLS verification",
            category="Configuration", severity="high", confidence="high",
            evidence_kind="call", location=make_location(src, m.start()),
        )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def detect_javascript(ctx: DetectionContext, src) -> None:
    masked = src.masked
    consts = const_strings(src)
    namespaces, named = _js_imports(src)

    crypto_ns = {local for local, mod in namespaces.items() if mod in ("crypto", "node:crypto")}
    crypto_ns.add("crypto")
    # Adapter-style Node crypto handles (e.g. OpenPGP.js cryptoProviders.getNodeCrypto())
    for _nm in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^\n;]*getNodeCrypto\s*\(\s*\)", src.text):
        crypto_ns.add(_nm.group(1))
    # direct namespace calls
    for local in sorted(crypto_ns):
        for m in re.finditer(rf"\b{re.escape(local)}\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", masked):
            method = m.group(1)
            if method in NODE_CRYPTO_METHODS:
                _handle_node_call(ctx, src, m.start(), m.end() - 1, method, consts)
    # named imports / destructured / promisified
    for local, (mod, orig) in named.items():
        if mod not in ("crypto", "node:crypto"):
            continue
        if orig not in NODE_CRYPTO_METHODS:
            continue
        for m in re.finditer(rf"\b{re.escape(local)}\s*\(", masked):
            _handle_node_call(ctx, src, m.start(), m.end() - 1, orig, consts)
    # require('node:crypto').method(...) direct
    for m in re.finditer(r"require\s*\(\s*['\"](?:node:)?crypto['\"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", src.text):
        method = m.group(1)
        if method in NODE_CRYPTO_METHODS:
            # find "(" position in original; same offset in masked
            open_pos = src.text.find("(", m.end() - 1)
            _handle_node_call(ctx, src, m.start(), open_pos, method, consts)

    _detect_webcrypto(ctx, src, consts)
    _detect_jose(ctx, src, consts)
    _detect_jsonwebtoken(ctx, src, namespaces, named, consts)
    _detect_js_libraries(ctx, src, namespaces, named, consts)
    _detect_js_crypto_implementations(ctx, src, namespaces, named, consts)
    _detect_js_tls(ctx, src, consts)

    # --- PQC libs (liboqs-node, oqs, mlkem) ---------------------------------
    from .source_pqc import normalize_pqc_alias

    for m in re.finditer(r"\b(?:new\s+)?(?:oqs|liboqs)\s*\.\s*(?:KeyEncapsulation|Signature|KeyEncapsulationMechanism)\s*\(", masked):
        open_pos = m.end() - 1
        val = detect_literal_arg(src, open_pos, consts)
        if val:
            name = normalize_pqc_alias(val)
            meta = registry.canonicalize_algorithm(name)
            if meta.get("name") == "unknown":
                meta["name"] = name
            add_algo(ctx, src, m.start(), None, "py.js.pqc", meta=meta, functions=["keygen"],
                     symbol=f"oqs({val})")
    for m in re.finditer(r"\b(mlkem|mlkem512|mlkem768|mlkem1024|mldsa|mldsa44|mldsa65|mldsa87)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", masked):
        mod = m.group(1).lower()
        raw = {"mlkem": "ML-KEM-768", "mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768", "mlkem1024": "ML-KEM-1024",
               "mldsa": "ML-DSA-65", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}[mod]
        add_algo(ctx, src, m.start(), raw, "py.js.pqc", functions=["keygen"])

    # weak random: Math.random()
    for m in re.finditer(r"\bMath\s*\.\s*random\s*\(", masked):
        ctx.add_finding(
            rule_id="py.js.weak.random", message="Math.random() is not cryptographically secure",
            category="Random Number Generation", severity="low", confidence="medium",
            evidence_kind="call", location=make_location(src, m.start()),
            remediation="Use crypto.randomBytes / crypto.getRandomValues / crypto.randomUUID.",
        )

    # crypto imports finding when include_imports? keep low-severity import finding for parity (one per file)
    for mod in set(list(namespaces.values()) + [m for m, _ in named.values()]):
        if mod in ("crypto", "node:crypto", "jsonwebtoken", "jose", "crypto-js", "node-forge", "bcrypt", "bcryptjs", "tweetnacl", "libsodium-wrappers"):
            mm = re.search(rf"['\"]{re.escape(mod)}['\"]", src.text)
            if mm:
                loc = make_location(src, mm.start(), symbol=mod)
                ctx.add_finding(
                    rule_id="py.js.import", message=f"Crypto library import: {mod}",
                    category="Library Import", severity="low", confidence="high",
                    evidence_kind="import", location=loc,
                )
            break
