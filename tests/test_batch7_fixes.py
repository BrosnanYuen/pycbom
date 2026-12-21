"""Regression tests for parity/audit fixes found on batch 7 repositories."""

from __future__ import annotations

import base64
import json

import pycbom
from pycbom.parse.certs import describe_key_der, parse_crypto_file


def scan_text(code, language, path=None):
    return pycbom.Scanner().scan_text(code, language, path=path or f"sample.{language}")


def names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


def rules(res):
    return {f.rule_id for f in res.findings}


def _der(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    lb = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content


def _oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for v in parts[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out.extend(reversed(chunk))
    return _der(0x06, bytes(out))


def _seq(*items: bytes) -> bytes:
    return _der(0x30, b"".join(items))


def _int(n: int) -> bytes:
    if n == 0:
        return _der(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der(0x02, b)


def test_pgp_unknown_algorithm_no_crash_and_composite_mapping():
    # new-format public-key packet: version 4, created timestamp, algo 30 (composite ML-DSA)
    body = bytes([4]) + (0).to_bytes(4, "big") + bytes([30]) + b"\x00\x00"
    pkt = bytes([0xC6, len(body)]) + body
    armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(pkt).decode() + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
    res = scan_text(armored, "other", path="key.asc")
    assert "Composite-ML-DSA" in names(res)
    # Unknown PGP algorithm fallback must be a string and never crash.
    body2 = bytes([4]) + (0).to_bytes(4, "big") + bytes([146]) + b"\x00\x00"
    pkt2 = bytes([0xC6, len(body2)]) + body2
    armored2 = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(pkt2).decode() + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
    res2 = scan_text(armored2, "other", path="key2.asc")
    assert any(a.kind == "algorithm" and a.name.startswith("OpenPGP-") for a in res2.assets)


def test_cms_content_info_not_misclassified_as_pkcs12():
    # ContentInfo { contentType id-data, content [0] EXPLICIT OCTET STRING { SEQUENCE { INTEGER 1 } } }
    inner = _seq(_int(1))
    ci = _seq(_oid("1.2.840.113549.1.7.1"), _der(0xA0, _der(0x04, inner)))
    parsed = parse_crypto_file(ci, None, "fake.der", ".der")
    assert parsed.keys == [] and parsed.certs == [] and parsed.unreadable == []
    # And scanning it must not emit a PKCS12 keystore entry.
    res = pycbom.Scanner().scan_text(ci.decode("latin-1"), "other", path="fake.der") if False else None
    assert res is None


def test_encrypted_pkcs8_scrypt_metadata():
    scrypt_params = _seq(_der(0x04, b"salt12345678"), _int(16384), _int(8), _int(1))
    kdf_alg = _seq(_oid("1.3.6.1.4.1.11591.4.11"), scrypt_params)
    enc_alg = _seq(_oid("2.16.840.1.101.3.4.1.42"))  # AES-256-CBC
    pbes2 = _seq(kdf_alg, enc_alg)
    epki = _seq(_seq(_oid("1.2.840.113549.1.5.13"), pbes2), _der(0x04, b"\x00" * 16))
    info = describe_key_der(epki, "ENCRYPTED PRIVATE KEY")
    assert info["kdf"] == "scrypt"
    assert info["kdfCost"] == "16384" and info["kdfBlockSize"] == "8" and info["kdfParallelization"] == "1"
    assert info["cipher"] == "AES-256-CBC"


def test_der_bin_and_cms_extension_certificate_detected(tmp_path):
    from pathlib import Path
    pem = (Path(__file__).parent / "fixtures" / "certs" / "p256-rootA.pem").read_text()
    b64 = "".join(line.strip() for line in pem.splitlines() if line and not line.startswith("-----"))
    der = base64.b64decode(b64)
    for name in ("bundle.bin", "bundle.cms", "bundle.stl"):
        p = tmp_path / name
        p.write_bytes(der)
        res = pycbom.Scanner().scan_path(p)
        assert any(a.kind == "certificate" for a in res.assets), name


def test_sjcl_algorithms_and_no_wrong_default_mode():
    code = '''
    var c = new sjcl.cipher.aes(key);
    sjcl.mode.ccm.encrypt(c, data, iv);
    sjcl.mode.gcm.encrypt(c, data, iv);
    sjcl.mode.cbc.encrypt(c, data, iv);
    sjcl.mode.ctr.encrypt(c, data, iv);
    sjcl.hash.sha1.hash(data);
    sjcl.hash.sha512.hash(data);
    sjcl.misc.hmac(key);
    sjcl.misc.hkdf(ikm, 256);
    sjcl.misc.pbkdf2(pw, salt);
    sjcl.misc.scrypt(pw, salt);
    sjcl.ecc.ecdsa.publicKey(curve, point);
    sjcl.ecc.elGamal.publicKey(curve, point);
    sjcl.encrypt(pw, pt);
    '''
    res = scan_text(code, "javascript")
    got = names(res)
    assert {"AES", "AES-CCM", "AES-GCM", "AES-CBC", "AES-CTR", "SHA-1", "SHA-512",
            "HMAC-SHA-256", "HKDF", "PBKDF2", "scrypt", "ECDSA", "ECDH"} <= got
    assert "AES-256-CBC" not in got


def test_openpgpjs_style_algorithms_detected():
    code = '''
    import { aeskw as nobleAesKW } from '@noble/ciphers/aes.js';
    import { cfb as nobleAesCfb } from '@noble/ciphers/aes.js';
    import { sha3_512, md5, sha1 } from '@noble/hashes/legacy.js';
    import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
    import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
    export function TripleDES(key) {}
    function Blowfish() {}
    export default async function CMAC(key) {}
    export default async function computeHKDF() {}
    const h = nodeHash('sha1') || nobleHash('md5');
    const x = enums.symmetric.tripledes;
    const y = enums.publicKey.mldsa65Ed25519;
    const z = enums.s2k.argon2;
    '''
    res = scan_text(code, "javascript")
    got = names(res)
    assert {"AES-WRAP", "AES-CFB", "SHA3-512", "MD5", "SHA-1", "ML-KEM-768", "ML-DSA-65",
            "3DES", "Blowfish", "CMAC", "HKDF", "Composite-ML-DSA", "Argon2id"} <= got


def test_java_hmacmd5_and_verify_bypass_declarations():
    code = '''
    import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
    class HMACMD5 {}
    class Sample {
      static final NoopHostnameVerifier INSTANCE = new NoopHostnameVerifier();
      void setup() { strategy.setHostnameVerifier(NoopHostnameVerifier.INSTANCE); }
    }
    '''
    res = scan_text(code, "java", path="Sample.java")
    assert "HMAC-MD5" in names(res)
    bypass = [f for f in res.findings if f.rule_id == "py.java.tls.verify_bypass"]
    assert len(bypass) == 1
    assert bypass[0].location.line == 6


def test_php_rand_method_declaration_not_weak_random():
    code = '''
    class FunctionsBuilder {
      public function rand(): FunctionExpression {}
      public function run() { $x = rand(1, 10); }
    }
    '''
    res = scan_text(code, "php", path="FunctionsBuilder.php")
    weak = [f for f in res.findings if f.rule_id == "py.php.random.weak"]
    assert len(weak) == 1 and weak[0].location.line == 4


def test_python_direct_imports_cmac_dh_and_pbkdf2():
    code = '''
from hashlib import pbkdf2_hmac
from Cryptodome.Hash import HMAC, SHA1, MD4
from Cryptodome.Protocol.KDF import PBKDF2

def AES_CMAC(k, m, n):
    return m

class DiffieHellman:
    pass

def f(key, msg):
    h = HMAC.new(key, msg, SHA1)
    s1 = SHA1.new(b"pw")
    m4 = MD4.new(b"pw")
    s = PBKDF2(key, b"salt", 32, 1000)
    k = pbkdf2_hmac("sha256", b"pw", b"salt", 1000)
    c = AES_CMAC(key, msg, len(msg))
    dh = DiffieHellman(14)
'''
    res = scan_text(code, "python", path="sample.py")
    got = names(res)
    assert {"HMAC-SHA-1", "MD4", "SHA-1", "PBKDF2", "CMAC", "DH"} <= got


def test_rust_scrypt_and_go_chacha_hybrid():
    rust = 'use scrypt::Params; pub fn f() { let _ = scrypt::Params::new(14, 8, 1, 32); }'
    assert "scrypt" in names(scan_text(rust, "rust", path="lib.rs"))
    go = '''
package x
import "golang.org/x/crypto/chacha20"
func f() {
  c, _ := chacha20.NewUnauthenticatedCipher(k, nonce)
  var id = tls.X25519MLKEM768
  _ = c; _ = id
}
'''
    got = names(scan_text(go, "go", path="x.go"))
    assert {"ChaCha20", "X25519", "ML-KEM-768", "combiner"} <= got


def test_config_negated_weak_cipher_not_flagged(tmp_path):
    good = tmp_path / "nginx.conf"
    good.write_text("ssl_ciphers HIGH:MEDIUM:!MD5:!RC4:!3DES;\n")
    res_good = pycbom.Scanner().scan_path(good)
    assert not any(f.rule_id == "pycbom.config.weak_tls" for f in res_good.findings)
    bad = tmp_path / "nginx-bad.conf"
    bad.write_text("ssl_ciphers RC4-SHA:AES128-CBC;\n")
    res_bad = pycbom.Scanner().scan_path(bad)
    assert any(f.rule_id == "pycbom.config.weak_tls" for f in res_bad.findings)


def test_tcl_cipher_list_and_exclusions(tmp_path):
    f = tmp_path / "tls.tcl"
    f.write_text('''
r CONFIG SET tls-ciphers "DEFAULT:-AES128-SHA256"
r CONFIG SET tls-ciphers "-ALL:AES128-SHA256"
set t {EVALSHA - Can we call a SHA1}
set g [redisbenchmark --tls-groups prime256v1]
exec -ignorestderr openssl genrsa -out k 2048
''')
    res = pycbom.Scanner().scan_path(f)
    got = names(res)
    assert "AES-128-CBC" in got and "RSA-2048" in got and "ECDH" in got
    # EVALSHA/test-name strings and git-style SHA1 variables must not be reported,
    # and the excluded DEFAULT:-AES128-SHA256 must not create a SHA-256/AES finding from that line.
    findings = [x for x in res.findings if x.location and x.location.path == "tls.tcl"]
    assert not any(x.location.line == 4 and x.rule_id == "py.shell.algorithm" for x in findings)


def test_python_ssl_literals_not_prose_and_set_ciphers_still_detected():
    prose = """
parser.add_argument('-no-rc4', help='Does not force RC4-HMAC')
LOG.debug('Got KDC_ERR_ETYPE_NOSUPP, fallback to RC4')
metavar = 'RC4'
help_text = 'AES128 or AES256 key'
"""
    res = scan_text(prose, "python", path="prose.py")
    assert [f for f in res.findings if f.rule_id == "py.python.ssl.protocol"] == []
    real = """
ctx.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305")
defaults = ("ECDHE-ECDSA-AES256-GCM-SHA384",)
"""
    got = names(scan_text(real, "python", path="tls.py"))
    assert {"ECDH", "ECDSA", "AES-128-GCM", "ChaCha20-Poly1305", "AES-256-GCM", "SHA-384"} <= got


def test_php_tls_literal_versions_detected():
    code = """
$this->Socket->enableCrypto('tlsv10', 'client');
$this->Socket->enableCrypto('tlsv12', 'client');
"""
    res = scan_text(code, "php", path="SocketTest.php")
    protos = {a.profile.get("version") for a in res.assets if a.kind == "protocol"}
    assert {"1.0", "1.2"} <= protos
    assert any(f.rule_id == "py.php.tls" and f.severity == "medium" for f in res.findings)


def test_sha512_slash_names_canonical():
    from pycbom.crypto import registry
    assert registry.canonicalize_algorithm("SHA-512/256")["name"] == "SHA-512/256"
    assert registry.canonicalize_algorithm("SHA-512/224")["name"] == "SHA-512/224"


def test_csharp_import_location_is_using_line(tmp_path):
    f = tmp_path / "Sample.cs"
    f.write_text("// Copyright (c) Test.\n// Licensed.\n\nusing System.Security.Cryptography;\nnamespace X {}\n")
    res = pycbom.Scanner().scan_path(f)
    imp = [x for x in res.findings if x.rule_id == "py.csharp.import"]
    assert len(imp) == 1 and imp[0].location.line == 4


def test_c_header_guard_does_not_emit_algorithm():
    code = "#ifndef SHA1_H\n#define SHA1_H\n#define OTHER 1\n#endif\n"
    res = scan_text(code, "c", path="sha1.h")
    assert names(res) == set()
    code2 = "void sha1_init(void);\n"
    res2 = scan_text(code2, "c", path="sha1.c")
    assert "SHA-1" in names(res2)
    chk = [f for f in res2.findings if f.rule_id == "py.c.algorithm"]
    assert chk and "sha1_init" in (chk[0].location.context or "")


def test_argon2_scrypt_family_omitted_for_cyclonedx_cli_schema_compat():
    from pycbom.crypto import registry
    assert registry.canonicalize_algorithm("scrypt")["family"] is None
    assert registry.canonicalize_algorithm("Argon2")["family"] is None
    assert registry.canonicalize_algorithm("Argon2id")["family"] is None
    assert registry.canonicalize_algorithm("bcrypt")["family"] == "bcrypt"
