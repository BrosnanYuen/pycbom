"""Regression tests for parity fixes found on batch 5 real-world repos."""

from __future__ import annotations

import pycbom
from pycbom.crypto.tls import parse_tls_cipher_suite
from pycbom.crypto.symmetric import aes_cbc_decrypt, des_cbc_decrypt, pkcs12_kdf
from pycbom.parse.certs import describe_key_der


def scan(code, language, path=None):
    return pycbom.Scanner().scan_text(code, language, path=path or f"sample.{language}")


def names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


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


def test_encrypted_pkcs8_metadata_parsing():
    # PBES2 { PBKDF2(salt, 2048, hmacWithSHA256), aes256-CBC(iv) }
    kdf = _seq(
        _oid("1.2.840.113549.1.5.12"),
        _seq(_der(0x04, b"12345678"), _der(0x02, b"\x08\x00"),
             _seq(_oid("1.2.840.113549.2.9"), _der(0x05, b""))),
    )
    enc = _seq(_oid("2.16.840.1.101.3.4.1.42"), _der(0x04, b"\x11" * 16))
    pbes2 = _seq(_oid("1.2.840.113549.1.5.13"), _seq(kdf, enc))
    der = _seq(pbes2, _der(0x04, b"\x00" * 32))
    info = describe_key_der(der, "ENCRYPTED PRIVATE KEY")
    assert info["format"] == "ENCRYPTED-PKCS8"
    assert info["kdf"] == "PBKDF2"
    assert info["kdfIterations"] == "2048"
    assert info["kdfDigest"] == "SHA-256"
    assert info["cipher"] == "AES-256-CBC"


def test_legacy_tls_cipher_suites_parse():
    assert "3DES-CBC" in parse_tls_cipher_suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA")["parts"]
    assert "DES-CBC" in parse_tls_cipher_suite("TLS_RSA_WITH_DES_CBC_SHA")["parts"]
    assert "RC4" in parse_tls_cipher_suite("SSL_RSA_EXPORT_WITH_RC4_40_MD5")["parts"]
    assert "RC4" in parse_tls_cipher_suite("TLS_RSA_WITH_RC4_128_SHA")["parts"]


def test_symmetric_known_vectors():
    # AES-128-CBC NIST vector
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ct = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
    assert aes_cbc_decrypt(key, iv, ct) == bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    # OpenSSL 3DES-CBC vector (key bytes 0..23, IV '12345678')
    key3 = bytes(range(24))
    ct3 = bytes.fromhex("894bc3085426a441d10a0ee140053e90")
    assert des_cbc_decrypt(key3, b"12345678", ct3, triple=True) == b"12345678abcdefgh"


def test_rust_blake3_cipherkind_and_chacha_identifier():
    code = '''
fn f() {
    let h = blake3::hash(&key);
    let kind = CipherKind::AES_256_GCM;
    let x = CipherKind::CHACHA20_POLY1305;
    let c = ChaCha20Poly1305Cipher::nonce_size();
}
'''
    got = names(scan(code, "rust"))
    assert {"BLAKE3", "AES-256-GCM", "ChaCha20-Poly1305", "Poly1305"} <= got


def test_cpp_custom_implementation_identifiers():
    code = '''
typedef struct { int state; } ngx_md5_t;
void f() { ngx_md5_init(&ctx); }
int ecdsa_sign(const secp256k1_context* ctx);
void g() { ChaCha20Poly1305::Encrypt(...); }
'''
    got = names(scan(code, "c"))
    assert {"MD5", "ECDSA", "ChaCha20-Poly1305"} <= got


def test_python_tls_cipher_list_literals():
    code = '''
CIPHERS = "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256"
'''
    got = names(scan(code, "python"))
    assert {"ChaCha20-Poly1305", "AES-128-GCM", "ECDH", "DH"} <= got


def test_java_cipher_suite_literals_and_constants():
    code = '''
class Ciphers {
  Object x = Encryption.CHACHA20POLY1305;
  String a = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA";
}
'''
    got = names(scan(code, "java"))
    assert {"ChaCha20-Poly1305", "DH", "AES-128-CBC"} <= got


def test_php_localization_des_is_not_algorithm_but_cipher_config_is():
    code = r'''<?php
$labels['arialabeldes'] = 'des';
$config['cipher_method'] = 'aes-256-gcm';
'''
    got = names(scan(code, "php"))
    assert "DES" not in got
    assert "AES-256-GCM" in got


def test_csharp_dpapi_and_native_prng():
    code = '''
class X {
  void F() {
    ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
    var rng = new RNGCryptoServiceProvider();
  }
}
'''
    got = names(scan(code, "csharp"))
    assert {"DPAPI", "NATIVEPRNG"} <= got


def test_dsa_sha2_signature_oids_are_not_rsa():
    from pycbom.crypto import registry
    oid = "2.16.840.1.101.3.4.3.2"
    assert registry.lookup_oid(oid)["name"] == "DSA-SHA-256"
    assert registry.lookup_oid(oid)["digest"] == "SHA-256"
    assert registry.lookup_oid("2.16.840.1.101.3.4.3.3")["name"] == "DSA-SHA-384"


def test_java_destroy_session_literal_is_not_des():
    code = 'class Session { String SESSION_DESTROYED_EVENT = "destroySession"; }'
    got = names(scan(code, "java"))
    assert "DES" not in got


def test_java_hybrid_secp256r1_group_is_not_x25519():
    code = 'class T { Object g = "SecP256r1MLKEM768"; }'
    got = names(scan(code, "java"))
    assert "ECDH" in got and "ML-KEM-768" in got and "combiner" in got
    assert "X25519" not in got


def test_php_class_name_substring_is_not_rsa():
    code = "<?php class FolderSaveTest extends ActionTestCase {}"
    got = names(scan(code, "php"))
    assert "RSA" not in got


def test_cpp_member_rand_declaration_not_c_weak_random():
    code = "class R { public: I rand() noexcept; };"
    res = scan(code, "cpp")
    assert not [f for f in res.findings if f.rule_id == "py.c.weak.random"]


def test_c_generic_algorithm_location_after_include_is_aligned():
    code = "#include <stdint.h>\nstatic void f(void) {\n    ngx_md5_init(&ctx);\n}\n"
    res = scan(code, "c", path="sample.c")
    fs = [f for f in res.findings if f.rule_id == "py.c.algorithm" and "MD5" in f.message]
    assert fs and fs[0].location.line == 3


def test_c_alg_selector_literal():
    code = 'const char *alg = "RSA";'
    assert "RSA" in names(scan(code, "c"))


def test_secret_placeholders_and_metadata_names_not_flagged(tmp_path):
    f = tmp_path / "sample.py"
    f.write_text(
        'password = "$(packageReadPat)"\n'
        'FORM_PASSWORD = "j_password"\n'
        'USER_PASSWORD_FILE = "/etc/passwd"\n'
        'query = "SET PASSWORD = \'sql-secret-init\'"\n'
        'jwtRSAPubKey = "../../fixtures/server.crt"\n'
        'img = base64.b64decode("R0lGODlhDwAPAIAAAMDAwAAAACH5BAEAAAAALAAAAAAPAA8AQAINhI+py+0Po5y02otnAQA7")\n'
    )
    fs = [x for x in scan(f.read_text(), "python", path=f.name).findings]
    # scan_text uses production scope; exercise file scanner for secret rules
    res = pycbom.Scanner().scan_path(f)
    assert not [x for x in res.findings if x.rule_id.startswith("pycbom.secret")]
