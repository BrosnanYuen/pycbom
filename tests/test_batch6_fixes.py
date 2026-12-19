"""Regression tests for parity/audit fixes found on batch 6 repositories."""

from __future__ import annotations

import pycbom
from pycbom.crypto import registry
from pycbom.parse.certs import describe_key_der
from pycbom.scanner import _is_pem_text


def scan_text(code, language, path=None):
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


def test_extensionless_shell_script_shebang_detected(tmp_path):
    f = tmp_path / "lynis"
    f.write_text("#!/bin/sh\nmd5sum sample.tar.gz\nsha256sum sample.tar.gz\n")
    res = pycbom.Scanner().scan_path(f)
    assert {"MD5", "SHA-256"} <= names(res)


def test_conf_tls_ciphers_detected(tmp_path):
    f = tmp_path / "redis-tls.conf"
    f.write_text(
        "tls-ciphers ECDHE-RSA-AES256-GCM-SHA384\n"
        "tls-ciphersuites TLS_AES_256_GCM_SHA384\n"
        'tls-protocols "TLSv1.2 TLSv1.3"\n'
    )
    res = pycbom.Scanner().scan_path(f)
    got = names(res)
    assert {"ECDH", "RSASSA-PKCS1-v1_5", "AES-256-GCM", "SHA-384"} <= got
    assert any(a.kind == "protocol" and a.profile.get("version") == "1.2" for a in res.assets)


def test_java_keypair_constant_size_not_wrong_small_number():
    code = '''
class X {
  private static final int DEFAULT_RSA_KEY_SIZE_BITS = 2048;
  void f() throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
    RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(DEFAULT_RSA_KEY_SIZE_BITS, 65537);
    keyGen.initialize(spec, PRNG);
  }
}
'''
    got = names(scan_text(code, "java"))
    assert "RSA-2048" in got
    assert "RSA-256" not in got


def test_java_keyfactory_detected():
    got = names(scan_text('KeyFactory kf = KeyFactory.getInstance("EC");', "java"))
    assert "ECDSA" in got


def test_pbes1_and_pkcs12_pbe_metadata_parsed():
    # PBES1: pbeWithMD5AndDES-CBC { salt, 2048 }
    params = _seq(_der(0x04, b"12345678"), _der(0x02, b"\x08\x00"))
    alg = _seq(_oid("1.2.840.113549.1.5.3"), params)
    der = _seq(alg, _der(0x04, b"\x00" * 16))
    info = describe_key_der(der, "ENCRYPTED PRIVATE KEY")
    assert info["kdf"] == "PBKDF1"
    assert info["kdfDigest"] == "MD5"
    assert info["kdfIterations"] == "2048"
    assert info["cipher"] == "DES-CBC"
    # PKCS#12 PBE: pbeWithSHA1And3-KeyTripleDES-CBC { salt, 2048 }
    alg2 = _seq(_oid("1.2.840.113549.1.12.1.3"), params)
    der2 = _seq(alg2, _der(0x04, b"\x00" * 16))
    info2 = describe_key_der(der2, "ENCRYPTED PRIVATE KEY")
    assert info2["kdf"] == "PKCS12-KDF"
    assert info2["kdfDigest"] == "SHA-1"
    assert info2["cipher"] == "3DES-CBC"


def test_frodokem_sm2_oid_mappings():
    assert registry.lookup_oid("1.0.18033.2.2.7.1")["name"] == "FrodoKEM-976"
    assert registry.lookup_oid("1.0.18033.2.2.7.2")["name"] == "FrodoKEM-1344"
    assert registry.lookup_oid("1.2.156.10197.1.301")["name"] == "SM2"
    assert registry.lookup_oid("1.2.156.10197.1.501")["name"] == "SM2-SM3"


def test_rust_openssl_additional_primitives():
    code = '''
fn f() {
    let md = MessageDigest::shake_256();
    let mac = PKey::cmac(&cipher, key);
    argon2id(pass, salt, ad, secret, 3, 4, 65536, out);
    let group = EcGroup::from_curve_name(Nid::SECP384R1);
    let mut d = Deriver::new(&pkey);
    let dh = Dh::params_from_pem(FFDHE_2048);
    let cipher = Cipher::aes_192_cbc();
    let list = "ECDHE-RSA-AES256-GCM-SHA384";
}
'''
    got = names(scan_text(code, "rust"))
    assert {"SHAKE256", "CMAC", "Argon2id", "ECDSA", "ECDH", "DH",
            "AES-192-CBC", "AES-256-GCM"} <= got


def test_openssl_pkcs8_shell_pbe_ciphers():
    code = "#!/bin/sh\nopenssl pkcs8 -topk8 -v2 aes-256-cbc -in k -out a\nopenssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -in k -out b\n"
    got = names(scan_text(code, "shell", path="gen-certs.sh"))
    assert {"AES-256-CBC", "3DES"} <= got


def test_binary_der_with_embedded_pem_marker_is_not_text_pem():
    data = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\x00" * 20
    data += b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    assert _is_pem_text(data, ".p7b") is False


def test_secret_labels_templates_and_paths_not_flagged(tmp_path):
    f = tmp_path / "sample.java"
    f.write_text(
        'class X {\n'
        '  static final String SSL_KEYSTORE_PASSWORD = "ssl.keyStore.password";\n'
        '  static final String SYSPROP_SUPER_PASSWORD = "zookeeper.provider.superPassword";\n'
        '  String q = "SET PASSWORD = \'sql-secret-init\'";\n'
        '}\n'
    )
    res = pycbom.Scanner().scan_path(f)
    assert not [x for x in res.findings if x.rule_id.startswith("pycbom.secret")]

    ts = tmp_path / "init.ts"
    ts.write_text('const tpl = `\nSA_PASSWORD: "Admin12345"\n`;\n')
    res2 = pycbom.Scanner().scan_path(ts)
    assert not [x for x in res2.findings if x.rule_id.startswith("pycbom.secret")]
