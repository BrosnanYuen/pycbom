import pycbom


def scan(code, language, path=None):
    return pycbom.Scanner().scan_text(code, language, path=path or f"sample.{language}")


def names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


def test_python_language():
    code = '''
import hashlib, hmac, ssl
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from Crypto.Cipher import AES as PYAES
import bcrypt
hashlib.md5(b"x"); hashlib.sha3_256(b"x")
hmac.new(b"k", b"m", hashlib.sha256)
rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(ec.SECP384R1())
ed25519.Ed25519PrivateKey.generate()
AESGCM.generate_key(bit_length=256)
Cipher(algorithms.AES(b"k"*32), modes.CBC(b"i"*16))
PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"s", iterations=600000)
PYAES.new(b"k", PYAES.MODE_GCM)
bcrypt.hashpw(b"pw", bcrypt.gensalt())
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
requests.get("https://x", verify=False)
'''
    res = scan(code, "python")
    got = names(res)
    for expected in ("MD5", "SHA3-256", "HMAC-SHA-256", "RSA-2048", "ECDSA", "Ed25519", "AES-256-GCM", "AES-CBC", "PBKDF2", "AES-GCM", "bcrypt"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.python.ssl.protocol" in rules
    assert "py.python.ssl.verify_bypass" in rules


def test_javascript_language_and_const_propagation():
    code = '''
const crypto = require("node:crypto");
const { createHash: h } = require("crypto");
const ALGS = { kem: "ml-kem-768" };
const hashAlg = "sha256";
h(hashAlg);
crypto.createHash("md5");
crypto.createCipheriv("aes-256-gcm", key, iv);
crypto.createHmac("sha512", key);
crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
crypto.generateKeyPairSync(ALGS.kem);
crypto.generateKeyPairSync(process.env.X ?? "ml-dsa-65");
crypto.createPrivateKey({ key: seed, format: "raw-seed", asymmetricKeyType: "ml-kem-" + "512" });
const jwt = require("jsonwebtoken");
jwt.sign(payload, secret, { algorithm: "RS256" });
crypto.subtle.digest("SHA-256", data);
const tls = require("tls");
tls.createSecureContext({ minVersion: "TLSv1.1", rejectUnauthorized: false });
'''
    res = scan(code, "javascript")
    got = names(res)
    for expected in ("MD5", "SHA-256", "AES-256-GCM", "RSA-2048", "ML-KEM-768", "ML-DSA-65", "ML-KEM-512", "HMAC-SHA-512", "RSASSA-PKCS1-v1_5-SHA-256"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.js.node.crypto.keygen" in rules
    assert "py.js.jwt" in rules
    assert "py.js.tls.verify_bypass" in rules
    assert "py.js.tls.weak" in rules


def test_typescript_language():
    code = '''
import * as crypto from "node:crypto";
const alg: string = "aes-128-cbc";
crypto.createCipheriv(alg, key, iv);
const { sign } = require("jsonwebtoken");
sign(payload, secret, { algorithm: "ES256" });
'''
    res = scan(code, "typescript")
    got = names(res)
    assert "AES-128-CBC" in got
    assert "ECDSA-SHA-256" in got


def test_java_language():
    code = '''
import javax.crypto.Cipher;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.engines.AESEngine;
import io.jsonwebtoken.Jwts;
class Demo {
  void f() throws Exception {
    Cipher.getInstance("AES/GCM/NoPadding");
    Cipher.getInstance("AES/CBC/PKCS5Padding");
    MessageDigest.getInstance("MD5");
    java.security.Signature.getInstance("SHA256withRSA");
    javax.crypto.KeyPairGenerator.getInstance("RSA").initialize(2048);
    Mac.getInstance("HmacSHA256");
    javax.net.ssl.SSLContext.getInstance("TLSv1");
    Jwts.builder().signWith(key, Jwts.SIG.HS256);
    new AESEngine();
  }
}
'''
    res = scan(code, "java")
    got = names(res)
    for expected in ("AES-GCM", "AES-CBC", "MD5", "RSASSA-PKCS1-v1_5-SHA-256", "RSA-2048", "HMAC-SHA-256", "HMAC-SHA-256"):
        assert expected in got, (expected, got)
    assert any(a.kind == "protocol" and a.profile.get("version") == "1.0" for a in res.assets)
    assert "py.java.tls.weak" in {f.rule_id for f in res.findings}


def test_csharp_language():
    code = '''
using System.Security.Cryptography;
class Demo {
  void F() {
    SHA256.Create();
    Aes.Create();
    new AesGcm(key, 16);
    var rsa = RSA.Create(2048);
    new Rfc2898DeriveBytes("pw", salt, 100000, HashAlgorithmName.SHA256);
    var handler = new HttpClientHandler();
    handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
    SslStream.AuthenticateAsClient(host, null, SslProtocols.Tls, true);
    new SecurityAlgorithms.HmacSha256Signature();
  }
}
'''
    res = scan(code, "csharp")
    got = names(res)
    for expected in ("SHA-256", "AES", "AES-GCM", "RSA-2048", "PBKDF2", "HMAC-SHA-256"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.csharp.tls.verify_bypass" in rules
    assert "py.csharp.tls.protocol" in rules


def test_go_language():
    code = '''
package main
import (
 "crypto/aes"
 "crypto/cipher"
 "crypto/rsa"
 "crypto/sha256"
 "crypto/hmac"
 "crypto/ed25519"
 "crypto/tls"
 "golang.org/x/crypto/bcrypt"
 "crypto/sha3"
)
func f() {
 aes.NewCipher(key)
 cipher.NewGCM(block)
 rsa.GenerateKey(rand.Reader, 2048)
 sha256.New()
 hmac.New(sha256.New, key)
 ed25519.GenerateKey(rand.Reader)
 bcrypt.GenerateFromPassword(pw, 12)
 sha3.NewKMAC256(key, nil)
 _ = &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true,
   CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
   CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}
'''
    res = scan(code, "go")
    got = names(res)
    for expected in ("AES", "AES-GCM", "RSA-2048", "SHA-256", "HMAC-SHA-256", "Ed25519", "bcrypt", "KMAC256", "AES-128-GCM"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.go.tls.weak" in rules
    assert "py.go.tls.verify_bypass" in rules


def test_rust_language():
    code = '''
use ring::aead::AES_256_GCM;
use ring::digest::SHA256;
use sha2::Sha256;
use aes_gcm::Aes256Gcm;
use hmac::{Hmac, Mac};
use std::sync::Arc;
struct Demo;
fn f() {
    let _c = Aes256Gcm::new_from_slice(key);
    let _d = Sha256::digest(data);
    let _h = Hmac::<Sha256>::new_from_slice(key);
    let _r = rsa::RsaPrivateKey::new(&mut rng, 2048);
    let _v = rustls::ProtocolVersion::TLSv1_1;
    let _a = jsonwebtoken::Algorithm::RS256;
    ring::signature::ECDSA_P256_SHA256_ASN1;
}
'''
    res = scan(code, "rust")
    got = names(res)
    for expected in ("AES-256-GCM", "SHA-256", "HMAC-SHA-256", "RSA-2048", "RSASSA-PKCS1-v1_5-SHA-256", "ECDSA-SHA-256"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.rust.tls.weak" in rules
    assert "py.rust.jwt" in rules


def test_c_and_cpp_languages():
    code = r'''
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <sodium.h>
void f(EVP_PKEY *pkey) {
  EVP_sha256();
  EVP_aes_256_gcm();
  EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
  EVP_PKEY_CTX_new_id(EVP_PKEY_ML_KEM_768, NULL);
  RSA_generate_key_ex(rsa, 2048, e, NULL);
  HMAC(EVP_sha256(), key, 32, data, 4, out, &outlen);
  PKCS5_PBKDF2_HMAC(pw, n, salt, sl, 100000, EVP_sha256(), 32, out);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA");
  crypto_secretbox_easy(c, m, 3, n, k);
  const char *raw = R"(EVP_aes_256_gcm() in a raw string is not code)";
}
'''
    res = scan(code, "cpp")
    got = names(res)
    for expected in ("SHA-256", "AES-256-GCM", "ML-KEM-768", "RSA-2048", "HMAC-SHA-256", "PBKDF2", "AES-128-GCM", "RC4", "XSalsa20-Poly1305"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.c.openssl.verify_bypass" in rules
    assert "py.c.openssl.tls.weak" in rules

    cpp_code = '''
#include <botan/botan.h>
#include <cryptopp/gcm.h>
void f() {
  Botan::AES_256_GCM *x;
  new CryptoPP::GCM<CryptoPP::AES>();
  new CryptoPP::SHA256();
}
'''
    res2 = scan(cpp_code, "cpp")
    got2 = names(res2)
    assert "AES-256-GCM" in got2 and "SHA-256" in got2


def test_php_language():
    code = r'''<?php
$c = openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
$h = hash('sha256', $data);
$hm = hash_hmac('sha512', $data, $key);
$pw = password_hash($pw, PASSWORD_ARGON2ID);
sodium_crypto_secretbox($m, $n, $k);
$jwt = JWT::encode($payload, $key, 'RS256');
$ctx = stream_context_create(['ssl' => ['verify_peer' => false]]);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
$r = rand(1, 10);
$sig = openssl_sign($data, $sigout, $key, OPENSSL_ALGO_SHA256);
'''
    res = scan(code, "php")
    got = names(res)
    for expected in ("AES-256-CBC", "SHA-256", "HMAC-SHA-512", "Argon2id", "XSalsa20-Poly1305", "RSASSA-PKCS1-v1_5-SHA-256"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.php.tls.verify_bypass" in rules
    assert "py.php.random.weak" in rules


def test_shell_language():
    code = '''
#!/bin/sh
openssl enc -aes-256-cbc -in a -out b
openssl dgst -sha256 -hmac secret data
openssl genrsa 2048
ssh-keygen -t rsa -b 1024 -f key
ssh -o KexAlgorithms=diffie-hellman-group1-sha1 -o StrictHostKeyChecking=no host
gpg --symmetric --cipher-algo AES256 --digest-algo SHA1 file
keytool -genkeypair -keyalg RSA -keysize 2048 -sigalg SHA256withRSA
md5sum file
curl --insecure --tlsv1.1 https://example.com
export NODE_TLS_REJECT_UNAUTHORIZED=0
echo "AES-256-CBC in an echo is not a use"
'''
    res = scan(code, "shell")
    got = names(res)
    for expected in ("AES-256-CBC", "HMAC-SHA-256", "RSA-2048", "RSA-1024", "AES-256", "SHA-1", "RSASSA-PKCS1-v1_5-SHA-256", "MD5"):
        assert expected in got, (expected, got)
    rules = {f.rule_id for f in res.findings}
    assert "py.shell.ssh.verify_bypass" in rules
    assert "py.shell.env.verify_bypass" in rules
    assert "py.shell.curl.verify_bypass" in rules
