"""Tests for first-class R language support."""

from __future__ import annotations

import pycbom
from pycbom.engine.lang import detect_language


def scan_text(code, path=None):
    return pycbom.Scanner().scan_text(code, "r", path=path or "sample.R")


def names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


def rules(res):
    return {f.rule_id for f in res.findings}


def test_r_language_detection():
    assert detect_language("script.R") == "r"
    assert detect_language("script.r") == "r"
    assert detect_language("run.Rscript") == "r"
    assert detect_language("report.Rmd") == "r"
    assert detect_language("DESCRIPTION") is None
    import pycbom.detectors.source as source
    assert "r" in source.supported_languages()


def test_r_openssl_primitives():
    code = '''
library(openssl)
key <- aes_keygen(32)
x <- aes_cbc_encrypt(data, key)
y <- aes_ctr_decrypt(x, key)
z <- aes_gcm_encrypt(data, key)
wrap <- aes_keywrap(key, kek)
k <- rsa_keygen(4096)
enc <- rsa_encrypt(data, k, oaep = TRUE)
ec <- ec_keygen("P-384")
dg <- sha256(data)
d1 <- md5(data)
s1 <- signature_create(data, hash = sha256, key = k)
ed <- ed25519_keygen()
ex <- x25519_diffie_hellman(key, pub)
'''
    res = scan_text(code, "openssl.R")
    got = names(res)
    assert {"AES-256", "AES-CBC", "AES-CTR", "AES-GCM", "AES-WRAP", "RSA-4096",
            "RSAES-OAEP", "RSA", "ECDSA", "SHA-256", "MD5", "Ed25519", "X25519"} <= got
    assert "py.r.import" in rules(res)
    # ec_keygen curve flows into ECDSA profile; check component metadata
    assert any(a.kind == "algorithm" and a.name == "ECDSA" and "secp384r1" in (a.profile.get("ellipticCurve") or "")
               for a in res.assets)


def test_r_digest_and_hmac():
    code = '''
library(digest)
h1 <- digest(data, algo = "sha256")
h2 <- digest(data, "blake3")
h3 <- digest(data, algo = "crc32")
h4 <- digest(data)
m <- hmac(key, data, algo = "sha1")
a <- AES(key, mode = "CBC")
sha1(data)
'''
    res = scan_text(code, "digest.R")
    got = names(res)
    assert {"SHA-256", "BLAKE3", "MD5", "HMAC-SHA-1", "AES-CBC", "SHA-1"} <= got
    assert "HMAC-SHA-256" not in got


def test_r_sodium_primitives():
    code = '''
library(sodium)
x <- data_encrypt(msg, key)
y <- auth_decrypt(cipher, key, pub)
s <- sig_sign(msg, sk)
p <- pubkey(sk)
d <- diffie_hellman(sk, pub)
h <- hash(msg)
h512 <- hash(msg, size = 64)
ps <- sha256(msg)
hm <- sha256(msg, key = key)
sc <- scrypt(pw, salt)
ar <- argon2(pw, salt)
ch <- chacha20(16, key, nonce)
'''
    res = scan_text(code, "sodium.R")
    got = names(res)
    assert {"XSalsa20-Poly1305", "Ed25519", "X25519", "BLAKE2b-256", "BLAKE2b-512",
            "HMAC-SHA-256", "SHA-256", "scrypt", "Argon2id", "ChaCha20"} <= got


def test_r_jose_and_jwt_algorithms():
    code = '''
a <- jose::jwt_encode_hmac(claim, secret)
b <- jose::jwt_encode_hmac(claim, secret, size = 512)
c <- jose::jwe_encrypt(payload, key, alg = "RSA-OAEP-256", enc = "A256GCM")
d <- jose::jwt_encrypt(claim, key, enc = "A128GCM")
e <- jwt::jwt_sign(claim, key, alg = "RS256")
'''
    res = scan_text(code, "jwt.R")
    got = names(res)
    assert {"HMAC-SHA-256", "HMAC-SHA-512", "RSAES-OAEP", "SHA-256", "AES-256-GCM",
            "AES-128-GCM", "RSASSA-PKCS1-v1_5-SHA-256"} <= got


def test_r_tls_verification_and_versions():
    code = '''
library(curl)
h <- new_handle()
handle_setopt(h, ssl_verifypeer = FALSE, ssl_verifyhost = 0)
h2 <- handle_setopt(h, sslversion = CURL_SSLVERSION_TLSv1)
h3 <- handle_setopt(h, sslversion = "TLSv1.2")
CURL_SSLVERSION_TLSv1 <- 1L
h4 <- handle_setopt(h, sslversion = CURL_SSLVERSION_TLSv1_3)
'''
    res = scan_text(code, "tls.R")
    fs = res.findings
    assert sum(1 for f in fs if f.rule_id == "py.r.tls.verify_bypass") == 1
    assert any(f.rule_id == "py.r.tls.weak" and f.location.line == 5 for f in fs)
    # TLSv1.2 constant definition line 7 must not be flagged as TLS config,
    # while the actual sslversion = CURL_SSLVERSION_TLSv1_3 on line 8 is detected.
    assert not any(f.rule_id.startswith("py.r.tls") and f.location.line == 7 for f in fs)
    assert any(f.rule_id == "py.r.tls.protocol" and f.location.line == 8 for f in fs)
    assert {"1.0", "1.2", "1.3"} <= {a.profile.get("version") for a in res.assets if a.kind == "protocol"}


def test_r_comments_raw_strings_and_function_definitions():
    code = '''
#' Cipher::aes_cbc_encrypt(x) in roxygen comment
# sha256(x) in comment
s <- "aes_gcm_encrypt(x)"
s2 <- r"(sha512(x) raw string)"
sha256 <- function(buf) {
  .Call(R_sha256, buf)
}
'''
    res = scan_text(code, "openssl.R")
    got = names(res)
    assert got == {"SHA-256"}
    f = [x for x in res.findings if x.rule_id == "py.r.crypto"]
    assert f and f[0].location.line == 6


def test_r_library_manifests(tmp_path):
    desc = tmp_path / "DESCRIPTION"
    desc.write_text('''Package: demo
Version: 1.0.0
Imports:
    openssl (>= 2.0.0),
    digest,
    methods
Suggests: jose, sodium
''')
    res = pycbom.Scanner().scan_path(desc)
    libs = {a.name: a.profile.get("purl") for a in res.assets if a.kind == "library"}
    assert "openssl" in libs and libs["openssl"].endswith("@2.0.0")
    assert "digest" in libs and "jose" in libs and "sodium" in libs
    assert "methods" not in libs
    assert "AES-256-GCM" in names(res)

    lock = tmp_path / "renv.lock"
    lock.write_text('{"Packages": {"openssl": {"Version": "2.2.0"}, "sodium": {"Version": "1.3.0"}}}')
    res2 = pycbom.Scanner().scan_path(lock)
    libs2 = {a.name: a.profile.get("purl") for a in res2.assets if a.kind == "library"}
    assert libs2["openssl"].endswith("@2.2.0") and libs2["sodium"].endswith("@1.3.0")


def test_r_markdown_code_chunks_only(tmp_path):
    f = tmp_path / "analysis.Rmd"
    f.write_text('''# Report

Prose mentions `openssl::sha256(x)` and Cipher::aes_cbc_encrypt.

```{r}
library(openssl)
x <- openssl::aes_gcm_encrypt(data, key)
```

More prose about md5 and RSA.
''')
    res = pycbom.Scanner().scan_path(f)
    got = names(res)
    assert "AES-GCM" in got
    assert "SHA-256" not in got
    assert "MD5" not in got
    assert "RSA" not in got
