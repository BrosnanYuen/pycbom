"""Tests for first-class Kotlin and Groovy language support."""

from __future__ import annotations

import pycbom
from pycbom.engine.lang import detect_language


def scan_text(code, language, path=None):
    return pycbom.Scanner().scan_text(code, language, path=path or f"sample.{language}")


def names(res):
    return {a.name for a in res.assets if a.kind == "algorithm"}


def test_language_detection_kotlin_groovy():
    assert detect_language("Main.kt") == "kotlin"
    assert detect_language("build.gradle.kts") == "kotlin"
    assert detect_language("script.kts") == "kotlin"
    assert detect_language("Demo.groovy") == "groovy"
    assert detect_language("build.gradle") == "groovy"
    assert detect_language("init.gradle") == "groovy"
    assert detect_language("Jenkinsfile") == "groovy"
    import pycbom.detectors.source as source
    assert "kotlin" in source.supported_languages()
    assert "groovy" in source.supported_languages()


def test_kotlin_jca_jwt_keyproperties_random_and_templates():
    code = '''
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest
import kotlin.random.Random
import com.auth0.jwt.algorithms.Algorithm
private const val CONTENT_DIGEST = "SHA-256"
class X(val encryptAlgorithm: String = "AES", val signAlgorithm: String = "HmacSHA256") {
  fun f() {
    val a = Cipher.getInstance("$encryptAlgorithm/CBC/PKCS5PADDING")
    val b = MessageDigest.getInstance(CONTENT_DIGEST)
    val c = Mac.getInstance(signAlgorithm)
    val d = SecretKeySpec(byteArrayOf(), "DESede")
    val e = Algorithm.HMAC256("secret")
    val r = Random.nextInt()
    val p = KeyProperties.KEY_ALGORITHM_AES
  }
}
'''
    res = scan_text(code, "kotlin", path="X.kt")
    got = names(res)
    assert {"AES-CBC", "SHA-256", "HMAC-SHA-256", "3DES", "AES"} <= got
    rules = {f.rule_id for f in res.findings}
    assert "py.kotlin.weak.random" in rules
    assert "py.java.jwt" in rules


def test_kotlin_raw_strings_and_comments_masked():
    code = '''
/* Cipher.getInstance("DES/ECB/NoPadding") */
// MessageDigest.getInstance("MD5")
val doc = """
Cipher.getInstance("RC4")
MessageDigest.getInstance("SHA-1")
"""
val real = Cipher.getInstance("AES/GCM/NoPadding")
'''
    res = scan_text(code, "kotlin", path="Mask.kt")
    got = names(res)
    assert "AES-GCM" in got
    assert not ({"DES", "DES-ECB", "MD5", "RC4", "SHA-1"} & got)


def test_groovy_codecs_java_crypto_and_password_encoders():
    code = '''
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.springframework.security.crypto.bcrypt.BCrypt
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder
class Y {
  static final String SHA_256 = "SHA-256"
  private static final String HMAC_SHA256 = "HmacSHA256"
  def run() {
    def h = 'x'.encodeAsSHA256()
    def m = 'x'.encodeAsMD5()
    MessageDigest md = MessageDigest.getInstance(SHA_256)
    String algorithm = HMAC_SHA256
    Mac mac = Mac.getInstance(algorithm)
    Cipher c = Cipher.getInstance('AES/GCM/NoPadding')
    SecretKeySpec k = new SecretKeySpec(bytes, 'AES')
    BCrypt.hashpw('pw', BCrypt.gensalt())
    Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()
    SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8()
    Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()
  }
}
'''
    res = scan_text(code, "groovy", path="Y.groovy")
    got = names(res)
    assert {"SHA-256", "MD5", "HMAC-SHA-256", "AES-GCM", "AES", "bcrypt", "Argon2id", "scrypt", "PBKDF2"} <= got
    assert "py.groovy.codec" in {f.rule_id for f in res.findings}


def test_groovy_multiline_strings_comments_masked():
    code = """
/* Cipher.getInstance("DES") */
// new Random()
def doc = '''
MessageDigest.getInstance("MD5")
'''
def real = Cipher.getInstance("AES/CBC/PKCS5Padding")
"""
    res = scan_text(code, "groovy", path="Mask.groovy")
    got = names(res)
    assert "AES-CBC" in got
    assert not ({"DES", "MD5"} & got)


def test_gradle_manifest_dependencies_and_dsl_source(tmp_path):
    f = tmp_path / "build.gradle"
    f.write_text('''
def bouncycastleVersion = "1.85"
dependencies {
    implementation 'org.bouncycastle:bcprov-jdk18on:${bouncycastleVersion}'
    api 'com.nimbusds:nimbus-jose-jwt'
    implementation("com.google.crypto.tink:tink-android:1.15.0")
    testImplementation group: 'org.springframework.security', name: 'spring-security-crypto', version: '6.2.0'
    implementation "org.conscrypt:conscrypt-android:${missingVersion}"
}
def digest = java.security.MessageDigest.getInstance("SHA-256")
''')
    res = pycbom.Scanner().scan_path(f)
    libs = {a.name: a.profile.get("purl") for a in res.assets if a.kind == "library"}
    assert "org.bouncycastle:bcprov-jdk18on" in libs
    assert libs["org.bouncycastle:bcprov-jdk18on"].endswith("@1.85")
    assert "com.nimbusds:nimbus-jose-jwt" in libs
    assert "com.google.crypto.tink:tink-android" in libs
    assert "org.springframework.security:spring-security-crypto" in libs
    assert "org.conscrypt:conscrypt-android" in libs
    assert all("${" not in (purl or "") for purl in libs.values())
    assert "SHA-256" in names(res)


def test_version_catalog_manifest(tmp_path):
    f = tmp_path / "libs.versions.toml"
    f.write_text('''
[versions]
jwt = "4.6.2"
[versions]
bouncy = "1.85"
[libraries]
java-jwt = { module = "com.auth0:java-jwt", version.ref = "jwt" }
bcprov = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bouncy" }
''')
    res = pycbom.Scanner().scan_path(f)
    libs = {a.name: a.profile.get("purl") for a in res.assets if a.kind == "library"}
    assert libs["com.auth0:java-jwt"].endswith("@4.6.2")
    assert libs["org.bouncycastle:bcprov-jdk18on"].endswith("@1.85")
