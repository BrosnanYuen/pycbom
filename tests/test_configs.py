from pathlib import Path

import pycbom

FIX = Path(__file__).parent / "fixtures"


def scan_file(path, name):
    cfg = pycbom.ScanConfig(include_skipped=True, include_certificates=True)
    return pycbom.Scanner(cfg).scan_path(str(path))


def write(tmp_path, name, text):
    f = tmp_path / name
    f.write_text(text)
    return f


def test_nginx_config(tmp_path):
    f = write(tmp_path, "nginx.conf", """
server {
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA;
  ssl_ecdh_curve X25519MLKEM768;
  ssl_certificate /etc/ssl/cert.pem;
}
""")
    res = scan_file(f, "nginx.conf")
    protos = {(a.profile.get("protocolType"), a.profile.get("version")) for a in res.assets if a.kind == "protocol"}
    assert ("tls", "1.0") in protos and ("tls", "1.2") in protos
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "AES-128-GCM" in names and "RC4" in names
    rules = {x.rule_id for x in res.findings}
    assert "pycbom.config.weak_tls" in rules
    assert "pycbom.config.nginx" in rules


def test_apache_config(tmp_path):
    f = write(tmp_path, "httpd.conf", """
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384
""")
    res = scan_file(f, "httpd.conf")
    versions = {a.profile.get("version") for a in res.assets if a.kind == "protocol"}
    assert "1.2" in versions and "1.3" in versions
    assert "1.0" not in versions
    assert "AES-256-GCM" in {a.name for a in res.assets if a.kind == "algorithm"}


def test_openssl_cnf_fixture():
    res = scan_file(FIX / "configs" / "openssl.cnf", "openssl.cnf")
    assert res.assets
    assert any(a.kind == "protocol" for a in res.assets) or any(
        a.kind == "algorithm" for a in res.assets
    )


def test_java_security(tmp_path):
    f = write(tmp_path, "java.security", """
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA
jdk.tls.namedGroups=x25519, secp256r1, X25519MLKEM768
jdk.tls.client.protocols=TLSv1, TLSv1.1
""")
    res = scan_file(f, "java.security")
    rules = {x.rule_id for x in res.findings}
    assert "pycbom.config.java_security" in rules
    assert any(f_loc.message.startswith("java.security jdk.tls.disabledAlgorithms") for f_loc in res.findings)
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "X25519" in names or "combiner" in names


def test_sshd_config(tmp_path):
    f = write(tmp_path, "sshd_config", """
KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256
Ciphers aes256-cbc,aes256-gcm@openssh.com
MACs hmac-md5,hmac-sha2-256
HostKey /etc/ssh/ssh_host_rsa_key
""")
    res = scan_file(f, "sshd_config")
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "DH" in names and "X25519" in names and "AES-256-CBC" in names and "HMAC-MD5" in names
    assert "SSH" in {a.name for a in res.assets if a.kind == "protocol"}
    assert "pycbom.config.weak_tls" in {x.rule_id for x in res.findings}


def test_ipsec_openvpn_haproxy(tmp_path):
    f = write(tmp_path, "ipsec.conf", """
conn %default
  ike=aes256gcm16-prfsha384-ecp384!
  esp=aes128-sha256-modp2048!
""")
    res = scan_file(f, "ipsec.conf")
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "AES-256-GCM" in names and "ECDH" in names and "DH" in names
    assert any(a.kind == "protocol" and a.profile.get("protocolType") == "ipsec" for a in res.assets)

    f = write(tmp_path, "client.ovpn", """
cipher AES-256-CBC
auth SHA1
tls-cipher TLS-DHE-RSA-WITH-AES-256-GCM-SHA384
""")
    res = scan_file(f, "client.ovpn")
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "AES-256-CBC" in names
    assert "pycbom.config.weak_tls" in {x.rule_id for x in res.findings}

    f = write(tmp_path, "haproxy.cfg", """
frontend https
  bind *:443 ssl crt /etc/cert.pem ciphers ECDHE-RSA-AES256-GCM-SHA384 ssl-min-ver TLSv1.1
""")
    res = scan_file(f, "haproxy.cfg")
    assert any(a.kind == "protocol" for a in res.assets)
    assert "pycbom.config.weak_tls" in {x.rule_id for x in res.findings}


def test_transport_config(tmp_path):
    f = write(tmp_path, "application.properties", """
spring.datasource.url=jdbc:postgresql://db/app?sslmode=disable
kafka.security.protocol=PLAINTEXT
quarkus.datasource.jdbc.url=jdbc:mysql://db/app?useSSL=false&trustServerCertificate=true
""")
    res = scan_file(f, "application.properties")
    rules = {x.rule_id for x in res.findings}
    assert "pycbom.config.cleartext" in rules
    assert "pycbom.config.verify_bypass" in rules

    f = write(tmp_path, ".env", "NODE_TLS_REJECT_UNAUTHORIZED=0\n")
    res = scan_file(f, ".env")
    assert "pycbom.config.verify_bypass" in {x.rule_id for x in res.findings}


def test_terraform_resources(tmp_path):
    f = write(tmp_path, "main.tf", """
resource "tls_private_key" "k" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
resource "aws_kms_key" "kms" {
  key_spec = "RSA_2048"
}
resource "aws_lb_listener" "l" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_cloudfront_distribution" "cf" {
  minimum_protocol_version = "TLSv1"
}
""")
    res = scan_file(f, "main.tf")
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "RSA-2048" in names
    assert "RSA" in names or "RSA-2048" in names
    rules = {x.rule_id for x in res.findings}
    assert "pycbom.config.weak_tls" in rules
    assert any(a.kind == "protocol" for a in res.assets)


def test_kubernetes_config(tmp_path):
    f = write(tmp_path, "cert.yaml", """
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: demo
spec:
  secretName: demo-tls
  privateKey:
    algorithm: RSA
    size: 2048
  issuerRef:
    name: letsencrypt
""")
    res = scan_file(f, "cert.yaml")
    names = {a.name for a in res.assets if a.kind == "algorithm"}
    assert "RSA-2048" in names
