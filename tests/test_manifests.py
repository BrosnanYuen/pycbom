import json
from pathlib import Path

import pycbom


def scan(tmp_path, name, text):
    f = tmp_path / name
    f.write_text(text)
    return pycbom.Scanner(pycbom.ScanConfig(include_skipped=True)).scan_path(str(f))


def libs(res):
    return {a.profile.get("purl", "").split("@")[0].split("/")[-1].lower(): a for a in res.assets if a.kind == "library"}


def test_package_json(tmp_path):
    res = scan(tmp_path, "package.json", json.dumps({
        "dependencies": {"crypto-js": "^4.2.0", "jsonwebtoken": "9.0.2", "express": "4.18.0"},
        "devDependencies": {"bcryptjs": "2.4.3"},
    }))
    names = libs(res)
    assert "crypto-js" in names and "jsonwebtoken" in names and "bcryptjs" in names
    assert names["crypto-js"].profile["purl"] == "pkg:npm/crypto-js@^4.2.0".replace("^", "") or names["crypto-js"].profile["purl"].startswith("pkg:npm/crypto-js")
    assert any(f.rule_id == "pycbom.dep.crypto_library" for f in res.findings)


def test_requirements_and_pqc_readiness(tmp_path):
    res = scan(tmp_path, "requirements.txt", "cryptography==48.0.0\npycryptodome==3.20.0\nrequests==2.31.0\n")
    names = libs(res)
    assert "cryptography" in names and "pycryptodome" in names
    crypt = names["cryptography"]
    assert crypt.properties.get("cdx:crypto:pqc:libraryReadyFrom") == "48.0.0"
    assert crypt.properties.get("cdx:crypto:pqc:libraryHasPqApi") == "true"


def test_pyproject_toml(tmp_path):
    res = scan(tmp_path, "pyproject.toml", """
[project]
name = "demo"
dependencies = [
  "cryptography>=42.0.0",
  "pynacl>=1.5.0",
]
""")
    names = libs(res)
    assert "cryptography" in names and "pynacl" in names
    assert names["cryptography"].properties.get("cdx:crypto:pqc:libraryHasPqApi") == "false"


def test_go_mod(tmp_path):
    res = scan(tmp_path, "go.mod", """
module example.com/demo

go 1.24
require (
  golang.org/x/crypto v0.31.0
  github.com/golang-jwt/jwt/v5 v5.2.1
)
""")
    purls = [a.profile.get("purl", "") for a in res.assets if a.kind == "library"]
    assert any("x/crypto" in p for p in purls)
    assert any("golang-jwt" in p for p in purls)
    assert any("stdlib" in p or "go@" in p or "pkg:golang/stdlib" in p for p in purls) or any("go" == a.name for a in res.assets if a.kind == "library")


def test_pom_xml(tmp_path):
    res = scan(tmp_path, "pom.xml", """
<project><dependencies>
  <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.79</version></dependency>
  <dependency><groupId>com.nimbusds</groupId><artifactId>nimbus-jose-jwt</artifactId><version>9.37.3</version></dependency>
</dependencies></project>
""")
    names = libs(res)
    assert any("bouncycastle" in k for k in names)
    assert any("nimbus" in k for k in names)


def test_cargo_composer_csproj_gemfile(tmp_path):
    res = scan(tmp_path, "Cargo.toml", """
[dependencies]
ring = "0.17"
serde = "1.0"
""")
    assert any("ring" in k for k in libs(res))

    res = scan(tmp_path, "composer.json", json.dumps({"require": {"phpseclib/phpseclib": "^3.0", "firebase/php-jwt": "^6.0"}}))
    assert any("phpseclib" in k for k in libs(res))

    res = scan(tmp_path, "app.csproj", '<Project><ItemGroup><PackageReference Include="BouncyCastle" Version="2.0.0" /></ItemGroup></Project>')
    assert any("bouncycastle" in k for k in libs(res))

    res = scan(tmp_path, "Gemfile", "source 'https://rubygems.org'\ngem 'jwt', '~> 2.7'\ngem 'rails'\n")
    assert any("jwt" in k for k in libs(res))
