# Parity report

The parity contract is tracked in `tests/parity/manifest.yaml` and enforced by
`tests/test_parity.py` and `tools/check_parity_manifest.py`.

| Reference tool | Capabilities in manifest | Covered | Partial | Deferred |
|---|---:|---:|---:|---:|
| cryptoscan | 94 | 94 | 0 | 0 |
| cdxgen | 23 | 18 | 5 | 0 |
| cbom-generator | 12 | 8 | 4 | 0 |
| cbomkit | 7 | 6 | 0 | 1 |
| cbomkit-theia | 7 | 4 | 2 | 1 |

Covered means the capability has an implemented detector/API and, where
applicable, a reproducible fixture test. Partial/deferred items are listed in the
manifest with notes (for example full gitleaks rule set, OCI image scans, full
cbomkit behaviour taxonomy, full TLS-agility property set).

## Language matrix

| Language | Rule pack | Key detector capabilities |
|---|---|---|
| JavaScript / TypeScript | `py.js.*` | Node crypto, WebCrypto, JOSE/JWT, crypto-js, node-forge, jsrsasign, noble, TLS options, const/alias propagation |
| Python | `py.python.*` | hashlib, hmac, ssl, pyca cryptography, pycryptodome, nacl, bcrypt/passlib, JWT, paramiko, liboqs/circl, subprocess openssl |
| Java | `py.java.*` | JCA/JCE factories + transformation parsing, JSSE, BouncyCastle lightweight, JWT libs, DigestUtils, Spring encoders |
| C# | `py.csharp.*` | System.Security.Cryptography, .NET TLS, JWT, BouncyCastle, BCrypt.Net, PasswordHasher |
| Go | `py.go.*` | crypto stdlib, x/crypto, crypto/tls config, JWT, KMAC/SHAKE, math/rand |
| Rust | `py.rust.*` | ring, RustCrypto, rustls, openssl crate, jsonwebtoken/josekit |
| C / C++ | `py.c.*` | OpenSSL, mbedTLS, libsodium, Crypto++, Botan, wolfSSL |
| PHP | `py.php.*` | openssl_*, hash*, password_*, sodium_*, mcrypt, phpseclib/defuse/Laravel, JWT |
| Shell | `py.shell.*` | openssl, ssh-keygen/ssh, gpg, keytool, curl/wget, digest tools, htpasswd, cryptsetup, certbot, KMS CLIs |
| Certificates / keys | `pycbom.cert.*`, `pycbom.key.*`, `pycbom.trust.*` | X.509, PKCS#7/12, JKS/JCEKS, JWK, SSH, OpenPGP, CSR, trust table |
| Config / infra / deps / secrets | `pycbom.config.*`, `pycbom.dep.*`, `pycbom.secret.*`, `pycbom.host.*` | nginx/Apache/OpenSSL/java.security/SSH/VPN/DB/K8s/Terraform/transport configs, crypto manifests, secrets & KMS refs, host facts |
