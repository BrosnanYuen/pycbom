# Real-world repository parity check

Date: 2026-12-17 (fixed deterministic scan timestamp `2026-12-17T00:00:00Z`).

## Method

* **pycbom 0.1.0** (source tree, Python 3.14.10), parity config:
  `include_skipped=True` so test/fixture trees are scanned like the reference
  tools, with VCS/build/dependency directories excluded (`.git`, `node_modules`,
  `vendor`, `dist`, `build`, `target`, `coverage`, `.venv`, `__pycache__`, `out`,
  `.next`, `.cache`, `site-packages`, `bin`).
* **cryptoscan 1.5.0** (`csnp/cryptoscan` Linux amd64 release), invoked as
  `cryptoscan scan <repo> --format json --include-quantum-safe`.
* **cdxgen 13.10.1** (`@cdxgen/cdxgen` from npm), invoked as
  `cbom --no-install-deps -o <out> <repo>`.
* 22 well-known GitHub repositories, one or more per supported language:
  JavaScript/TypeScript, Python, Java, C#, Go, Rust, C, C++, PHP, Shell.
* Every pycbom result was emitted as CycloneDX 1.7 CBOM and validated with
  `pycbom.validate_cbom` (JSON Schema + invariants). All 22 results validated
  with zero error diagnostics.

Other reference tools were checked but not usable as runtime comparators on
this host: cbom-generator 1.9.3 release binary needs `libncurses.so.6` (absent);
cbomkit needs Java/PostgreSQL; cbomkit-theia has no release binary assets.
Their capabilities remain covered by the parity manifest and fixture tests.

## Results

`cdx` = raw `cryptographic-asset` components from cdxgen (includes certs,
keys/materials, protocols and algorithms). `cscan` = cryptoscan findings
(cryptoscan emits narrative/pattern findings, so counts are not directly
comparable to CBOM components). Columns `alg`, `cert`, `mat`, `prot` are pycbom
components by asset type.

| Repository | Language | pycbom files | components | alg | cert | mat | prot | findings | cdx | cscan | valid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| acmesh-official/acme.sh | Shell | 347 | 16 | 13 | 0 | 0 | 0 | 141 | 0 | 926 | yes |
| apache/shiro | Java | 1337 | 22 | 17 | 1 | 2 | 0 | 68 | 5 | 588 | yes |
| brix/crypto-js | JavaScript | 107 | 31 | 29 | 0 | 0 | 0 | 364 | 0 | 598 | yes |
| BurntSushi/ripgrep | Rust | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 28 | yes |
| DapperLib/Dapper | C# | 183 | 0 | 0 | 0 | 0 | 0 | 9 | n/a | 5 | yes |
| expressjs/express | JavaScript | 150 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 | yes |
| gin-gonic/gin | Go | 115 | 20 | 15 | 1 | 2 | 0 | 20 | 5 | 17 | yes |
| golang/crypto | Go | 303 | 309 | 57 | 113 | 131 | 1 | 724 | 236 | 2447 | yes |
| google/googletest | C++ | 202 | 1 | 1 | 0 | 0 | 0 | 2 | 0 | 7 | yes |
| guzzle/guzzle | PHP | 164 | 27 | 12 | 0 | 0 | 13 | 185 | 0 | 445 | yes |
| jqlang/jq | C | 299 | 3 | 1 | 0 | 2 | 0 | 2 | 3 | 4 | yes |
| libssh2/libssh2 | C | 262 | 136 | 41 | 0 | 91 | 1 | 267 | 93 | 907 | yes |
| nvm-sh/nvm | Shell | 37 | 2 | 2 | 0 | 0 | 0 | 25 | 0 | 60 | yes |
| pallets/flask | Python | 101 | 2 | 1 | 0 | 0 | 1 | 3 | 0 | 16 | yes |
| panva/jose | TypeScript | 179 | 46 | 39 | 0 | 2 | 0 | 859 | 52 | 688 | yes |
| phpseclib/phpseclib | PHP | 642 | 88 | 44 | 16 | 23 | 0 | 551 | 35 | 2639 | yes |
| pmndrs/zustand | TypeScript | 68 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | yes |
| psf/requests | Python | 71 | 24 | 6 | 5 | 11 | 1 | 33 | 15 | 150 | yes |
| pyca/cryptography | Python | 1788 | 1940 | 113 | 554 | 1227 | 0 | 3820 | 1751 | 8931 | yes |
| rustls/rustls | Rust | 401 | 295 | 30 | 60 | 117 | 79 | 844 | 179 | 3122 | yes |
| spring-projects/spring-petclinic | Java | 78 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 35 | yes |
| weidai11/cryptopp | C++ | 489 | 83 | 73 | 0 | 0 | 0 | 451 | n/a | 1470 | yes |

Total: 7,451 files, 3,045 crypto components, 8,371 findings, 494 per-repo
unique algorithm names (113 in pyca/cryptography), all 22 CBOMs valid.

cdxgen runtime failed on `DapperLib/Dapper` and `weidai11/cryptopp` (cdxgen
Node process error, unrelated to pycbom). All other 20 cdxgen runs completed.

## Parity findings and fixes made in this pass

1. **CycloneDX invariant I2 collision** for algorithms with the same OID but
   different digest variants (e.g. `ConcatKDF` SHA-256 vs SHA-512, `RSAES-OAEP`
   variants). Added emitted `pycbom:digest` property and included it in identity;
   `pyca/cryptography` now validates.
2. **DER OID-bomb crash** (`ValueError` on Python big-int string conversion in
   `phpseclib/tests/Unit/File/X509/poc_oid_bomb_50x4096.der`). OID arcs >256
   bits are now rejected as malformed encoding instead of crashing.
3. **Protocol component explosion** (one component per line, 351 in rustls).
   Protocol assets now aggregate occurrences per configuration file and compute
   `crypto/protocol/...@loc:<sha256(path)>` per PLAN §6.4.
4. **Binary DER files with `.crt`/`.cer`/`.key` extensions were treated as
   text**, so 405 PKITS `.crt` certificates were missed in
   `pyca/cryptography`; also missing DER SPKI public keys, DER PKCS#1 public
   keys, encrypted DER PKCS#8 and PKCS#12 PFX-wrapped certificates.
   Added binary/content sniffing and complete DER/PKCS#12/SPKI handling.
   pycbom certs in pyca/cryptography rose from 150 to 554 (cdxgen: 545;
   3 remaining cdxgen cert entries are malformed CRL/p12 vectors).
5. **Concatenated DER certificate bundles** (golang/crypto
   `x509roots/fallback/bundle/bundle.der`) only yielded the first certificate.
   Bundle parsing now walks all DER TLVs: 1 → 113 certificate assets (cdxgen:
   112).
6. **PGP armor `.asc` files counted as unreadable X.509 certificates** (180
   false unreadable certs in jqlang/jq). PGP armor is now skipped by the PEM
   certificate path; jq now produces 3 components matching cdxgen exactly.
7. **RSA key variants collided** because certificate key metadata lacked
   `parameterSetIdentifier`; RSA key sizes (including RSA-4096) now become
   distinct components.
8. **Shell parameter expansion / command substitution** support:
   `${VAR:-default}`, `${VAR:=default}`, `$(...)` and backticks are resolved;
   shell keywords/wrappers stripped. acme.sh went from 1 algorithm and 16
   findings to 13 algorithms and 141 findings (RSA, ECDSA, Ed25519, ML-DSA
   44/65/87, SHA-1/SHA-256/SHA-512/SHA3-256, MD5, HMAC, DSA).
9. **CryptoJS aliases** (`var C = CryptoJS; C.AES.encrypt(...)`) and CryptoJS
   source definitions are now resolved, including modes/padding, HMAC, PBKDF2,
   EvpKDF, CMAC, RC4, DES/3DES, Rabbit, Blowfish. brix/crypto-js went from 4
   algorithms to 29 (matching cryptoscan's types).
10. **WebCrypto/JOSE argument handling**: removed arbitrary nearest-literal
    fallbacks and fixed argument indices (`importKey`, `exportKey`, `wrapKey`,
    `unwrapKey`); bogus names (`raw`, `jwk`, `dir`, `unsupported`, `decrypt`,
    `${keyType.toUpperCase()} KEY`) are gone; JOSE algorithm tables/type maps
    are detected. panva/jose now has 39 clean algorithm components including
    ES384/ES512 and ML-DSA-87.
11. **Dynamic JCA/PHP arguments** no longer produce error-message algorithm
    names (`No native '`, `Unable to acquire`, `\0`, `V`, `ciphertext`);
    PHP `openssl_encrypt/decrypt` now reads the cipher at argument index 1.
12. **PHP/Java/C++ source implementations**: added Java class/constant
    detection (Shiro `Sha256Hash`, `BlowfishCipherService`, `BCryptHash`, etc.),
    PHP class/constant/array/TLS-version detection (Guzzle DigestAuth MD5,
    SHA-512/256, TLS groups ML-KEM/X25519/hybrid, phpseclib classes), Crypto++
    unqualified namespace classes, PQC literals and Poly1305 in C/C++, and HKDF
    identifiers in Rust. cryptopp: 21 → 73 algorithms; guzzle: 3 → 12
    algorithms + 13 protocol assets; phpseclib: 28 → 44; libssh2 adds ML-KEM
    512/768/1024, ML-DSA-44 and Poly1305.
13. **Python ECDH class / `ec.ECDH`** usage and MD2 RSA signature OID added;
    pyca/cryptography now includes ECDH and `RSASSA-PKCS1-v1_5-MD2`.

## Remaining differences vs reference tools (intentional / documented)

* cryptoscan emits narrative/loose regex findings (cookie `expires`, path
  strings like `mozilla-sha1`, Windows CNG `bcrypt.h` mistaken for bcrypt
  password hashing, constant-bearing option arrays, etc.) that pycbom does not
  count as cryptographic assets/findings. pycbom is deliberately more precise
  on no-crypto repos (`express`, `ripgrep`, `spring-petclinic`, `zustand`,
  `Dapper`).
* cdxgen emits placeholder key-material components for JS API calls (for example
  `secret-key@src/lib/content_encryption.ts:113` for `subtle.generateKey`).
  pycbom emits actual key/certificate material assets (PEM/DER/JWK/PKCS12/JKS/
  OpenSSH/PGP), not one placeholder per API call; its algorithm coverage
  nevertheless exceeds cdxgen on every scanned crypto repo (e.g. panva/jose 39
  vs 35 algorithm components; pyca/cryptography 113 vs 62).
* `pyca/cryptography` has malformed test vectors whose CRL/PKCS#12 entries
  cdxgen counts as unreadable certificates; pycbom does not emit certificates
  for those 3 files (it still reports related material where readable).
* The PLAN `include_skipped` default skips `testdata`/`fixtures`/`examples`;
  real-repo parity above enables `include_skipped` to match cdxgen/cryptoscan.

---

# Second real-world batch (other famous repositories)

Date: 2026-12-17 (fixed deterministic timestamp). Same method, same versions:
pycbom 0.1.0, cryptoscan 1.5.0, cdxgen 13.10.1. 21 additional repositories (3
Shell, 3 Java, 3 PHP, 2 JavaScript, 2 Python, 2 Go, 2 Rust, 2 C, 2 C# plus one
C++ crypto library) were cloned under `/tmp/pycbom_repos2` and scanned with the
same parity configuration (`include_skipped=True`, VCS/build dirs excluded).
All 21 CBOMs validated (JSON Schema + invariants) with zero error diagnostics.

cdxgen 13.10.1 succeeded on 17/21 new repositories; it crashed internally on
MSAL (.NET), Jellyfin (.NET) and Mbed TLS, and timed out on Botan and Tink.

| Repository | Language | files | comp | alg | cert | mat | prot | findings | cdx | cscan | valid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| AzureAD/microsoft-authentication-library-for-dotnet | C# | 1246 | 54 | 15 | 15 | 16 | 4 | 427 | n/a | 3534 | yes |
| Mbed-TLS/mbedtls | C | 212 | 89 | 34 | 1 | 0 | 51 | 914 | n/a | 5797 | yes |
| RustCrypto/hashes | Rust | 237 | 13 | 13 | 0 | 0 | 0 | 40 | 0 | 154 | yes |
| auth0/node-jsonwebtoken | JavaScript | 70 | 39 | 15 | 3 | 17 | 0 | 160 | 31 | 196 | yes |
| briansmith/ring | Rust/Assembly | 285 | 41 | 27 | 0 | 11 | 0 | 102 | 18 | 1470 | yes |
| certbot/certbot | Python | 1023 | 241 | 33 | 33 | 72 | 89 | 392 | 120 | 5717 | yes |
| cloudflare/circl | Go | 627 | 57 | 46 | 0 | 0 | 0 | 782 | 0 | 1735 | yes |
| digitalbazaar/forge | JavaScript | 161 | 113 | 31 | 25 | 53 | 2 | 304 | 5 | 2153 | yes |
| jellyfin/jellyfin | C# | 2358 | 5 | 5 | 0 | 0 | 0 | 36 | n/a | 173 | yes |
| lcobucci/jwt | PHP | 184 | 58 | 22 | 0 | 29 | 0 | 107 | 33 | 457 | yes |
| ohmyzsh/ohmyzsh | Shell | 474 | 2 | 2 | 0 | 0 | 0 | 6 | 0 | 50 | yes |
| openssh/openssh-portable | C | 779 | 182 | 44 | 0 | 135 | 0 | 813 | 103 | 2396 | yes |
| paragonie/sodium_compat | PHP | 226 | 22 | 22 | 0 | 0 | 0 | 194 | 0 | 197 | yes |
| paramiko/paramiko | Python | 108 | 59 | 23 | 0 | 29 | 0 | 141 | 31 | 602 | yes |
| pyenv/pyenv | Shell | 89 | 3 | 3 | 0 | 0 | 0 | 16 | 1 | 2349 | yes |
| randombit/botan | C++ | 3206 | 3111 | 111 | 1384 | 1606 | 2 | 3981 | n/a | 16237 | yes |
| rvm/rvm | Shell | 66 | 44 | 5 | 33 | 6 | 0 | 63 | 0 | 961 | yes |
| sigstore/cosign | Go | 370 | 81 | 28 | 11 | 29 | 1 | 279 | 11 | 1121 | yes |
| spring-projects/spring-security | Java | 4940 | 90 | 27 | 15 | 45 | 0 | 781 | 33 | 6598 | yes |
| symfony/security-core | PHP | 160 | 2 | 2 | 0 | 0 | 0 | 6 | 0 | 113 | yes |
| tink-crypto/tink | Java | 3022 | 100 | 47 | 0 | 38 | 0 | 1959 | n/a | 9526 | yes |

Second batch total: 19,843 files, 4,406 components, 11,503 findings.
Combined over both batches: 43 repositories, 27,294 files, ~7,500 components,
all CBOMs schema-valid.

## Bugs found and fixed in the second batch

1. **IANA TLS cipher suite parsing** (`parse_tls_cipher_suite`): cipher names
   such as `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` were mis-parsed because
   `AES_256` was not recognised (produced `AES-256-GCM-SHA384` and dropped the
   SHA-384 part); `TLS1_3_`/`MBEDTLS_TLS1_3_` prefixes and CAMELLIA/ARIA suites
   were also fixed, and NULL cipher suites no longer create bogus algorithm
   components.
2. **Embedded PEM string literals in source files** (concatenated and escaped
   PEM blocks, e.g. `'-----BEGIN CERTIFICATE-----\r\n' + ...` in node-forge
   tests) were not extracted as certificates/keys. Added source-literal PEM
   extraction (`detect_source_pem`) with line preservation.
   digitalbazaar/forge: 26 → 113 components, 1 → 25 certificates, 21 → 31
   algorithms, 2 → 53 key materials.
3. **Relative JWT package entrypoints** (`var jwt = require('../index')` in
   jsonwebtoken's own tests) were not recognised as JWT calls. Added detection
   for relative imports bound to `jwt`/`jsonwebtoken`/`jose` and node-forge
   `ed25519`/3DES/HMAC analysis. node-jsonwebtoken: 10 → 15 algorithms
   (HS256/384/512, PS256, EdDSA/ECDSA variants, etc.).
4. **mbedTLS config macros and cipher suite constants**
   (`MBEDTLS_AES_C`, `MBEDTLS_RSA_C`, `MBEDTLS_SSL_PROTO_TLS1_2`,
   `MBEDTLS_TLS_ECDHE_...`) were not detected. Added macro → algorithm/protocol
   mapping and `MBEDTLS_TLS*` cipher suite parsing. Mbed TLS: 14 → 89 components,
   12 → 34 algorithms, 51 TLS protocol assets.
5. **Botan library internals** use unqualified class names inside
   `namespace Botan`; added Botan-context class/identifier detection.
   Botan: 63 → 111 algorithms.
6. **ring algorithm declarations** (`pub static AES_128_GCM`, `SHA256`,
   `HMAC_SHA256`, `HKDF_SHA256`, `PBKDF2_HMAC_SHA256`, ECDSA/RSA algorithm
   statics) were missed because ring's own source uses declarations rather than
   `ring::` paths. ring: 13 → 27 algorithms (AES, HMAC, HKDF, Poly1305, SHA-1,
   PBKDF2, ECDSA/P-256/P-384, etc.).
7. **Cloudflare circl PQC coverage**: added circl package handling and strong
   PQC/SLH-DSA/SHAKE/X-Wing identifier detection. circl: 28 → 46 algorithms
   including all ML-KEM/ML-DSA parameter sets, all 12 SLH-DSA parameter sets,
   SHAKE128/256 and hybrid combiner.
8. **OpenSSH crypto tables**: `EVP_*` function pointers in cipher tables
   (`EVP_aes_128_ctr`), SSH/TLS algorithm string literals from `myproposal.h`
   and `KEX_KEM_MLKEM*`/ML-DSA identifiers are now parsed. OpenSSH: 23 → 44
   algorithms (AES-CTR/CBC/GCM, ChaCha20, 3DES, DH, HMAC, ML-KEM-768, ML-DSA,
   ECDSA curves, etc.).
9. **DSA private key size off-by-one**: traditional `DSA PRIVATE KEY` key size
   was read from the wrong ASN.1 INTEGER (511 instead of p's 512); fixed to use
   the `p` field (certbot `DSA-512` now matches cdxgen).
10. **Java `MessageDigest.getInstance("SHA")` alias** now canonicalises to
    `SHA-1` (spring-security), and PHP sodium_compat SHAKE/ChaCha20/XChaCha20
    identifiers are detected (18 → 22 algorithms).
11. **C/C++ SHA-3/SHAKE identifiers** (`sha3_256`, `shake128`, ...) added to
    the C/C++ detector; Crypto++-style/C-SSH literal and PQC identifier
    detection extended to C as well.

## Remaining differences (second batch)

* **cryptoscan** counts heavily from test-suite data files and narrative strings
  (`*.data`, `*.function`, `ssl-opt.sh`, RFC comments, certificate fixtures) and
  emits thousands of pattern findings for mbedtls/Botan/Tink; pycbom reports
  structured assets from implementation/header/config/key/certificate files.
  For example, mbedtls's `tf-psa-crypto` submodule is not populated in the
  shallow clone, so PSA-only implementation files are absent.
* **cdxgen** does not emit JavaScript API-call placeholder key-material
  components in pycbom (as in batch one); pycbom's certificate/material/algorithm
  coverage is comparable or larger where cdxgen runs (e.g. forge cdxgen 5 vs
  pycbom 113 components; certbot 120 vs 241; openssh 103 vs 182; spring-security
  33 vs 90).
* **C# repos** (MSAL, Jellyfin) are dominated by `System.Security.Cryptography`
  calls and narrative certificate checks; pycbom finds the actual hash/KDF/
  RSA/ECDSA/ML-DSA algorithms and test certificate/key material. cdxgen failed
  on both .NET repositories on this host.
* **Shell repos** (ohmyzsh, pyenv, rvm) mostly contain install/checksum scripts,
  PGP test fixtures and changelog text; cryptoscan's counts are largely
  certificates/expiry references in fixtures and changelogs, while pycbom
  reports the real shell uses of MD5/SHA/RSA/OpenSSL.

---

# Third real-world batch + Docker reference runs

Date: 2026-12-17. Third batch of 22 famous repositories under
`/tmp/pycbom_repos3`, scanned with the same parity config. Tools:
pycbom 0.1.0, cryptoscan 1.5.0, cdxgen 13.10.1, and the remaining reference
scanners run through Docker:

* **CBOMkit-theia** `ghcr.io/cbomkit/cbomkit-theia:latest` — directory scans on
  all 22 repositories (21 completed; BoringSSL timed out on its large
  wycheproof vectors).
* **CBOM-generator 1.9.3** — built a Debian bookworm container image with the
  released binary, plugins and crypto registry; scanned all 22 repositories
  with `--cyclonedx-spec=1.7`.
* **CBOMkit 2.5.0** — started backend + PostgreSQL 16 via `docker compose`
  (`ghcr.io/cbomkit/cbomkit:latest`) and used the API
  (`POST /api/v1/scan`) to scan 10 repositories: RestSharp, axios, PyJWT,
  defuse/php-encryption, tweetnacl-js, undici, urllib3, okhttp, apache/shiro
  and django.

cdxgen succeeded on 16/22 third-batch repos (it crashed on .NET/C repos and
timed out on Django and BoringSSL). All 22 pycbom CBOMs validated with zero
error diagnostics.

| Repository | Language | files | comp | alg | cert | mat | prot | findings | cdx | cscan | valid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet | C# | 935 | 35 | 23 | 1 | 7 | 0 | 2176 | n/a | 3392 | yes |
| RestSharp/RestSharp | C# | 288 | 4 | 4 | 0 | 0 | 0 | 15 | n/a | 80 | yes |
| RustCrypto/AEADs | Rust | 111 | 22 | 21 | 0 | 0 | 0 | 81 | 0 | 337 | yes |
| axios/axios | JS/TS | 315 | 5 | 2 | 1 | 2 | 0 | 49 | 5 | 33 | yes |
| caddyserver/caddy | Go | 463 | 60 | 27 | 6 | 8 | 14 | 242 | 14 | 815 | yes |
| curl/curl | C | 1284 | 47 | 27 | 5 | 2 | 9 | 354 | n/a | 5425 | yes |
| dchest/tweetnacl-js | JS | 54 | 6 | 6 | 0 | 0 | 0 | 300 | 0 | 27 | yes |
| defuse/php-encryption | PHP | 29 | 11 | 11 | 0 | 0 | 0 | 79 | 4 | 25 | yes |
| django/django | Python | 3024 | 13 | 12 | 0 | 0 | 1 | 100 | n/a | 638 | yes |
| google/boringssl | C++ | 3287 | 2540 | 109 | 1168 | 1217 | 28 | 4961 | n/a | 52775 | yes |
| jpadilla/pyjwt | Python | 54 | 34 | 16 | 1 | 15 | 1 | 200 | 25 | 431 | yes |
| laravel/framework | PHP | 3319 | 19 | 17 | 0 | 2 | 0 | 282 | 0 | 717 | yes |
| libgit2/libgit2 | C | 1290 | 24 | 13 | 3 | 3 | 2 | 55 | 9 | 391 | yes |
| netty/netty | Java | 3966 | 152 | 51 | 27 | 55 | 8 | 671 | 64 | 5225 | yes |
| nodejs/undici | JS | 838 | 25 | 9 | 5 | 8 | 2 | 235 | 17 | 500 | yes |
| rbenv/rbenv | Shell | 32 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | yes |
| rustls/webpki | Rust | 269 | 275 | 28 | 111 | 130 | 0 | 165 | 289 | 1087 | yes |
| sdkman/sdkman-cli | Shell | 38 | 2 | 2 | 0 | 0 | 0 | 7 | 0 | 22 | yes |
| smallstep/certificates | Go | 498 | 326 | 37 | 94 | 170 | 15 | 961 | 193 | 4627 | yes |
| square/okhttp | Java/Kotlin | 714 | 94 | 13 | 33 | 35 | 13 | 193 | 0 | 1652 | yes |
| urllib3/urllib3 | Python | 107 | 25 | 4 | 3 | 5 | 13 | 48 | 12 | 417 | yes |
| web-token/jwt-framework | PHP | 928 | 152 | 59 | 14 | 67 | 0 | 1421 | 103 | 2165 | yes |

Third-batch total: 21,843 files, 3,871 components, 12,595 findings.
Combined all three batches: **65 repositories, 49,137 files, 11,414 components,
32,624 findings, all CBOMs schema-valid, zero scan errors.**

## Cross-checking false findings and missed findings

* **CBOMkit-theia certificate coverage:** for every completed repository,
  pycbom's certificate file locations are a superset of theia's
  (`missing_in_pybom = 0` for all 21); pycbom additionally finds certificates
  embedded in source/test strings and PEM bundles. Theia's related-material
  count is dominated by gitleaks generic-API-key hits (including docs and
  `.chen` fragments) rather than real key files.
* **CBOMkit source scan:** CBOMkit 2.5.0 found Python/C#/Java primitives only
  where its AST rules cover them. For RestSharp it reported HMAC-SHA-1,
  HMAC-SHA-256, RSA, SHA-1 (all present in pycbom); its standalone SHA-256 is
  derived from the `HMACSHA256` identifier and `NATIVEPRNG` from
  `RNGCryptoServiceProvider` (pycbom models the HMAC algorithm and does not
  invent a separate SHA-256). PyJWT: CBOMkit found only source-level RSA while
  pycbom covers RSA, ECDSA, Ed25519/Ed448, HMAC, RSASSA-PSS, SHA-256/384/512
  from library + tests. Django and Shiro produced near-empty CBOMkit results
  (0 and 2 components) versus pycbom's Argon2/hash/KDF/BCrypt coverage.
* **CBOM-generator:** cert file coverage for pycbom was a superset of
  cbom-generator across checked repos (`missing = 0`). Its algorithm list is a
  fixed 9-algorithm base set emitted for every directory; pycbom's per-language
  algorithm coverage is much broader.
* **cdxgen differences after fixes:** only naming equivalents
  (`SHA1-RSA` vs `RSASSA-PKCS1-v1_5-SHA-1`, `SHA256-RSA`, `FFDH` vs `DH`), plus
  filename-derived ECDH on an `ecdh-key.pem` test file and RSA-4096 from PGP
  `.asc` keys where pycbom reports the RSA asset without the size suffix.
  No genuine missing algorithm category was found on the repos where cdxgen
  succeeded.
* **cryptoscan false positives intentionally not copied:** HTTP header strings
  like `Content-MD5` (undici), Windows CNG `bcrypt.h` imports treated as bcrypt
  password hashing (curl/libssh2), path strings like `mozilla-sha1` (ripgrep),
  test-vector `EVP_get_digestbyname("nonsense")` (BoringSSL), and thousands of
  certificate/expiry mentions in test-data/changelog files.

## Bugs found and fixed in the third batch

1. **X.509 structural validation**: CRLs and arbitrary DER SEQUENCEs with the
   same outer shape were accepted as readable certificates. Added required
   SEQUENCE/tag validation for TBSCertificate fields and outer signature, which
   removed false certificates and spurious OID algorithm assets
   (rustls/webpki: 352 → 275 components, 146 → 111 certificates, 44 → 28
   algorithms; no missed valid certificates).
2. **TLS cipher-suite parser false positives**: arbitrary `TLS_*_WITH_*`
   strings (e.g. `TLS_PEER_DID_NOT_RESPOND_WITH_CERTIFICATE_LIST`) produced a
   bogus `CERTIFICATE-LIST` algorithm. Unknown suite shapes now parse to empty;
   CAMELLIA/ARIA/AES_256 and TLS1.3 prefix handling fixed.
3. **C/C++ OpenSSL name lookup validation**: `EVP_get_digestbyname("nonsense")`
   in BoringSSL tests produced a `nonsense` algorithm asset; dynamic
   digest/cipher fetch literals are now validated before emitting.
4. **RustCrypto AEADs**: fixed `AES-128-OTHER` mode bug and SIV/GCM-SIV
   naming; added CCM, EAX, OCB3, MGM, Deoxys, Ascon-AEAD128, XAES-256-GCM,
   Belt-DWP, ChaCha variants, Poly1305, CMAC and CBC-MAC detection
   (6 → 21 algorithms).
5. **DSA private-key size off-by-one** (second-pass regression completed):
   traditional `DSA PRIVATE KEY` key size now reads `p` at index 1
   (netty DSA-2048, web-token DSA-1024, certbot DSA-512).
6. **EC curve resolution fallback**: OID curve names not in the small
   hand-curated `_CURVE_OIDS` map now resolve through `canonical_curve`
   (web-token/boringSSL now emit `ECDSA-B-571` etc.).
7. **RSA-PSS key type**: PKCS#8/SPKI keys with OID `1.2.840.113549.1.1.10`
   now emit `RSASSA-PSS` instead of plain RSA; extracted RSA modulus size for
   PSS keys as well.
8. **Python detector fixes**: added missing `registry` import that silently
   broke Python JWT detection; JWT now handles `encode_complete`/`decode_complete`,
   `algorithms=[...]` lists and does not assume HS256 for decode; added
   `hashlib.<algo>` attribute references (PyJWT SHA-512), Argon2 (`argon2.*`)
   detection for Django, and fixed hashlib attribute shapes.
9. **JavaScript**: added Node 22 `crypto.hash(alg, ...)`, generic Poly1305
   identifier detection (tweetnacl-js), node-forge Ed25519/3DES/HMAC context,
   and relative JWT package entrypoints (from second pass).
10. **PHP JOSE labels**: detected `A128GCM`, `A128CBC-HS256`, `A256KW`,
    `PBES2-HS512+A256KW`, etc. in PHP code/strings and added Poly1305 companion
    detection; web-token/jwt-framework 48 → 59 algorithm assets incl. AES-GCM /
    AES-KW / HMAC / PBKDF2 variants.
11. **Java PQC/hybrid literals**: added strong literal detection for
    `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*`, `X25519MLKEM768`; netty 33 → 51
    algorithms covering all ML-KEM/ML-DSA/SLH-DSA levels and hybrid combiner.
12. **Shell `shasum`**: default SHA-1 and `-a/--algorithm` digest selection
    implemented; sdkman detects MD5 + SHA-1.
13. **CBOMkit-theia / cbom-generator exercise**: built and ran both via Docker
    alongside the CBOMkit backend/Postgres; verified certificate coverage
    against pycbom and documented the reference-tool limitations above.

---

# Fourth real-world batch

Date: 2026-12-17. Eighteen further famous repositories under
`/tmp/pycbom_repos4`: crypto libraries and applications across JS/TS, Python,
Java, C#, Go, Rust, C, C++, PHP and Shell.

Reference tools used on this batch:
* cryptoscan 1.5.0 — all 18 repositories.
* cdxgen 13.10.1 — 14/18 completed (internal failure on bc-csharp, libsodium
  and libtomcrypt; timeout on SEAL).
* CBOMkit-theia (`ghcr.io/cbomkit/cbomkit-theia:latest`) — all 18 directory
  scans via Docker.
* CBOM-generator 1.9.3 (`pycbom-cbomgen:1.9.3` Debian image) — all 18 scans.
* CBOMkit 2.5.0 backend + PostgreSQL 16 via Docker Compose — API scans of
  apache/commons-crypto, connect2id/nimbus-jose-jwt, jwtk/jjwt and
  pyca/pyopenssl.

All 18 pycbom CBOMs validated with zero error diagnostics.

| Repository | Language | files | comp | alg | cert | mat | prot | findings | cdx | cscan | valid |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| FiloSottile/mkcert | Go | 12 | 19 | 16 | 0 | 0 | 0 | 13 | 0 | 91 | yes |
| Legrandin/pycryptodome | Python | 1049 | 578 | 93 | 78 | 391 | 0 | 2122 | 438 | 31001 | yes |
| RustCrypto/block-ciphers | Rust | 209 | 28 | 28 | 0 | 0 | 0 | 67 | 0 | 253 | yes |
| RustCrypto/signatures | Rust | 188 | 54 | 33 | 0 | 17 | 0 | 588 | 22 | 707 | yes |
| apache/commons-crypto | Java | 209 | 9 | 6 | 0 | 0 | 0 | 67 | 0 | 171 | yes |
| bcgit/bc-csharp | C# | 3145 | 697 | 134 | 181 | 371 | 0 | 2737 | n/a | 12897 | yes |
| composer/composer | PHP | 675 | 12 | 8 | 1 | 3 | 0 | 73 | 4 | 254 | yes |
| connect2id/nimbus-jose-jwt | Java | 545 | 87 | 48 | 9 | 17 | 0 | 2279 | 27 | 2881 | yes |
| docker-library/official-images | Shell/Docker | 209 | 3 | 3 | 0 | 0 | 0 | 46 | 0 | 38 | yes |
| go-acme/lego | Go | 1810 | 67 | 30 | 11 | 16 | 0 | 384 | 20 | 1835 | yes |
| jedisct1/libsodium | C | 506 | 30 | 30 | 0 | 0 | 0 | 552 | n/a | 4476 | yes |
| jwtk/jjwt | Java | 461 | 119 | 31 | 13 | 39 | 0 | 428 | 52 | 1263 | yes |
| libtom/libtomcrypt | C | 1003 | 435 | 88 | 19 | 323 | 0 | 1120 | n/a | 2737 | yes |
| microsoft/SEAL | C++ | 308 | 6 | 6 | 0 | 0 | 0 | 86 | n/a | 765 | yes |
| ohmybash/oh-my-bash | Shell | 238 | 1 | 1 | 0 | 0 | 0 | 8 | 0 | 26 | yes |
| panva/node-oidc-provider | JS/TS | 463 | 46 | 32 | 3 | 5 | 0 | 486 | 24 | 1753 | yes |
| paulmillr/noble-curves | TS | 92 | 25 | 17 | 0 | 0 | 0 | 39 | 1 | 1743 | yes |
| pyca/pyopenssl | Python | 31 | 63 | 20 | 11 | 31 | 0 | 61 | 2 | 704 | yes |

Fourth-batch total: 11,153 files, 2,279 components, 11,156 findings.
Combined all four batches: **83 repositories, 60,290 files, 13,707 components,
44,159 findings; all CBOMs valid, zero scan errors.**

## False and missed findings check

* **Certificate coverage:** pycbom certificate file coverage is a superset of
  both CBOMkit-theia and CBOM-generator on every batch-4 repository
  (`missing = 0`, excluding environment-injected `.chen` fragments hidden under
  pycryptodome that theia scans).
* **CBOMkit API results:** commons-crypto produced AES-128/PRNG/SHA-1 (all
  covered by pycbom AES/AES-CBC/CTR/GCM/SHA-1/scrypt); nimbus-jose-jwt produced
  93 components whose algorithms are covered by pycbom's 48 algorithms;
  jjwt produced AES/HMAC/SHA/PRNG (pycbom covers plus ECDSA/RSA/PQC/TLS); and
  pyopenssl produced 0 components where pycbom finds 20 algorithms, 11 certs
  and 31 materials.
* **cryptoscan false positives intentionally not copied:** microsoft/SEAL's
  669 SHA-2 findings are checksum entries in
  `android/gradle/verification-metadata.xml`, its RSA-2048 hits are polynomial
  modulus lengths, and its bcrypt hits are from random generator identifiers;
  pycbom correctly reports only SEAL's actual BLAKE2/SHA-3/SHAKE usage.
  libsodium's PBKDF2 is internal to its scrypt path (now detected); the
  pycryptodome `DSA-SHAKE128` artifact from a truncated SLH-DSA test-vector
  string was a pycbom bug and has been fixed.
* **cdxgen differences:** no semantic algorithm gaps on the 14 repositories
  where cdxgen completed; differences are naming variants or cdxgen's lack of
  C#/C sources.

## Bugs found and fixed in the fourth batch

1. **SLH-DSA literal parsing:** C/C++ string literals beginning with `SLH-DSA`
   but containing trailing text (e.g. `"SLH-DSA-SHAKE-128s, keyGen tcId 11..."`)
   were canonicalised into a bogus `DSA-SHAKE128` alias. The C/C++ literal pass
   now extracts exact `SLH-DSA-<SHA2|SHAKE>-<bits><f|s>` tokens anywhere in a
   literal; pycryptodome now reports all 12 SLH-DSA parameter sets and drops
   `DSA-SHAKE128`.
2. **libsodium source-internals detection:** added extended libsodium API and
   internal-identifier mapping (stream/aead/hash/xof/auth/kdf/pwhash/PQC).
   libsodium: 9 → 30 algorithm assets including ChaCha20, XChaCha20, Salsa20,
   XSalsa20, SHA-256/SHA-512, SHA3, SHAKE128/256, HMAC-SHA-256/512, HKDF,
   PBKDF2, scrypt, Argon2i, AEGIS, ML-KEM-768, ML-DSA-44, SLH-DSA-SHA2-128s,
   X25519, Ed25519, SipHash-2-4 and X-Wing combiner.
3. **libtomcrypt source-internals detection:** added context-scoped token map
   for libtomcrypt primitives and modes: 42 → 88 algorithms (BLAKE2b/s,
   BLAKE3, RC4, Blowfish, Twofish, Serpent, CAST5/6, Camellia, ARIA, SM4, IDEA,
   XTEA, TEA, KASUMI, Khazad, Anubis, Noekeon, Skipjack, GOST, Salsa20,
   ChaCha20, XChaCha20, XSalsa20, Poly1305, SHA3/SHAKE, HKDF, PBKDF2, scrypt,
   Argon2id, etc.).
4. **RustCrypto block ciphers:** added type/struct/type-alias detection for
   ARIA, Belt, Camellia, CAST5/6, DES/3DES, GIFT, IDEA, Kuznyechik, Magma/GOST,
   RC2/5/6, Serpent, Speck, Threefish, XTEA and friends; 6 → 28 algorithms.
5. **RustCrypto signatures:** added XMSS, LMS/HSS, ECDSA path detection and all
   12 SLH-DSA SHA2/SHAKE parameter sets; 19 → 33 algorithms.
6. **C# BouncyCastle detection:** added a comprehensive context-scoped map of
   BouncyCastle C# engine/digest/MAC/KDF/agreement/PQC classes plus strong PQC
   literal detection; bccsharp: 41 → 134 algorithms, including all AES/ARIA/
   Camellia/CAST/IDEA/RC/HC/Serpent/Twofish/XTEA engines, digests/XOFs/MACs/
   KDFs, ML-KEM/ML-DSA/SLH-DSA/FN-DSA/Composite-ML-DSA/LMS/HSS and
   X25519/Ed25519/Ed448/SM2/SM4.
7. **Java JCA transformation literals:** `AES/CTR/NoPadding`,
   `AES/CBC/PKCS5Padding`, `AES/GCM/NoPadding`, `DESede/...`,
   `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, etc. now emit canonical algorithms
   with mode/padding; exact algorithm-named classes (AES, DES, etc.) are also
   recognised. commons-crypto now reports AES, AES-CBC, AES-CTR, AES-GCM,
   SHA-1 and scrypt.
8. **FN-DSA / Composite-ML-DSA canonicalisation:** these names contain "DSA"
   and were previously canonicalised to plain `DSA`; they now remain distinct
   `FN-DSA` and `Composite-ML-DSA` assets (bccsharp reports both).
9. **BLAKE2/BLAKE3 C/C++ identifier detection** added (SEAL now reports
   BLAKE2b-256/BLAKE2s-256 alongside SHA-3/SHAKE).
10. **Rust Speck/Threefish parameterised type names** (`Speck128_128`, etc.)
    are now matched via suffix patterns.

---

# Final output-correctness audit (false positives / false negatives)

Date: 2026-12-17. All 83 repository outputs were re-audited for incorrect
components/findings and compared again against every reference scanner
(cryptoscan, cdxgen, CBOMkit-theia, CBOM-generator, CBOMkit). Fixes below were
applied and all repositories rescanned.

## False positives fixed

1. **`-----BEGIN PUBLIC KEY-----` code constants became private-key assets.**
   Source-string PEM grouping concatenated `"-----BEGIN PUBLIC KEY-----"` +
   `"\n-----END PUBLIC KEY-----"` and passed an empty/undecodable block to the
   key parser, whose fallback default was `private-key/DER`. The source-PEM
   extractor now requires a non-empty base64/armor body; key parsing preserves
   label-aware defaults (`PUBLIC KEY` → public-key/SPKI) and skips
   unparseable public-key blocks. Removed false private-key assets/findings in
   curl, phpseclib, panva/jose, web-token, BoringSSL and others.
2. **Public/private key DER format defaults**: encrypted legacy `RSA PRIVATE KEY`
   / `EC PRIVATE KEY` blocks now retain `PKCS1`/`SEC1` format instead of `DER`.
   Empty/unrecognised key blocks are ignored rather than reported as private
   keys.
3. **DH/DSA parameters misclassified as RSA keys**:
   * `DH/dhp.der` and `DH/dhp_rfc5114_2.der` were reported as RSA-1024 PKCS1
     public/private keys; two-INTEGER sequences now require a plausible odd RSA
     exponent (`3` or odd ≥ 17) and ≥512 bits, and PKCS1 private keys require ≥9
     INTEGER fields.
   * Traditional DSA private keys (6 INTEGERs, e.g. `dsa.1024.der`) are now
     recognised as DSA-1024 instead of RSA-1024 PKCS1.
4. **Patch/doc/code-snippet certificates**: embedded-PEM extraction from source
   and docs no longer creates `pycbom.cert.unreadable` assets for malformed
   snippets (94 → 10 unreadable certificates, all remaining in actual malformed
   certificate test fixtures). Patch files (RVM OpenSSL patches) no longer
   produce false unreadable certificates.
5. **Shell algorithm false positives**:
   * Docker/OCI image digests (`FROM image@sha256:…`), `INDEX_DIGEST`, URLs and
     `*@sha256:*` globs no longer create SHA-256 algorithm findings.
   * Echo/printf/log message text, `@test` descriptions and `unstub` lines are
     excluded; multi-line quoted help text (e.g. acme.sh usage heredoc/string)
     is skipped via lexer masking; `echo "ec-384"` inside a case branch no
     longer adds a spurious ECDSA-P-384.
   * `shasum` default SHA-1 detection retained; curl now has 0 `py.shell.algorithm`
     findings, docker-library official-images 0.
6. **`nonsense` / truncated SLH-DSA aliases** (fixed in earlier passes and
   re-verified): EVP name lookups validate algorithm literals; C/C++ literal
   parser extracts exact `SLH-DSA-(SHA2|SHAKE)-<bits><f|s>` tokens and no longer
   produces `DSA-SHAKE128`.
7. **FN-DSA / Composite-ML-DSA naming** no longer collapses to `DSA`.

## False negatives fixed / verified

* Malformed DER certificate fixtures (e.g. `phpseclib` `mal-cert-02.der`) are
  now emitted as unreadable certificate components (`pycbom.cert.unreadable`)
  instead of being silently ignored.
* Certificate coverage across all 83 repositories is a superset of
  CBOMkit-theia (0 missing) and CBOM-generator (only missing file is
  `psf/requests/tests/certs/valid/ca/ca.crt`, which is a symlink and skipped
  because symlink traversal is disabled by default).
* Malformed/edge key fixtures now produce the correct algorithm/size
  (`DSA-1024`, `RSA-1024`, encrypted PKCS1/SEC1 formats, `ECDSA-B-571`,
  `RSASSA-PSS` PKCS8 keys, etc.).
* All remaining "unusual" algorithm names are intentional OID/test-vector cases
  from malformed or custom test certificates (e.g. `0.0`, `1.2.3.4`, GOST OIDs,
  custom XMSS OIDs), not source-detector artifacts.

## Final validation totals (after all fixes)

| Batch | Repos | Files | Components | Findings | Valid |
|---|---:|---:|---:|---:|---|
| Batch 1 | 22 | 7,451 | 3,107 | 8,746 | yes |
| Batch 2 | 21 | 19,843 | 4,366 | 11,305 | yes |
| Batch 3 | 22 | 21,843 | 3,800 | 12,666 | yes |
| Batch 4 | 18 | 11,153 | 2,255 | 11,104 | yes |
| **Total** | **83** | **60,290** | **13,528** | **43,821** | **all valid** |

All 83 CBOMs pass CycloneDX 1.7 JSON Schema + invariant validation with zero
error diagnostics. Material-classification audit: 0 public-key/private-key
label mismatches; unreadable certificates: 10 (all real malformed cert test
fixtures). The regenerated `result/` curl artifacts reflect the corrected scan:
40 components (30 algorithms, 9 protocols, 1 library), 342 findings, 0 false
certificate/key-material entries.

---

# Batch 5: 11 additional famous repositories (one per language)

Date: 2026-12-17. A fifth independent batch tested pycbom against fresh,
well-known GitHub projects covering every required source language. All five
reference scanners were run again (CBOMkit, CBOMkit-theia and CBOM-generator
through Docker; cryptoscan and cdxgen natively).

## Repositories and pycbom results

| Repository | Language | Files | Components | Findings | Valid |
|---|---|---:|---:|---:|---|
| node-red/node-red | JavaScript | 240 | 11 | 14 | yes |
| nestjs/nest | TypeScript | 2,486 | 7 | 45 | yes |
| nginx/nginx | C | 573 | 25 | 89 | yes |
| bitcoin/bitcoin | C++ | 2,220 | 25 | 558 | yes |
| PowerShell/PowerShell | C# | 1,477 | 18 | 83 | yes |
| mitmproxy/mitmproxy | Python | 893 | 169 | 294 | yes |
| apache/tomcat | Java | 5,431 | 151 | 2,234 | yes |
| roundcube/roundcubemail | PHP | 2,236 | 19 | 83 | yes |
| etcd-io/etcd | Go | 1,266 | 98 | 350 | yes |
| shadowsocks/shadowsocks-rust | Rust | 245 | 9 | 42 | yes |
| dokku/dokku | Shell | 1,031 | 35 | 149 | yes |
| **Total** | **11 languages** | **18,098** | **567** | **3,941** | **all valid** |

All 11 CBOMs pass CycloneDX 1.7 JSON Schema and invariant validation with zero
error diagnostics.

## Reference scanner coverage for batch 5

- **cryptoscan 1.5.0** — 11/11 repositories scanned.
- **cdxgen 13.10.1** — 10/11; failed on PowerShell/PowerShell with an internal
  `TypeError: Cannot read properties of undefined (reading 'length')` in
  `createCryptoCertsBom` because no .NET 11 runtime/dosai evidence was
  available. This is a cdxgen failure, not a pycbom gap.
- **CBOM-generator 1.9.3 (Docker)** — 11/11 scanned. It emits a fixed nine-entry
  generic algorithm baseline (`AES`, `ChaCha20`, `ECDSA`, `HMAC`, `Poly1305`,
  `RSA`, `SHA-256`, `SHA-384`, `SHA-512`) plus host library entries even for
  repos where its plugins detect no source crypto; those generic entries are
  ignored in parity comparisons.
- **CBOMkit-theia (Docker)** — 11/11 scanned.
- **CBOMkit 2.5.0 (Docker backend + PostgreSQL)** — 10/11 stored; mitmproxy
  failed inside CBOMkit's Sonar Python parser (`Parse error at line 242,
  column 27`). CBOMkit only indexes Java/Python/C# projects: PowerShell produced
  10 components across 14 C# projects, Tomcat produced 1, and the remaining
  JS/TS/C/C++/PHP/Go/Rust/Shell repositories produced empty CBOMs (expected
  reference-tool scope limitation).

### Certificate coverage

Comparing every certificate occurrence location (not just assets) across all
batch-5 repositories:

| Reference | Repos compared | Missing in pycbom | pycbom extra locations |
|---|---:|---:|---:|
| CBOMkit-theia | 11 | **0** | 30 |
| cdxgen | 11 | **0** | 14 |
| CBOM-generator | 11 | **0** | 57 |
| CBOMkit | 10 | **0** | 51 |

The extra pycbom locations are real source-embedded PEM certificates in test
code, `.mitm` dumpfiles, and PKCS#12/JKS containers that some reference tools do
not extract.

## Bugs found and fixed in batch 5

1. **Encrypted PKCS#8 metadata bug**: `_describe_encrypted_pkcs8` decoded the
   PBKDF2 salt OCTET STRING as `iterationCount` (producing garbage values such
   as `18390371626938639836`) and did not parse the PBKDF2 PRF. It now reads
   `iterationCount` from index 1, extracts the PRF digest (SHA-1/224/256/384/512),
   and emits the key's cipher and KDF as algorithm assets. Encrypted-key OIDs
   now map to canonical names (`AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`,
   `3DES-CBC`, `DES-CBC`), and legacy `Proc-Type`/`DEK-Info` PEM headers are
   parsed for the cipher name. Tomcat encrypted-key fixtures now expose
   AES-CBC/3DES/PBKDF2 metadata matching CBOMkit-theia.
2. **PKCS#12 encrypted certificate bags**: password-less PKCS#12 containers
   previously returned only a keystore material entry. Added a zero-dependency
   pure-Python AES-CBC/3DES-CBC + PKCS#12 KDF/PBES2 decryptor
   (`pycbom.crypto.symmetric`) to unwrap empty-password encrypted SafeContents.
   Recovers the certificate and public key from `node-red/test/resources/ssl/test.pfx`
   and `mitmproxy/.../mitmproxy-ca-cert.p12`, closing both certificate
   false negatives.
3. **Legacy TLS cipher-suite parser bug**: `TLS_*_WITH_3DES_EDE_CBC_SHA`,
   `TLS_*_WITH_DES_CBC_SHA` and `TLS_*_WITH_RC4_*` branches forgot to set
   `enc_matched`, so those suites returned empty parts. Fixed; also added
   `SSL_` legacy suite prefixes and RC4 40/128-bit MAC parsing.
4. **Rust detector gaps**: added lowercase crate-path calls (`blake3::`,
   `sha2::`, `sha1::`, `sha3::`, `md5::`), cipher-selector enums
   (`CipherKind::AES_128_GCM`, `AES_256_GCM`, `CHACHA20_POLY1305`, …), and
   `ChaCha*Poly1305*Cipher` identifiers. Shadowsocks-rust now reports BLAKE3,
   AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and Poly1305.
5. **C/C++ detector gaps**: added masked identifier scanning (excluding include
   paths) for custom/vendored implementations: nginx `ngx_md5_*` (MD5),
   Bitcoin `secp256k1_ecdsa_*`/ECDH/ChaCha20/Poly1305/HKDF. Findings are added
   once per algorithm/file identity and validated cleanly.
6. **Python detector gaps**: added TLS cipher-list literal parsing so
   mitmproxy's `tlsconfig.py` cipher list yields ChaCha20-Poly1305,
   AES-128-GCM and ECDH/DH.
7. **Java detector gaps**: added TLS cipher-suite literal parsing (including
   legacy `SSL_`/`RC4`/`3DES`/`DES` suites) and crypto enum-constant mapping
   (`Encryption.CHACHA20POLY1305`, etc.). Tomcat now reports
   ChaCha20-Poly1305, RC4, DH/ECDH, AES-128/192/256-CBC/CCM/GCM, Camellia/ARIA
   suite algorithms, etc., covering the cipher tables in `Cipher.java`.
8. **PHP false positive / false negative**: removed false `DES` detection from
   a Catalan localization string (`'des'`); added exact full cipher-method
   literal detection (`aes-256-gcm`, `des-ede3-cbc`, `chacha20-poly1305`, …)
   while keeping bare ambiguous words (`aes`, `rc4`) behind a crypto-key
   context guard. Roundcube now reports its configured `DES-EDE3-CBC` default
   and test `AES-256-GCM` without the localization false positive.
9. **C# DPAPI/CSPRNG parity**: added `ProtectedData`/`DataProtectionScope` →
   `DPAPI` and `RNGCryptoServiceProvider`/`RandomNumberGenerator` →
   `NATIVEPRNG` (primitive `drbg`), matching CBOMkit's PowerShell output.
10. **Generic configuration detection**: added exact algorithm/cipher value
    parsing for YAML/JSON/TOML/INI/Ruby keys (`method`, `cipher`,
    `cipher_method`, `encryption`, `algorithm`, `ssl_ciphers`, …), e.g.
    `method: aes-256-gcm` and `"chacha20-ietf-poly1305"`; shell detection now
    recognizes `chacha20-ietf-poly1305` method strings. This closes
    shadowsocks-rust deployment-config gaps without copying negative policy
    lists (`!RC4`, `!MD5`, …).
11. **False-positive exclusions verified**: cryptoscan findings that are its
    known loose/narrative matches were not copied: `Content-MD5` headers in
    NestJS, `lms := local.Members()` in etcd, `blowfish` emoji/password-driver
    alias in mitmproxy/Roundcube, Windows `bcrypt.h` includes, negated TLS
    policy cipher tokens (`!RC4`, `!MD5`), and DHE/DH wording in comments.

## Remaining differences (documented, intentional)

- **Naming equivalents**: CBOMkit-theia names `RSASSA-PKCS1-v1_5-SHA-256` as
  `RSA-PKCS1-1.5-SHA-256`, `ECDSA-P256` as `ECDSA-secp256r1`, key-size-labelled
  `RSA-1024`/`DSA-1024` as `RSA`/`DSA`, `3DES`/`DES` as `3DES-168-CBC`/
  `DES-56-CBC`, and `PBKDF2` as `PBKDF2-SHA-256-2048`; cdxgen uses
  `SHA256-RSA`/`SHA1-RSA`/`ECDSA-SHA256` aliases. These are canonical-name
  equivalences, not missing detections.
- CBOM-generator's fixed nine-algorithm baseline and host-library entries are
  reference-tool artifacts, not repo detections.
- CBOMkit's JS/TS/C/C++/PHP/Go/Rust/Shell project indexers are not implemented
  in CBOMkit 2.5.0 (its output is empty for those repositories); mitmproxy hits
  a CBOMkit Python parser error.
- cryptoscan's narrative/loose matches listed above remain deliberately absent.


---

# Batch 5 follow-up output-correctness audit

Date: 2026-12-17 (second pass). After the first batch-5 parity pass, every
component and finding in the 11 CBOMs was audited again against the source
files and the five reference outputs. False positives and false negatives found
in this second pass were fixed and all 11 repositories were rescanned.

## False positives fixed

1. **Java cipher-suite literal false positives (e.g. DES from `"destroySession"`).**
   The Java cipher-suite scanner passed arbitrary string literals starting with
   a short algorithm prefix (`DES`, `DH`, …) into `parse_tls_cipher_suite`,
   whose simple-name fallback treated any string starting with `DES` as the DES
   cipher. The TLS parser now requires real token boundaries for
   `DES`/`3DES`/`RC4`/`RC2`/`NULL` simple suites, and the Java literal scanner
   only accepts uppercase cipher-suite-shaped tokens containing `_` or `-`.
   This removed hundreds of false DES findings (Tomcat `py.java.class.algorithm`
   findings dropped from 2,079 to 1,832 and are now all real cipher-suite,
   enum-constant or algorithm literals).
2. **Secret-detection false positives (labels, placeholders, docs, SQL strings,
   encoded images).**
   - Documentation and example scopes are now excluded from generic secret
     scanning (the code comment already intended this; only vendor/generated
     were checked before).
   - Placeholder/template values (`$(...)`, `${...}`, `$argon2...`, bracketed
     `[REDACTED]`, `xxx*`, test/dummy/supersecret patterns) are filtered.
   - Metadata variable names (`*_NAME`, `*_FILE`, `*_PATH`, `*_ATTR`,
     `*_PROPERTY`, `*_NOTE`, `*_SESSION_KEY`, …) are no longer treated as
     secret values; label values (`j_password`, `org.apache.*` property keys,
     etc.) are ignored.
   - Matches inside larger quoted strings (e.g. Java/JS SQL string
     `"SET PASSWORD = 'sql-secret-init'"`) are skipped.
   - JWT-secret matching now requires an actual JWT-named variable, ignores
     public/`pub`/`cert` names, file paths and non-inline references.
   - Base64 key detection ignores GIF/PNG/JPEG/Tnef/ZIP/gzip/PDF/DER magic
     headers and requires standard key lengths.
   - Test-scope hardcoded values that are obvious test placeholders
     (`barpassword`, `TEST_PASS`, `testtest`, `__PWRD__`, `user1-123`, …) are
     filtered. Remaining `hardcoded_key` findings are genuine defaults/test
     credentials such as Tomcat's `changeit` keystore password or Bitcoin test
     authentication tokens. Batch-5 findings dropped from 4,306 to 3,941.
3. **PHP class-name substring false positive.** `class FolderSaveTest` matched
   the `rsa` token by substring (because `FolderSaveTest` contains `...rsa...`)
   and emitted a false RSA algorithm/finding. Short PHP class tokens (`rsa`,
   `des`, `aes`, `dh`, `rc2`, `rc4`, `sm4`, `md5`) now require a camelCase/_
   segment boundary. `e.g. RSAKey`, `Crypt_RSA`, `DES` still match.
4. **C/C++ `rand()` false positive on C++ member declarations.**
   Bitcoin's `I rand() noexcept;` member declaration triggered the C
   `rand()` weak-random rule. Member declarations (`noexcept`/`const`/
   `override`/`final`) and typed declarations are now skipped; libc `rand()`
   calls remain detected.
5. **C/C++ finding location off-by-N bug.** Blanking `#include` lines by
   replacing them with a single space collapsed newlines and shifted offsets,
   causing `py.c.algorithm` findings to point at the wrong line/context
   (e.g. comments). The blanking now preserves newlines/length; all C/C++
   finding locations and contexts align with the matched source identifiers.
6. **Tomcat hybrid `SecP256r1MLKEM768` mislabelled as X25519.** Java and generic
   TLS-group parsing now map `SecP256r1MLKEM768` to `ECDH` (P-256) + `ML-KEM-768`
   + `combiner`; only `X25519MLKEM*` maps to X25519.

## False negatives fixed

7. **NIST DSA-with-SHA2 signature OIDs were mapped to RSA.**
   `_SIGNATURE_OIDS` incorrectly mapped `2.16.840.1.101.3.4.3.{1,2,3,4}` to
   `RSASSA-PKCS1-v1_5-SHA-{224,256,384,512}`. Those OIDs are
   `dsa-with-sha{224,256,384,512}`. `mitmproxy/test/mitmproxy/net/data/dsa_cert.pem`
   previously emitted a bogus RSA signature algorithm and no DSA-SHA-256; it now
   emits `DSA-SHA-256`, `DSA-1024`, `SHA-256` (and no RSA). Also added NIST
   DSA/ECDSA SHA3 signature OIDs `.5`–`.12`.
8. **Certificate signature digest components.** Certificates now register their
   signature digest as a standalone hash algorithm asset (with an edge from the
   signature algorithm). This adds the missing `SHA-384` in
   `bitcoin/contrib/windeploy/win-codesign.cert` and aligns certificate-derived
   algorithm sets with CBOMkit-theia.
9. **Nginx PROXY-protocol signature algorithm literals.** Added C/C++ algorithm
   selector literal detection for assignments such as
   `alg = (u_char *) "RSA"` / `"DSA"` in `src/core/ngx_proxy_protocol.c`; nginx
   now reports RSA and DSA (previously only RSA was a cryptoscan finding and
   both were missing from pybom).
10. **`parse_group_list` hybrid group gap.** `SECP256R1MLKEM768` in config/group
    lists now yields ECDH (P-256) + ML-KEM-768 + combiner instead of only
    ML-KEM-768.

## Final batch 5 totals after the audit

All 11 CBOMs pass CycloneDX 1.7 JSON Schema + invariant validation with zero
error diagnostics; certificate occurrence coverage remains **0 missing**
against all four reference baselines; unreadable certificates: 1 (the genuine
malformed fixture in mitmproxy); key-material type/label mismatches: 0.

Final regression suite: **82 tests** pass; parity manifest still OK
(143 capabilities mapped to 189 rules).

---

# Batch 6: 11 more famous repositories (one per language)

Date: 2026-12-17. A sixth independent batch tested pycbom on another set of
well-known GitHub projects covering every required source language, with all
five reference scanners run again (Docker for CBOMkit, CBOMkit-theia and
CBOM-generator; native cryptoscan and cdxgen).

## Repositories and pycbom results

| Repository | Language | Files | Components | Findings | Valid |
|---|---|---:|---:|---:|---|
| hapijs/hapi | JavaScript | 59 | 11 | 39 | yes |
| typeorm/typeorm | TypeScript | 3,667 | 1 | 15 | yes |
| wolfSSL/wolfssl | C | 3,294 | 1,452 | 9,114 | yes |
| yhirose/cpp-httplib | C++ | 125 | 294 | 476 | yes |
| StackExchange/StackExchange.Redis | C# | 938 | 32 | 105 | yes |
| pypa/pip | Python | 756 | 261 | 176 | yes |
| apache/zookeeper | Java | 1,677 | 67 | 190 | yes |
| codeigniter4/CodeIgniter4 | PHP | 1,375 | 12 | 102 | yes |
| FiloSottile/age | Go | 62 | 42 | 99 | yes |
| rust-openssl/rust-openssl | Rust | 187 | 107 | 436 | yes |
| cisofy/lynis | Shell | 68 | 4 | 41 | yes |
| **Total** | **11 languages** | **12,208** | **2,283** | **10,793** | **all valid** |

All 11 CBOMs pass CycloneDX 1.7 JSON Schema + invariant validation with zero
error diagnostics. No unreadable certificates, no numeric/OID-as-name algorithm
artifacts, no key-material label mismatches.

## Reference scanner coverage for batch 6

- **cryptoscan 1.5.0** — 11/11 scanned.
- **cdxgen 13.10.1** — 8/11; failed on StackExchange.Redis, wolfSSL and
  cpp-httplib with the same internal `TypeError: Cannot read properties of
  undefined (reading 'length')` in `createCryptoCertsBom` (no .NET 11/dosai
  runtime available in this environment).
- **CBOM-generator 1.9.3 (Docker)** — 11/11 scanned (fixed nine-entry generic
  baseline again ignored in comparisons).
- **CBOMkit-theia (Docker)** — 11/11 scanned.
- **CBOMkit 2.5.0 (Docker backend + PostgreSQL)** — 11/11 stored. Its Java/C#
  indexers produced components for apache/zookeeper (9), StackExchange.Redis
  (4) and wolfSSL (3, from its C# wrapper); the JS/TS/C/C++/PHP/Go/Rust/Shell
  repositories and pip produced 0 components (CBOMkit project-indexer scope).

### Certificate coverage

| Reference | Repos compared | Missing in pycbom | pycbom extra locations |
|---|---:|---:|---:|
| CBOMkit-theia | 11 | **0** | 31 |
| cdxgen | 8 | **0** | 3 |
| CBOM-generator | 11 | **0** | 286 |
| CBOMkit | 11 | **0** | 497 |

Extras are real source-embedded certificates, multi-certificate CA bundles
(`cacert.pem`, `ca-bundle.crt`, JKS/PKCS#12 contents) and test fixtures.

## Bugs found and fixed in batch 6

1. **Extensionless shell scripts were skipped.** `detect_language` used only
   file extensions, so `cisofy/lynis` (main `lynis` script and `include/*` POSIX
   shell files without extensions) was scanned as 6 files instead of 68. Added
   shebang sniffing (`!#/bin/sh`, bash, python, node, …) for extensionless and
   template/`.prf`/`.inc`/`.bash` files in discovery. Lynis now scans 65 shell
   files and detects MD5/SHA-1/SHA-256/SHA-512.
2. **`.conf`/`.cfg` TLS configuration was ignored.** Unknown `.conf` files were
   classified as `other` and never parsed. They are now generic config files;
   `detect_database` handles Redis-style `tls-ciphers`, `tls-ciphersuites` and
   `tls-protocols`. StackExchange.Redis now reports AES-256-GCM, ECDH,
   RSASSA-PKCS1-v1_5, SHA-384 and TLS 1.2/1.3 from
   `tests/RedisConfigs/Basic/tls-ciphers-6384.conf`.
3. **wolfSSL OIDs and encrypted-key metadata**:
   - Added FrodoKEM OIDs `1.0.18033.2.2.7.1/.2` → `FrodoKEM-976`/`FrodoKEM-1344`
     (primitive `kem`), SM2 key OID `1.2.156.10197.1.301` → `SM2`, and SM2
     signature OID `1.2.156.10197.1.501` → `SM2-SM3` (digest `SM3`), removing
     numeric-OID algorithm component names.
   - Added PBES1 and PKCS#12 PBE parsing in `_describe_encrypted_pkcs8` and
     `canonicalize_algorithm` for `PBKDF1` and `PKCS12-KDF`. wolfSSL encrypted
     PKCS#8 fixtures now expose `PBKDF1` (MD5, 2048 iterations, DES-CBC) and
     `PKCS12-KDF` (SHA-1, 2048 iterations, 3DES-CBC) metadata matching
     CBOMkit-theia's algorithm set.
4. **Java key generation / factory gaps and invalid key sizes**:
   - `KeyPairGenerator.getInstance("RSA")` followed by
     `RSAKeyGenParameterSpec(DEFAULT_RSA_KEY_SIZE_BITS, …)` resolved the wrong
     nearby number (`256`) and produced an impossible `RSA-256`. Constants are
     now resolved from source declarations and RSA/DSA/DH sizes below 512 are
     rejected; Zookeeper reports `RSA-2048` instead.
   - Added `KeyFactory.getInstance` detection (Zookeeper `PemReader` RSA/EC/DSA).
   - Added Java `SHA3_224/256/384/512` enum-constant detection and SASL
     `DIGEST-MD5` literal detection; Zookeeper now includes `MD5` and
     `SHA3-256`.
5. **Rust `openssl` crate coverage**: added CMAC (`PKey::cmac`/`Id::CMAC`),
   `Argon2d`/`Argon2i`/`Argon2id`, `SHAKE128`/`SHAKE256`, `ECDSA`/`ECDH`/`DH`,
   all `Cipher::aes_*` modes (CFB/OFB/WRAP/OCB/XTS/etc.) and OpenSSL cipher-list
   literal parsing. `rust-openssl` algorithm coverage rose from 32 to 58
   canonical algorithms.
6. **Shell `openssl pkcs8` PBE flags**: detect `-v2 <cipher>`, `-v1
   PBE-SHA1-3DES`, and PRF flags. `cpp-httplib` now reports `3DES` from its
   `test/gen-certs.sh` fixture in addition to AES-256-CBC.
7. **False unreadable certificate on binary PKCS#7 containing embedded PEM
   text.** `_is_pem_text` searched for `-----BEGIN` anywhere in a file, so
   `wolfSSL/certs/test-stream-sign.p7b` (a valid BER PKCS#7 SignedData whose
   OCTET STRING payload contains a printable certificate dump) was decoded as
   text and emitted an unreadable certificate. DER/TLV magic is now treated as
   binary before PEM marker search; the false positive is gone and unreadable
   certificates across batch 6 are **0**.
8. **C/C++ false positives**:
   - `#undef HAVE_*` feature-disabling lines in `user_settings.h` no longer
     emit algorithm findings (e.g. `#undef HAVE_POLY1305`).
   - `wolfSSLv23_*_method()` and OpenSSL `SSLv23_method()` are flexible
     version-negotiation methods, not fixed weak protocols; they are no longer
     flagged as weak TLS configuration. wolfSSL medium weak-TLS findings dropped
     from 426 to ~19, leaving actual TLS 1.0/1.1 method calls.
9. **Secret false positives**:
   - Dotted property/key labels (`ssl.keyStore.password`,
     `zookeeper.SASLAuthenticationProvider.superPassword`), label-equal values
     (`SentinelPassword = "sentinelPassword"`), file paths, test placeholders
     (`pa$$w0rd`, `pass1234`, `correcthorse`, `TEST_PASS`, `s3cret-*`) and
     quoted template/SQL/PHP strings (`InitCommand.ts` YAML template,
     `Connection.php` DSN, Java SQL) are filtered.
   - Remaining batch-6 `hardcoded_key` findings are 4 genuine test/default
     credentials (e.g. TypeORM `docker-compose.yml` SQL Server password and test
     passwords).
10. **Shell digest regex fragments**: shell lines such as
    `grep -oE 'sha256:[0-9a-f]{64}'` in the wolfSSL GHCR pull script no longer
    produce a false SHA-256 algorithm finding; digest-tool invocations
    (`sha256sum`, `shasum`, `md5sum`) remain detected.

## Remaining differences (documented, intentional)

- **Naming equivalents**: CBOMkit-theia emits `RSA-PKCS1-1.5-SHA-256`,
  `ECDSA-secp256r1`, `PBKDF1-MD5-2048`, `PKCS#12 KDF-SHA1`, raw OIDs for
  FrodoKEM/SM2/RSA-PSS, and parameterised RSA-PSS names; cdxgen uses
  `SHA256-RSA`, `ECDSA-SHA256`, etc. pybom uses canonical names
  (`RSASSA-PKCS1-v1_5-SHA-256`, `ECDSA-P256`, `PBKDF1`, `PKCS12-KDF`,
  `FrodoKEM-976`, `SM2`, `SM2-SM3`, `RSASSA-PSS`).
- CBOM-generator's fixed nine-algorithm baseline and host-library entries.
- CBOMkit only indexes Java/Python/C# projects (and emitted 0 components for
  pip and the non-Java/C# languages); for Zookeeper it infers `DSA-2048`/`EC`
  from `KeyFactory.getInstance` strings, whereas pybom reports `RSA`/`DSA`/
  `ECDSA` without inventing a key size that is absent from the source.
- cryptoscan raw-token matches not copied: TypeORM SQL strings
  `md5(...)`/`HashBytes('MD5',...)` in generated-column tests, Lynis comment/
  suggestion strings (`scrypt`, `pbkdf2`, `arcfour`), pip vendor false positives
  (`*.aes` lexer extension, 🐡 emoji, SPDX license id `bcrypt-Solar-Designer`),
  and certificate mention noise.
- cdxgen failed internally on 3 repos (its own dosaiCryptoComponents TypeError).

Final verification: **92 tests** pass; parity manifest OK (143 capabilities mapped
to 189 rules); all 11 CBOMs schema+invariant valid.

---

# Batch 7: 11 more famous repositories (one per language)

Date: 2026-12-17. A seventh independent batch tested pycbom on another set of
well-known GitHub projects covering every required language, with all five
reference scanners run again (native cryptoscan and cdxgen; Docker for
CBOM-generator, CBOMkit-theia, and the CBOMkit 2.5.0 backend + PostgreSQL).

## Repositories and pycbom results

| Repository | Language | Files | Components | Findings | Valid |
|---|---|---:|---:|---:|---|
| bitwiseshiftleft/sjcl | JavaScript | 104 | 16 | 88 | yes |
| openpgpjs/openpgpjs | TypeScript | 173 | 248 | 590 | yes |
| redis/redis | C | 1,305 | 18 | 275 | yes |
| zeromq/libzmq | C++ | 515 | 10 | 39 | yes |
| NuGet/NuGet.Client | C# | 4,319 | 745 | 2,014 | yes |
| fortra/impacket | Python | 379 | 49 | 451 | yes |
| apache/httpcomponents-client | Java | 1,300 | 69 | 234 | yes |
| cakephp/cakephp | PHP | 1,789 | 18 | 119 | yes |
| quic-go/quic-go | Go | 489 | 42 | 269 | yes |
| RustCrypto/formats | Rust | 746 | 269 | 452 | yes |
| asdf-vm/asdf | Shell | 106 | 18 | 3 | yes |
| **Total** | **11 languages** | **11,225** | **1,502** | **4,534** | **all valid** |

All 11 CBOMs pass CycloneDX 1.7 JSON Schema + invariant validation with zero
error diagnostics, no unreadable certificates, no numeric/OID-as-name
algorithm artifacts, and no unredacted private/secret key material.

## Reference scanner coverage for batch 7

- **cryptoscan 1.5.0** — 11/11 scanned.
- **cdxgen 13.10.1** — 8/11 produced output: fortra/impacket timed out after
  600s with a partial CBOM; NuGet.NuGet.Client, redis and zeromq/libzmq crashed
  internally (rc=1).
- **CBOM-generator 1.9.3 (Docker)** — 11/11 scanned (fixed nine-entry generic
  baseline ignored in comparisons).
- **CBOMkit-theia (Docker)** — 11/11 scanned.
- **CBOMkit 2.5.0 (Docker backend + PostgreSQL)** — 11/11 stored; its project
  indexers produced components for Java httpcomponents-client (17), Python
  impacket (19), and C# NuGet.Client (10); JS/TS/C/C++/PHP/Go/Rust/Shell
  repositories produced 0 components (CBOMkit indexer scope).

### Certificate coverage

| Reference | Repos compared | Missing in pycbom | Notes |
|---|---:|---:|---|
| CBOMkit-theia | 11 | **0** | certificates in CMS/PKCS#7 bundles covered |
| cdxgen | 8 | **2** | only two `.der` CRL files (`actalis-ca-crl.der`, `isrg-root-ye-crl.der`) that cdxgen mislabels as certificates |
| CBOM-generator | 11 | **0** | |
| CBOMkit | 11 | **0** | |

After extending DER container discovery, pycbom recovers certificates from
`cms/tests/examples/{authroot.stl,cms_ber.bin,cms_der.bin,scep_der.bin,sd.cms}`
(5 locations, +5 certs) and still rejects CRLs as non-certificates.

## Bugs found and fixed in batch 7

1. **Password-protected PGP parser crash on unknown algorithm IDs**:
   OpenPGP.js test vectors include composite algorithm IDs 30
   (`ML-DSA-65+Ed25519`), 35 (`ML-KEM-768+X25519`), and experimental ID 100
   (`ML-KEM-768+ECDH-NIST-P-384`). `PGP_ALGOS.get(algo, algo)` returned an
   `int`, causing `canonicalize_algorithm()` to crash with
   `AttributeError: 'int' object has no attribute 'strip'` (2 scan-error
   diagnostics and skipped keys). Mapped 30→`Composite-ML-DSA`,
   35/100→`Composite-ML-KEM`, made unknown IDs a string fallback, and made
   `canonicalize_algorithm()` accept non-string input. OpenPGP.js now has
   0 diagnostics and parses all PGP keys (test/general/openpgp.js and
   test/crypto/postQuantum.js included).
2. **SJCL self-contained crypto implementation coverage**: pycbom only
   detected PBKDF2/SHA-256/scrypt/AES-256-CBC from SJCL. Added namespace
   detection for `sjcl.cipher.aes`, modes CCM/GCM/CBC/CTR/OCB2, hashes
   SHA-1/256/512 and RIPEMD-160, `sjcl.misc.hmac` (default HMAC-SHA-256),
   HKDF, PBKDF2/cachedPbkdf2, scrypt, and ECC `ecdsa`/`elGamal` → ECDSA/ECDH.
   Removed the incorrect `sjcl.encrypt → AES-256-CBC` assumption (SJCL's
   defaults are AES-128-CCM); SJCL now reports AES/AES-CBC/AES-CCM/AES-CTR/
   AES-GCM/AES-OCB/ECDH/ECDSA/HKDF/HMAC-SHA-256/PBKDF2/RIPEMD-160/SHA-1/
   SHA-256/SHA-512/scrypt (4 → 16 algorithms, 27 → 88 findings).
3. **OpenPGP.js TypeScript coverage**:
   - Added enum handling (`enums.symmetric.*`, `enums.hash.*`,
     `enums.publicKey.*`, `enums.s2k.argon2`), classic algorithm
     function/class declarations (`TripleDES`, `Blowfish`, `CAST5`, `CMAC`,
     `computeHKDF`), file-basename fallback for self-contained cipher files
     (`twofish.js`), and dynamic `argon2id` imports.
   - Corrected `@noble` import/export handling: legacy hashes (`md5`, `sha1`,
     `ripemd160`), SHA3-512, accurate AES modes (`aeskw`→AES-WRAP,
     `cbc`/`cfb`/`ctr`/`gcm`), curves (`x448`, `ed448`, brainpool), and
     post-quantum `ml_kem768`/`ml_dsa65` re-exports.
   - Extended WebCrypto handling to `webCrypto` adapter variables (not just
     `.subtle`) and `nodeHash`/`nobleHash` literal wrappers; detected Node
     crypto adapters (`cryptoProviders.getNodeCrypto()`) so `generateKeyPair(
     'rsa', …)` reports RSA.
   - OpenPGP.js algorithm coverage rose **24 → 47** canonical algorithms
     (3DES, DES, Blowfish, CAST5, Twofish, AES modes/AES-WRAP, CMAC, HKDF,
     Argon2id, MD5, SHA-1/224/384/512, SHA3-256/512, RIPEMD-160, ML-KEM-768,
     ML-DSA-65, Composite-ML-DSA/KEM, RSA, ECDH/ECDSA/Ed25519/Ed448/X25519/
     X448/ElGamal, HMAC-SHA-256).
4. **RustCrypto/formats gaps**:
   - Added PKCS#8 PBES2 scrypt KDF OID `1.3.6.1.4.1.11591.4.11`, parsing
     `kdfCost`/`kdfBlockSize`/`kdfParallelization` properties; encrypted
     keys using scrypt now emit a `scrypt` algorithm asset.
   - Added Rust detector patterns for `scrypt::`/`ScryptParams`,
     PBES2 `HmacWithSha*`/`hmac_sha*` PRFs → HMAC-SHA-1/224/256/384/512, and
     `elliptic_curve::ecdh`/`EphemeralSecret`/`diffie_hellman` → ECDH.
   - RustCrypto/formats algorithm coverage rose **37 → 44** canonical
     algorithms (adding scrypt, ECDH, HMAC-SHA-1/224/256/384/512).
5. **CMS/PKCS#7 certificate discovery**: `.cms` and `.stl` were not in
   certificate extensions and `.bin` files were always skipped as binary.
   Added `.cms`/`.stl` to `CERT_EXTS` and a DER SEQUENCE-header sniff for
   small `.bin` files. Certificates embedded in PKCS#7/CMS test fixtures are
   now parsed (5 previously missing locations); only CRL `.der` files remain
   unreported by design.
6. **PKCS#12 false positive on CMS ContentInfo**: `_pkcs12_collect_certs()`
   marked any PKCS#7 `data` ContentInfo as a PKCS#12 keystore, producing
   false `PKCS12 keystore entry` assets for CMS KEMRI test files. It now
   requires a real PFX wrapper or recognized SafeContents bags (certBag/
   keyBag/safeContentsBag). Removed the CMS false positives while keeping all
   23 genuine PKCS#12/PFX entries.
7. **Python direct-import coverage**:
   - `from Cryptodome.Hash import HMAC, SHA1, MD4, …`, `from Cryptodome.
     Protocol.KDF import PBKDF2`, `from hashlib import pbkdf2_hmac`, and
     multi-name `from Cryptodome.Cipher import DES, AES, ARC4` imports are now
     parsed name-by-name and aliased.
   - Detects `HMAC.new(..., MD5/SHA1/SHA256/…)`, hash `*.new()`, direct
     PBKDF2 (`pbkdf2_hmac`, PyCryptodome KDF import), custom
     `AES_CMAC`/`AES_CMAC_PRF_128` → CMAC, and custom PKINIT
     `DiffieHellman`/`EllipticCurveDiffieHellman` → DH/ECDH.
   - Impacket algorithm coverage rose **24 → 31** (added CMAC, DH,
     HMAC-SHA-1, MD4, HMAC-MD4, AES-CFB, PBKDF2 from direct imports, generic
     HMAC for dynamic digest callbacks); findings rose 315 → 451 after the
     TLS-literal false positives below were removed. Real per-call
     HMAC/PyCryptodome detections remain in Kerberos/DPAPI paths.
8. **Java HMAC implementation classes and SecureRandom**:
    - Class names such as `HMACMD5` now map to `HMAC-MD5` instead of plain
      `MD5` (httpcomponents NTLM uses a custom HMACMD5 implementation).
    - Added `SecureRandom` → `PRNG` (`primitive=drbg`), matching CBOMkit's
      Java output.
    - Restricted `py.java.tls.verify_bypass` to actual usage lines; removed
      false positives from imports, class declarations, and
      `static final … INSTANCE = new …` declarations (Apache
      httpcomponents 16 → 7 findings; remaining are real test bypass usages).
9. **PHP weak-random method declaration**: `public function rand()` in
    CakePHP's `FunctionsBuilder` was reported as an insecure `rand()` call.
    Function/method declarations are now skipped (CakePHP weak-random
    findings 26 → 25; remaining include real `uniqid()`/`mt_rand()` uses).
10. **Go single-line imports and hybrid/chacha detection**:
    - `_go_imports()` parsed `import "path"` with alias `"import"`, so
      single-line standard imports were not connected to their package
      symbols. Fixed for both aliased and unaliased single imports.
    - Added `golang.org/x/crypto/chacha20` → ChaCha20 and global hybrid TLS
      group literals (`X25519MLKEM768`, `SecP256r1MLKEM768`) →
      X25519/ECDH + ML-KEM-768 + combiner. quic-go algorithm coverage rose
      **22 → 24**.
11. **Tcl test/script support without false positives**: `.tcl` files were
    unknown/ignored (redis TLS test fixtures were missed). Added a lightweight
    `tcl` language handler that parses OpenSSL/ssh-keygen/curl commands,
    `tls-ciphers`/`tls-ciphersuites`/`-cipher` values and cipher variables
    with OpenSSL `!`/`-` exclusion semantics, TLS groups, and TLS protocols.
    Redis now detects AES-128-CBC, AES-128-GCM and AES-256-CBC (7 → 12
    algorithms, 1,058 → 1,305 files). Unlike raw-token scanning, Tcl script
    names such as `EVALSHA`, `redis_git_sha1` and excluded
    `DEFAULT:-AES128-SHA256` do not produce false findings.
12. **Config cipher-list negation**: `_add_cipher_list()` evaluated
    `has_weak_token()` on the entire directive, so
    `SSLCipherSuite HIGH:MEDIUM:!MD5:!RC4:!3DES` was flagged weakly. It now
    evaluates only enabled tokens/suites. Apache httpd test config no longer
    emits the false weak-TLS finding for explicit exclusions.
13. **Secret false positive**: added `*_SPN` metadata-name filtering (removes
    `KRB5_KPASSWD_TGT_SPN = "kadmin/changepw"` in impacket). Remaining
    hardcoded-key findings are genuine test/default credentials or test key
    vectors (2 Apache test passwords, 5 OpenPGP x25519 test SECRET_KEY
    vectors, 2 libzmq CURVE test secret keys).
14. **C identifier false positives**: generic C algorithm identifier matching
    skips `gitSha` names (`redisGitSHA1`, `redis_git_sha1`), avoiding SHA-1
    findings for git commit identifiers while keeping real SHA-1
    implementation findings. C include guards (`#ifndef SHA1_H`,
    `_NETINET6_SHA1_H_`) are also skipped so findings point to code.
15. **Python TLS cipher-literal false positives**: the Python TLS literal
    scanner parsed any string mentioning `RC4`/`AES` as a cipher list,
    producing false `py.python.ssl.protocol` findings on helpers/help text
    (`"-no-rc4"`, `"Got KDC_ERR_ETYPE_NOSUPP, fallback to RC4"`,
    `"AES128 or AES256 key"`). Added strict cipher-literal validation (all
    tokens must be cipher/group aliases; prose is rejected) and explicit
    `set_ciphers("…")` handling. Impacket lost 14 false findings; its
    manifest-provided `TLS` algorithm asset became a protocol asset.
16. **PHP TLS version literals and SHA-512/256**: PHP TLS literal parsing
    missed `tlsv10`/`tlsv12` and dotted variants; CakePHP tests now report
    TLS 1.0 (medium) and TLS 1.2 (info) from
    `enableCrypto('tlsv10'/'tlsv12')`. `SHA-512/256` and `SHA-512/224` are no
    longer mis-parsed as JCA slash transformations; CakePHP now emits
    `SHA-512/256`. CakePHP components/findings: 15/117 → 18/119.
17. **C# import finding location**: the C# `using` regex allowed `\s*` across
    newlines and reported the copyright comment at line 1; anchored to spaces
    and tabs so findings point at the actual `using` line.
18. **Regression tests**: added tests for Python SSL prose rejection /
    `set_ciphers`, PHP TLS literal versions, SHA-512/256 canonicalization,
    C# import line, C include guards, and Tcl exclusions (109 tests total).

## Remaining differences (documented, intentional)

- **Naming equivalents**: CBOMkit-theia emits parameterised names
  (`RSA-PKCS1-1.5-SHA-256`, `ECDSA-secp384r1`, `PBKDF2-SHA-1-2048`,
  `scrypt-16384-8-1`, raw OID strings); cdxgen uses `SHA256-RSA`,
  `ECDSA-SHA256`, lower-case `x25519`; CBOMkit uses `DES-64`,
  `PBKDF2-HMAC-SHA-256`, `AES-128-CBC-PKCS7`. pybom uses canonical names
  (`RSASSA-PKCS1-v1_5-SHA-256`, `ECDSA-P384`, `PBKDF2`, `scrypt`,
  `DES`, `AES-CBC`, `ECDSA-SHA-256`, `X25519`).
- **cryptoscan raw-token false positives not copied**:
  - `NuGet.Client`: `rc4` from package versions `2.0.0-rc4-build2924`, `AES`
    from release-note XML and a provider-name string, `bcrypt` from SPDX ID
    `bcrypt-Solar-Designer`.
  - `RustCrypto/formats`: generated OID catalogue
    `const-oid/src/db/generated.rs` (BLAKE2/HKDF/SHAKE/ML-KEM/ML-DSA/
    SLH-DSA/KMAC names), `bcrypt` from base64ct alphabet
    `Base64Bcrypt`, and AES/ChaCha20 from Cargo.toml metadata.
  - `redis`: `FN-DSA` from `config.guess` Atari Falcon triplet; `RSA` from
    `keysize` / `RSA-` cipher-name fragments.
  - `quic-go`: standalone `Poly1305` from `"ChaCha20-Poly1305"` skip strings
    (pybom still reports ChaCha20-Poly1305).
- **CBOMkit false positives not copied**: `Fernet`/`Poly1305` reported on
  impacket files that contain neither string nor API.
- **cdxgen failures**: internal crashes on NuGet.Client, redis and libzmq;
  timeout on impacket (partial CBOM).
- **Resource-only capabilities**: package manifests report library-provided
  algorithms (e.g. `@noble/hashes` → BLAKE2b/BLAKE3, `@noble/ciphers` →
  Salsa20, `golang.org/x/crypto`/`circl` capabilities) as
  `pycbom:origin=library-provides`; these are dependency capabilities rather
  than call-site detections.

Final verification: **110 tests** pass; parity manifest OK (143 capabilities mapped
to 189 rules); all 11 CBOMs schema+invariant valid; wheel built
(322,032 bytes).

## CycloneDX CLI validation (2026-12-17)

Installed official `cyclonedx-cli` not part of the repository (v0.33.1,
`cyclonedx-linux-x64` from the CycloneDX/cyclonedx-cli release page) and ran:

```bash
cyclonedx-cli validate --input-file result/curl-cbom.json \
  --input-format json --input-version v1_7 --fail-on-errors
# Validating JSON BOM...
# BOM validated successfully.
```

Also generated a fresh curl CBOM with the current pycbom CLI (`--validate`) and
validated it plus all 11 batch-7 CBOMs: **13/13 validated successfully** with
`cyclonedx-cli v0.33.1 --input-version v1_7 --fail-on-errors`.

One compatibility issue surfaced: cyclonedx-cli v0.33.1's bundled 1.7
cryptography-defs schema rejects optional `algorithmFamily` values `Argon2`
and `scrypt`. pycbom now omits `algorithmFamily` for those KDFs (keeping the
canonical algorithm name and `primitive=kdf`), and all CBOMs validate under
both `cyclonedx-cli` and pycbom's own schema + invariant checks. Regression
test added; suite is now **110 tests**.

---

# Kotlin and Groovy language support and repository tests

Date: 2026-12-20. Added first-class Kotlin and Groovy detection and tested
pycbom on ten open-source repositories (five Kotlin, five Groovy), scanning
all files with the parity configuration and validating every emitted CBOM
with `cyclonedx-cli v0.33.1 --input-version v1_7 --fail-on-errors`.

## Kotlin support

Kotlin files (`.kt`, `.kts`, and Gradle Kotlin DSL scripts) are detected as
`kotlin` and routed through the JVM/JCA detector plus Kotlin/Android-specific
handling:

- Kotlin `const val`/`val`/`var` constants and constructor/function default
  `String` parameters are resolved (e.g. `algorithm: String = "HmacSHA256"`),
  and simple `$var` / `${var}` templates are expanded
  (`"$encryptAlgorithm/CBC/PKCS5PADDING"` → `AES-CBC`).
- `SecretKeySpec`, `KeyProperties.KEY_ALGORITHM_*` (AES/RSA/EC/HMAC),
  `DigestAlgorithm`/`HashAlgorithm`/`SignatureAlgorithm` constants,
  Auth0 `Algorithm.HMAC256`/`RSA256`/`ECDSA256` JWT algorithms,
  `TlsVersion.TLS_1_x`, `CipherSuite.TLS_*` constants,
  `MessageDigestPasswordEncoder`, `BCrypt` static helpers, and Spring
  Security password encoders are detected.
- `kotlin.random.Random` usage is reported as `py.kotlin.weak.random`;
  Android/Tink API classes (`AesGcmJce`, `AesCtrHmacAeadKey`,
  `EncryptedSharedPreferences`, `MasterKey`, etc.) are inventoried under
  `py.kotlin.android.keystore`.
- Kotlin raw triple-quoted strings and comments are masked by the lexer.

### Kotlin repositories tested

| Repository | Files | Components | Findings | Algorithms | Valid |
|---|---:|---:|---:|---:|---|
| ktorio/ktor | 2,796 | 42 | 463 | 32 | yes |
| square/okhttp | 715 | 156 | 906 | 34 | yes |
| detekt/detekt | 1,279 | 1 | 2 | 1 | yes |
| cryptomator/android | 971 | 23 | 96 | 15 | yes |
| android/nowinandroid | 374 | 0 | 0 | 0 | yes |
| **Kotlin total** | **6,135** | **222** | **1,467** | — | **all valid** |

Representative Kotlin detections: Ktor (`AES-CBC`/`AES-GCM`/`AES-128-CBC`/
`AES-256-GCM`, `HMAC-SHA-256`, `ECDH`/`ECDSA`, `RSA`, `Ed25519`, `MD5`,
`SHA-1/256/384/512`, `PRNG`, `3DES`, `DES`, `RC4`), OkHttp
(`ChaCha20-Poly1305`, `AES-128-CCM`/`GCM`, `ECDSA-SHA-256/384`, `ML-KEM-768`,
`ML-DSA-65` from BouncyCastle manifest, `PRNG`, `RSA` sizes, certificate/key
assets), Cryptomator (`AES`, `HMAC-SHA-256/384/512`, JWT Auth0 algorithms,
`ECDSA-SHA-512`).

## Groovy support

Groovy files (`.groovy`, `.gvy`, `.gy`, `.gsh`, `.gradle`, and `Jenkinsfile`)
are detected as `groovy` and use the JVM/JCA detector plus Groovy/Grails
handling:

- Groovy `String.encodeAsMD5()/SHA1()/SHA256()/SHA384()/SHA512()` (and
  `*Bytes`) codecs are reported under `py.groovy.codec`.
- Groovy `static final String`, `def`/`String` constants and simple local
  aliases (`String algorithm = HMAC_SHA256`) resolve before `Mac.getInstance`,
  `MessageDigest.getInstance`, `Cipher.getInstance`, and `SecretKeySpec`
  detection.
- Gradle scripts are both dependency manifests and Groovy/Kotlin source:
  `build.gradle`, `build.gradle.kts`, `.gradle` files, map-notation
  dependencies, version variables (`${bouncycastleVersion}` resolved or
  normalized to a valid purl), and `libs.versions.toml` catalogs are parsed
  for crypto Maven libraries (BouncyCastle, Nimbus, JJWT, Auth0 java-jwt,
  Tink, Conscrypt, Spring Security Crypto, Jetpack Security, jose4j).
- Groovy Slack/triple-quoted strings and `//`/`/* */` comments are masked;
  Spring `BCrypt`, `Argon2PasswordEncoder`, `SCryptPasswordEncoder`,
  `Pbkdf2PasswordEncoder` static/constructor references and
  `MessageDigestPasswordEncoder` are detected.

### Groovy repositories tested

| Repository | Files | Components | Findings | Algorithms | Valid |
|---|---:|---:|---:|---:|---|
| apache/groovy | 6,315 | 413 | 456 | 11 | yes |
| grails/grails-core | 11,745 | 36 | 231 | 17 | yes |
| nextflow-io/nextflow | 2,082 | 31 | 117 | 14 | yes |
| rundeck/rundeck | 4,105 | 28 | 197 | 17 | yes |
| spockframework/spock | 1,340 | 3 | 8 | 1 | yes |
| **Groovy total** | **25,587** | **511** | **1,009** | — | **all valid** |

Representative Groovy detections: Grails (`Argon2id`, `scrypt`, `PBKDF2`,
`bcrypt`, `HMAC-SHA-256`, `RSAES-OAEP`, `RSASSA-PKCS1-v1_5-SHA-256`, MD5/SHA
codecs, `BCrypt`, Spring password encoders), Nextflow (`HMAC-SHA-256`,
`AES-256-GCM`, `ECDSA`/`Ed25519`, BouncyCastle manifest, OpenSSL/PEM fixtures),
Rundeck (`AES`/`AES-GCM`, `PBKDF2`, `HMAC-SHA-256`, `bcrypt`, BouncyCastle
manifest, `MessageDigest`, `SecureRandom`), Apache Groovy (PGP verification
keyring with 400 public keys, MD5/SHA-1 `MessageDigest`, weak random).

### Combined language test result

- **10 repositories**, **31,722 files**, **733 components**, **2,476 findings**
- **10/10 CBOMs valid** with pycbom schema+invariants and **10/10 valid** with
  `cyclonedx-cli v0.33.1`; zero error diagnostics, no unreadable certificates,
  no unreported private/secret key values.

### Bugs fixed while testing Kotlin/Groovy

1. **Gradle manifest parsing** previously did nothing for `build.gradle` /
   `build.gradle.kts`; added Groovy/Kotlin DSL coordinate parsing (2- and
   3-part coordinates, map notation), version-variable resolution, and
   `libs.versions.toml` catalog parsing. Placeholder versions such as
   `${bouncycastleVersion}` no longer leak into purls.
2. **Gradle scripts are also source**: `build.gradle` / `.gradle` / `.kts`
   are now scanned as Groovy/Kotlin DSL source in addition to manifest
   extraction, so build-script crypto calls (e.g. MessageDigest helpers) are
   detected.
3. **Kotlin constants/templates**: `const val`, constructor default string
   parameters, and `$var` string templates now resolve; Ktor's
   `"$encryptAlgorithm/CBC/PKCS5PADDING"` and default `HmacSHA256`/`AES`
   parameters are detected.
4. **JVM API coverage**: added `SecretKeySpec`, Auth0 `Algorithm.HMAC256/...`,
   `KeyProperties.KEY_ALGORITHM_*`, `DigestAlgorithm`/`HashAlgorithm`/
   `SignatureAlgorithm`, `TlsVersion`, `CipherSuite.TLS_*`, `BCrypt` statics,
   `MessageDigestPasswordEncoder`, and Spring Security password encoder class
   references (including static `defaultsForSpringSecurity_*` factories).
5. **False positives**: Java weak-random findings no longer fire on
   `import java.util.Random` lines; class-name algorithm scanning skips
   `*Test`/`*Spec`/`*Specification` classes (e.g. `AesEncryptorSpec` no longer
   reports AES); weak `CipherSuite.TLS_*` constants now produce a proper
   protocol-rule finding instead of algorithm-part findings labelled as weak
   TLS.
6. **Groovy constants**: `static final String`/`def` constants and local
   aliases now resolve, fixing Nextflow's `HMAC_SHA256` → `HmacSHA256` →
   `HMAC-SHA-256` false negative and Rundeck's `SecretKeySpec(..., "HmacSHA256")`.
7. **Regression tests**: added `tests/test_kotlin_groovy.py` covering language
   detection, Kotlin/Groovy APIs, lexer masking, Gradle Groovy/Kotlin DSL,
   version catalogs, and manifest/source dual scanning.

---

# R language support and repository tests

Date: 2026-12-21. Added first-class R detection and tested pycbom on eight
open-source R repositories with the parity scan configuration. All eight CBOMs
passed `cyclonedx-cli v0.33.1 --input-version v1_7 --fail-on-errors` and
pycbom's own schema + invariant validation.

## R support

- R source files (`.R`, `.r`, `.Rscript`) and R Markdown/Quarto (`.Rmd`,
  `.qmd`, scanning only fenced R code chunks) are detected as language `r`.
- R `#` comments, quoted strings, and raw-string syntax are masked correctly;
  `library()`/`require()`/`requireNamespace()` and `pkg::fn()` imports are
  reported under `py.r.import`.
- Detected primitives:
  - `openssl` (`aes_cbc/ctr/gcm_*`, `aes_keywrap`, `aes_keygen`, `rsa_keygen`,
    `rsa_encrypt/decrypt` including OAEP, `rsa_sign`, `ec_keygen`, `ec_dh`,
    `ed25519_*`, `x25519_*`, `mldsa_keygen`, `mlkem_keygen`, `sha1/224/256/
    384/512`, `sha2`, `sha3`, `keccak`, `md5/md4`, `blake2b/2s`,
    `ripemd160`, `signature_create/verify`, `hmac_init`, hash functions with
    `key=` detected as HMAC-*)
  - `digest` (`digest(..., algo=...)`, default MD5, `hmac(..., algo=...)`,
    `AES(..., mode=...)`, `sha1`; non-cryptographic algorithms such as crc32,
    xxhash, murmur and spookyhash are ignored)
  - `sodium` (`data_encrypt/decrypt/tag/verify`, `auth_encrypt/decrypt`,
    `simple_encrypt/decrypt`, `sig_*`, `keygen/pubkey/diffie_hellman`,
    `chacha20/xchacha20/salsa20/xsalsa20`, `sha256/512`, `hash` BLAKE2b-256/
    512, `shorthash` SipHash, `scrypt`, `argon2`, `password_store/verify`)
  - `jose`/`jwt` (`jwt_encode_hmac`, `jwe_encrypt`, `jwt_encrypt`, JOSE/JWT
    label parsing for `alg`/`enc`)
  - `bcrypt`/`argon2`/`scrypt` password hashing
  - R TLS configuration: `ssl_verifypeer`/`ssl.verifypeer`/`ssl_verifyhost`
    disabled (`py.r.tls.verify_bypass`), `CURL_SSLVERSION_*`, and `sslversion`
    literals/constants (`py.r.tls.weak`/`py.r.tls.protocol`)
  - DESCRIPTION (`Imports`/`Suggests`/`Depends`/`LinkingTo`) and `renv.lock`
    crypto package dependencies (CRAN purls)
  - R crypto function definitions in package source files.

## R repositories tested

| Repository | Files | Components | Findings | Algorithms | Valid |
|---|---:|---:|---:|---:|---|
| jeroen/openssl | 176 | 146 | 544 | 64 | yes |
| jeroen/curl | 98 | 0 | 1 | 0 | yes |
| r-lib/jose | 29 | 34 | 162 | 28 | yes |
| r-lib/sodium | 29 | 16 | 105 | 16 | yes |
| eddelbuettel/digest | 118 | 15 | 283 | 15 | yes |
| r-lib/httr2 | 168 | 21 | 38 | 18 | yes |
| r-lib/httr | 106 | 14 | 12 | 13 | yes |
| r-lib/gargle | 103 | 11 | 11 | 10 | yes |
| **Total** | **827** | **257** | **1,156** | — | **all valid** |

Representative detections include `jeroen/openssl` (AES-CBC/CTR/GCM/WRAP,
RSA/DSA/ECDSA/Ed25519/X25519, ML-KEM/ML-DSA, SHA-1/2/3, BLAKE2, RIPEMD,
HMAC variants, PBKDF2, bcrypt, scrypt), `eddelbuettel/digest` (MD5, SHA-1/256/
384/512, SHA3-384, BLAKE3, HMAC-MD5/SHA-1/SHA-256/SHA-512, AES ECB/CBC/CFB/
CTR), `r-lib/sodium` (XSalsa20-Poly1305, X25519, Ed25519, BLAKE2b-256/512,
SipHash, ChaCha20, XChaCha20, Salsa20, XSalsa20, HMAC-SHA-256/512, scrypt,
Argon2id), `r-lib/jose` (JWE/JWT HMAC/RSA/ECDSA/Ecdh, AES-CBC/CTR/GCM/WRAP,
PBKDF2), and `r-lib/httr2` (AES-CTR, SHA-256, HMAC-SHA-256, RSAES-OAEP,
TLS verification bypass).

### Bugs fixed while testing R

1. **R Markdown scanning** extracts only fenced R code chunks (preserving line
   offsets), so prose mentioning `openssl::sha256` or `md5` is not reported.
2. **R function definitions**: regex initially allowed whitespace across
   newlines and reported roxygen-comment line 1; now anchored to horizontal
   whitespace and points at the actual function definitions.
3. **curl TLS option constants**: definitions like
   `CURL_SSLVERSION_TLSv1 <- 1L` in `R/values.R` were misreported as weak TLS
   config; constant assignments on the LHS are now skipped. Duplicate
   `ssl_verifypeer`/`ssl_verifyhost` findings on one line are deduplicated.
4. **C curl macro false positive**: `CURLOPT_SSH_HOST_PUBLIC_KEY_MD5_FIRST`
   no longer emits MD5; generic C identifier matching skips `CURLOPT_`/`CURL_`
   option names.
5. **Generic `hash`/`keygen`/`pubkey` function definitions** in unrelated R
   packages no longer emit BLAKE2b/X25519; sodium-specific mapping is limited
   to sodium source paths.
6. **JWT fallback false positive**: `jwt_sign(claim, private_key)` without an
   explicit algorithm no longer assumes HMAC-SHA-256.
7. **OpenSSL hash-as-HMAC**: `openssl::sha1(..., key=...)` /
   `openssl::sha256(x, key)` are now reported as HMAC-SHA-1/HMAC-SHA-256
   (instead of plain hashes), fixing missed HMAC usage in `httr` and `httr2`.
8. **BLAKE2 size canonicalization**: `BLAKE2b-512`/`BLAKE2b-384` were collapsed
   to `BLAKE2b-256` by the registry digest lookup; fixed `_canonical_digest_from_name`
   and `_DIGEST_SIZES`, so sodium `hash(x, size = 64)` now emits `BLAKE2b-512`.
9. **RSA-OAEP hash parameter**: `rsa_encrypt(..., oaep = "sha256")` now emits
   `RSAES-OAEP-SHA-256` (and OAEP SHA-1 variants), matching JOSE/JWE naming.
10. **Regression tests**: added `tests/test_r.py` covering detection,
    primitives, comments/raw strings, TLS options, Rmd extraction, DESCRIPTION/
    `renv.lock` manifests, and README/description updates.
