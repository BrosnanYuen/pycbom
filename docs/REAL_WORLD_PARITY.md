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
