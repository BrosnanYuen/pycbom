# pycbom

**Pure-Python cryptographic asset scanner and CycloneDX 1.7 CBOM generator.**

`pycbom` is a library-first static scanner that inventories cryptographic assets in
source code and cryptographic files and emits a valid CycloneDX 1.7 Cryptography
Bill of Materials (CBOM). Its detection scope is designed as the union of the
capabilities of cdxgen, cryptoscan, cbom-generator, CBOMkit and CBOMkit-theia,
implemented from scratch in Python.

- **Zero required third-party dependencies** — the core runs on the Python
  standard library only (`requires-python >= 3.11`). Optional extras add JSON
  Schema validation (`[validate]`), faster crypto math (`[crypto]`), or AST
  parsing (`[ast]`).
- **No external binaries, no network, no code execution.** All runtime
  dependencies (if extras are installed) are Python packages from PyPI.
- **Library API + CLI + SARIF + CBOM 1.7** with schema validation and internal
  invariants.
- **Secret-safe:** private key material and secrets are detected but never
  copied into results or CBOM `value` fields.

## Quick start

```bash
# From this repository (no install required)
PYTHONPATH=src python3 -m pycbom scan /path/to/repo -o cbom.json --validate

# Or install editable / wheel
uv venv .venv && uv pip install -e .   # or: pip install .
pycbom scan /path/to/repo -o cbom.json
pycbom validate cbom.json
```

```python
import pycbom

result = pycbom.Scanner(pycbom.ScanConfig(min_confidence="medium")).scan_path("/repo")
for finding in result.findings:
    print(finding.rule_id, finding.severity, finding.location.path, finding.location.line)

bom = result.to_cbom()            # CycloneDX 1.7 dict
# or one-shot:
bom = pycbom.scan_to_cbom("/repo")
report = pycbom.validate_cbom(bom)
assert report.ok
```

`ScanConfig` defaults are offline, deterministic-friendly and redaction-safe.
Use `deterministic=True` plus `now=...` for byte-reproducible output.

## Supported inputs

| Area | Coverage |
|---|---|
| **Source languages** | JavaScript, TypeScript, Python, Java, Kotlin, Groovy, R, C#, Go, Rust, C, C++, PHP, Shell; best-effort Swift, Ruby, Scala, Tcl (cdxgen/parity) |
| **Certificates** | X.509 PEM/DER (`CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE`), chains/bundles, PKCS#7/CMS, PKCS#12/PFX container sniffing, JKS/JCEKS, JWK/JWKS, CSR, OpenSSH public keys/certs, OpenPGP armored & binary keys, DER private-key forms |
| **Keys** | PEM/DER PKCS#1, PKCS#8, SEC1, ENCRYPTED-PKCS8, OpenSSH, SPKI/public keys, PKCS#12/JKS entries, JWK, OpenPGP (algorithm, size, curve, encryption state; **never values**) |
| **Config / infra** | nginx, Apache, OpenSSL `openssl.cnf`, `java.security`, OpenSSH `sshd_config`/`ssh_config`, strongSwan `ipsec.conf`, HAProxy, OpenVPN, WireGuard, PostgreSQL/MySQL/Redis/MongoDB/Elasticsearch, Kubernetes/cert-manager/Envoy/Istio YAML, Terraform HCL, client transport `.properties`/`.env`/YAML |
| **Secrets & KMS** | private-key headers, hardcoded secrets/JWT secrets, JWT tokens, base64 key blobs, AWS/Azure/GCP KMS and Vault references (values redacted) |
| **Dependencies** | package.json, requirements.txt, pyproject.toml, Pipfile, go.mod, pom.xml, Cargo.toml, composer.json, Gemfile, *.csproj, packages.config; crypto-library components with PQC readiness facts for PyCA cryptography / Bouncy Castle / Go |
| **Provenance** | Sigstore bundles (`*.sigstore.json`) — signing certificate and signature algorithm |
| **Host/rootfs** (`include_host=True`) | dpkg/apk/pacman/rpm SQLite installed crypto packages, `/proc/crypto` kernel algorithms, `/proc/net/tcp[6]` listening TLS ports, systemd crypto service units |

## CycloneDX 1.7 CBOM output

The emitter implements the 1.7 data model directly (`pycbom.cbom.builder`), independent
of third-party model libraries. It emits:

- `type: "cryptographic-asset"` components for algorithms, certificates, protocols and
  related crypto material; `type: "library"` for crypto dependencies;
- `algorithmProperties` (`primitive`, `algorithmFamily`, `parameterSetIdentifier`,
  `ellipticCurve`, `mode`, `padding`, `cryptoFunctions`, `classicalSecurityLevel`,
  `nistQuantumSecurityLevel`), with registry-enum validation;
- `certificateProperties` (`serialNumber`, subject/issuer, validity, `fingerprint`
  SHA-256 of TBS, `certificateFileExtension`, `certificateExtensions`,
  `relatedCryptographicAssets`, parse issues as properties);
- `protocolProperties` with cipher suites and related algorithms;
- `relatedCryptoMaterialProperties` without private/secret values;
- `evidence.occurrences` with `location`, `line`, `offset`, `symbol`,
  `additionalContext` (no unsupported `column` field);
- `dependencies[].dependsOn` / `provides` edges: certificate → signature algorithm +
  public key; certificate → issuer (AKI/SKI/DN); key → algorithm; library → algorithms;
- PQC/CNSA compatibility properties (`cdx:crypto:pqc:class`, `disallowedAfter`,
  `replacement`, `cdx:crypto:cnsa:status`, …) and `pycbom:*` provenance properties;
- `metadata.tools.components`, subject component, `lifecycles`.

Use `pycbom validate cbom.json` (or `result.to_cbom(validate=True)`) to run the
official CycloneDX 1.7 JSON Schema validation (requires `[validate]`, i.e.
`jsonschema`) plus internal invariants (reference resolution, unique algorithm
identities, no deprecated 1.7 fields, no secret values).

## Public API

| Item | Purpose |
|---|---|
| `pycbom.Scanner(config=None)` | `scan_path`, `scan_paths`, `scan_files`, `scan_text`, `scan_bytes`, `scan_iter`, `scan_git` (optional `[git]`) |
| `pycbom.ScanConfig` | languages, include/exclude, scope flags, thresholds, determinism, ignores |
| `pycbom.scan_to_cbom(target, **cfg)` / `scan_to_json` / `scan_async` | one-shot helpers |
| `pycbom.ScanResult` | `.findings`, `.assets`, `.dependencies`, `.diagnostics`, `.stats`, `.summary()`, `.filter()`, `.to_cbom()`, `.to_json()`, `.to_sarif()`, `.diff()` |
| `pycbom.validate_cbom(bom, schema=True, invariants=True)` | returns `ValidationReport(ok, issues, schema_checked)` |
| `pycbom.audit(bom_or_result, policy="nist-ir-8547")` | PQC/security audit rules (`CBS-*`, `PQC-*`) |
| `pycbom.compliance.check(bom_or_result, policy="quantum_safe")` | CBOMkit-compatible policy evaluation |
| `pycbom.enrich_cbom(bom, target)` / `diff_cboms(a, b)` | CBOM enrichment and diff |
| `pycbom.list_rules()`, `search_rules()`, `load_rule_pack()` | introspection & extensible rule metadata |

### CLI

```
pycbom scan PATH... [-o cbom.json] [--format cbom|json|sarif|text]
        [--include-skipped] [--languages L1,L2] [--exclude GLOB]... [--include GLOB]...
        [--no-config-files] [--no-certificates] [--no-secrets] [--no-dependencies]
        [--include-lockfiles] [--min-confidence ...] [--min-severity ...]
        [--fail-on ...] [--baseline FILE] [--update-baseline FILE] [--config FILE]
        [--deterministic] [--now ISO8601] [--validate]
pycbom gate PATH... [--fail-on high] ...
pycbom validate cbom.json [--no-schema] [--json]
pycbom audit cbom.json [--policy nist-ir-8547|cnsa-2.0] [--report text|json|markdown]
pycbom compliance cbom.json [--policy quantum_safe]
pycbom rules list|search|coverage
pycbom diff a.json b.json
pycbom enrich --bom in.json PATH -o out.json
pycbom version
```

Exit codes: `0` ok; `1` threshold reached (with `--fail-on`/`gate`); `2` usage/config;
`3` output validation failure; `4` internal error.

## Parity status

`tests/parity/manifest.yaml` maps reference capabilities to pycbom rules/APIs and is
checked by `tests/test_parity.py` and `tools/check_parity_manifest.py`.

- **cryptoscan:** all 94 detection patterns mapped (94/94), plus behavioural rules
  for evidence/decoy handling, trust checks, secrets, KMS references, manifests.
- **cdxgen:** JS/TS (Node crypto, WebCrypto, JOSE/JWT, libs, TLS options), the 600-case
  PQ constant-propagation fixture grid, Java/Python/C/C++/C#/Go/Rust/PHP/Shell
  source detectors, certificate/key machinery, config/infra readers, PQC/CNSA facts,
  Sigstore bundles.
- **CBOMkit / sonar-cryptography:** JCA/JSSE/BouncyCastle/JWT, pyca/pycryptodome,
  Go std/x-crypto, .NET crypto/TLS, OpenSSL, and the `quantum_safe` compliance policy.
- **CBOMkit-theia:** certificate/key parse & graph building, secrets, openssl config,
  `java.security` records, BOM enrichment.
- **cbom-generator:** cert chains, key formats, OpenPGP, PQC classification facts,
  protocol parsing, relationships.

Partially implemented / deferred items are marked `partial` or `deferred` in the
manifest (e.g. host/rootfs package & service collectors, OCI image scanning, full
gitleaks rule set, cbomkit behaviour taxonomy, full agility property set).

## Dependency & licence policy

- Runtime core: **Python standard library only.** Optional extras: `[validate]`
  (`jsonschema`), `[crypto]` (`cryptography`), `[ast]` (`tree-sitter`), `[cdx]`
  (`cyclonedx-python-lib`), `[yaml]`, `[hcl]`, `[git]` (`dulwich`). All are Python
  packages installed from PyPI; no external tools are invoked.
- Code: Apache-2.0. Vendored data (CycloneDX schemas/registry, cdxgen tables,
  cryptoscan trust table) and copied test fixtures are Apache-2.0 with attribution in
  `NOTICE` and `tests/fixtures/PROVENANCE.md`. No GPL code or data is included.

## Known limitations

- Static analysis only; no runtime/traced observations (an `observed_files` hook is
  reserved but not yet wired).
- Certificate signature verification is matched by AKI/SKI/DN and trust-table hashes;
  cryptographic verification is marked unverified rather than claimed.
- Encrypted keystore/private-key contents are not decrypted; encryption metadata is
  reported without secret material.
- `[ast]` (tree-sitter) parsing is a planned extension; core detection is
  lexical/structural in pure Python.
- Host/rootfs collection is file/proc-based and read-only; it does not run
  distro package managers or external scanners.

## Development

```bash
python3 -m pytest -q              # 65 tests, stdlib runtime (+ system jsonschema)
python3 tools/check_parity_manifest.py
PYTHONPATH=src python3 -m pycbom rules coverage
```
