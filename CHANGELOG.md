# Changelog

## 0.1.0 — 2026-12-17

- Initial implementation of the pycbom pure-Python CBOM scanner library.
- 11 required language detectors + Swift/Ruby/Kotlin/Scala best-effort parity.
- X.509/PEM/DER/PKCS#7/PKCS#12/JKS/JWK/SSH/OpenPGP certificate & key parsing.
- Config/infra readers, secret & KMS detection, dependency manifests, Sigstore bundles.
- Direct CycloneDX 1.7 CBOM emitter, schema/invariant validation, audit & compliance APIs.
- CLI (`scan`, `gate`, `validate`, `audit`, `compliance`, `rules`, `diff`, `enrich`).
- Parity manifest covering 94 cryptoscan patterns and the reference capability union.
