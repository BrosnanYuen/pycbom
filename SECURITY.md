# Security policy

`pycbom` never executes scanned code, never decrypts private keys, and never emits
private key or secret values into findings or CBOM output. If you find a path that
leaks secret material into output, treats a secret value as a symbol/context, or
crashes on untrusted input, report it privately to the maintainers before opening a
public issue.

Scanned inputs are untrusted data: keep file-size/timeout limits at their defaults
for adversarial corpora, and review generated CBOMs before sharing them.
