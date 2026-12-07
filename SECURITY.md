# Security policy

## Educational-use-only warning

This repository is a teaching laboratory. It is not a cryptographic library and
must not protect real secrets, production traffic, passwords, financial data,
or user data.

Several implementations intentionally use small parameters so students can see
the underlying mathematics. Even the implementations of real algorithms are
written for clarity rather than constant-time execution, side-channel resistance,
or interoperability hardening.

For real applications use reviewed, maintained libraries and standards, such as
implementations of AES-GCM, ChaCha20-Poly1305, HKDF, X25519, ML-KEM, ML-DSA,
and hash-based signature standards supplied by reputable cryptographic libraries.

## Reporting an educational inaccuracy

If a comment, proof sketch, example, or implementation is misleading, please
open an issue describing the inaccuracy and the expected correction.

## Reporting a safety concern

Because this project is not intended for production use, implementation flaws
are primarily educational problems rather than product vulnerabilities. If a
flaw could affect people who copy the code despite the warnings, report it
privately to the repository owner before publishing exploitation details.
