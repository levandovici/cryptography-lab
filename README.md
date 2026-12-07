# Cryptography Education Lab

A C++20 study repository for learning how cryptography evolved from classical
ciphers to modern public-key systems and post-quantum designs.

> **Important:** this project is licensed for educational study only. The code
> is intentionally readable rather than production-hardened. Do not use it to
> protect real secrets. See `LICENSE.md` and `SECURITY.md`.

## Why this repository exists

Students often memorize algorithm names without understanding the security
problem each algorithm solves. This repository organizes cryptography as a
sequence of ideas:

1. **Classical ciphers** show why secrecy of an algorithm is not enough.
2. **Symmetric cryptography** shows how one shared secret can encrypt data.
3. **Hash functions and MACs** show integrity, fingerprints, and authentication.
4. **Public-key cryptography** shows how strangers can establish secrets and
   verify identities.
5. **Post-quantum cryptography** shows why large-scale quantum computers would
   break RSA, finite-field Diffie-Hellman, and elliptic-curve cryptography.
6. **Post-AI cryptography** is treated as an engineering discipline: assume AI
   tools accelerate analysis and migration, design for cryptographic agility,
   prefer standardized algorithms, and deploy hybrid key establishment during
   transitions.

The word **post-AI** is not a recognized cryptographic standard. In this
repository it means designing systems that remain maintainable when AI-assisted
code analysis, protocol analysis, and cryptanalytic automation improve. It does
not mean inventing unreviewed algorithms that claim to be resistant to AI.

## Implemented study topics

| Family | Method folder | What students learn |
|---|---|---|
| Classical | `methods/classical/caesar_cipher` | Substitution, small key spaces, brute force |
| Classical | `methods/classical/vigenere_cipher` | Polyalphabetic substitution and key reuse |
| Symmetric | `methods/symmetric/aes128` | Substitution-permutation networks and block ciphers |
| Symmetric | `methods/symmetric/xor_stream_cipher` | Why keystream reuse is catastrophic |
| Hashing | `methods/hashing/sha256` | Compression functions, padding, avalanche effect |
| Hashing | `methods/hashing/hmac` | Message authentication using a secret key |
| Public key | `methods/public_key/diffie_hellman` | Shared secrets over a public channel |
| Public key | `methods/public_key/rsa` | Trapdoor one-way functions and textbook RSA limitations |
| Post-quantum | `methods/post_quantum/toy_module_lwe_kem` | Lattice key encapsulation ideas inspired by ML-KEM |
| Post-quantum | `methods/post_quantum/lamport_signatures` | Hash-based one-time signatures |
| Post-AI | `methods/post_ai/hybrid_key_exchange` | Combining classical and post-quantum secrets |
| Post-AI | `methods/post_ai/crypto_agility` | Algorithm inventory, negotiation, and migration |

## Repository layout

```text
methods/          One folder per cryptographic method or design concept
examples/         Small programs that demonstrate the methods
tests/            Test vectors and behavioral checks
docs/             Course notes, threat models, and migration guidance
scripts/          Repository maintenance utilities
```

## Build requirements

- CMake 3.20 or newer
- A C++20 compiler:
  - Microsoft Visual C++ 2022 or newer on Windows;
  - GCC 12 or newer; or
  - Clang 15 or newer.

There are no third-party runtime dependencies. The implementations use the C++
standard library so students can inspect every important step.

## Build and run

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Run an example:

```bash
./build/post_quantum_demo
```

On Windows with Visual Studio generators, executable files are commonly under a
configuration directory such as `build/Debug/post_quantum_demo.exe`.

## Suggested classroom path

1. Read `docs/00_course_map.md`.
2. Run `classical_demo` and break a Caesar cipher.
3. Run `symmetric_demo` and inspect the AES test vector.
4. Run `public_key_demo` and compare the problems RSA and Diffie-Hellman solve.
5. Run `post_quantum_demo` and study why lattice noise helps security.
6. Run `post_ai_demo` and discuss migration, hybrid key exchange, and agility.
7. Read `docs/30_security_boundaries.md` before copying any code.

## Security boundary

The implementations are **not constant-time**, do not use hardened memory
handling, and often rely on simplified parameters. In particular:

- `toy_module_lwe_kem` is inspired by lattice KEMs but is not ML-KEM;
- textbook RSA is shown without secure padding;
- the XOR stream cipher is intentionally insecure as a lesson;
- small Diffie-Hellman parameters are not safe; and
- examples print secrets because their purpose is demonstration.

Production systems should use a reviewed cryptographic library, current
standards, authenticated encryption, secure randomness, correct padding or
encapsulation interfaces, and side-channel-resistant implementations.

## License

This project uses the custom `Study-Only Educational License (SOEL-1.0)` in
`LICENSE.md`. It permits non-commercial study and teaching while prohibiting
production and commercial use.
