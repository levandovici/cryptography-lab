# Verification guide

## Required local verification

Before committing implementation changes, run:

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

On Windows with a multi-configuration Visual Studio generator, use:

```powershell
cmake -S . -B build
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

## What the tests prove

The tests prove that selected implementations match public vectors or expected
classroom behavior:

- AES-128 matches the FIPS-197 encryption example;
- SHA-256 matches standard empty-string and `abc` vectors;
- HMAC-SHA-256 matches RFC 4231 test case 1;
- RSA matches the classic small `p=61`, `q=53`, `e=17` example;
- Diffie-Hellman participants derive the same value;
- the toy lattice KEM decapsulates deterministic examples correctly;
- Lamport verification accepts a valid signature and rejects a modified message;
- hybrid key derivation is context-separated; and
- crypto-agility negotiation rejects deprecated choices under policy.

## What the tests do not prove

Tests do not prove production security. They do not test timing behavior,
memory wiping, randomness quality, side channels, fault injection, protocol
authentication, interoperability, or resistance to a real cryptographic adversary.

## Manual example verification

Run each example and compare the printed relationships with the lesson text:

```bash
./build/classical_demo
./build/symmetric_demo
./build/public_key_demo
./build/post_quantum_demo
./build/post_ai_demo
```

On Windows, examples may be under `build/Debug` or `build/Release` and use the
`.exe` extension.

## Commit-message verification

A commit message can be checked with:

```bash
python scripts/check_commit_message.py "feat(hashing): add SHA-256 vectors"
```

The script validates the repository's format and rejects tool-attribution
trailers. It is a lightweight local aid, not a replacement for review.
