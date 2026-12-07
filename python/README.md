# Python implementation

This directory contains the pure-Python companion to the C++20 implementation.
It uses only the Python standard library and mirrors the same educational method
families:

- classical substitution ciphers;
- AES-128 and the intentionally insecure XOR stream demonstration;
- SHA-256 and HMAC-SHA-256;
- Diffie-Hellman and textbook RSA;
- a toy module-LWE key encapsulation demonstration;
- Lamport one-time hash-based signatures; and
- hybrid key derivation plus crypto-agility concepts.

## Security boundary

The Python code is not constant-time, does not use hardened memory handling, and
uses simplified parameters in several places. It is for study only and must not
protect real secrets.

## Run tests without installation

From the repository root:

```bash
PYTHONPATH=python python -m unittest discover -s python/tests -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = "python"
python -m unittest discover -s python/tests -v
```

## Optional editable installation

```bash
python -m pip install -e python
python -m unittest discover -s python/tests -v
```

## Run examples

After installation or with `PYTHONPATH` configured:

```bash
python python/examples/classical_demo.py
python python/examples/symmetric_demo.py
python python/examples/public_key_demo.py
python python/examples/post_quantum_demo.py
python python/examples/post_ai_demo.py
```

## Why duplicate implementations instead of bindings?

Bindings would make Python depend on the C++ build and would hide implementation
details behind a foreign-function boundary. Separate readable implementations
let students compare how the same mathematical ideas are expressed in two
languages.
