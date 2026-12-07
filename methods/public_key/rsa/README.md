# Textbook RSA

## Idea

RSA uses a public exponent and a private exponent. A simplified key generation
process is:

```text
choose distinct primes p and q
n = p * q
phi = (p - 1) * (q - 1)
choose public exponent e coprime with phi
compute private exponent d so e*d = 1 mod phi
```

Encryption and decryption are:

```text
ciphertext = message^e mod n
message = ciphertext^d mod n
```

The same mathematical trapdoor can also demonstrate signatures.

## Security intuition

If factoring `n` is hard, an observer cannot easily derive `p`, `q`, `phi`, or
the private exponent from the public key.

## Quantum weakness

Shor's algorithm would efficiently factor large integers on a sufficiently
capable fault-tolerant quantum computer. RSA is therefore not post-quantum.

## Why textbook RSA is unsafe

Raw RSA is deterministic and malleable. Real RSA encryption needs secure padding
such as OAEP, while real RSA signatures need hashing and padding such as PSS.
Many modern systems prefer key encapsulation and separate signature schemes.

## Implementation boundary

This implementation uses tiny integers and portable repeated-doubling modular
multiplication so students can follow it. It is not suitable for real keys or
side-channel-resistant operation.

## Classroom questions

1. Why must `e` be coprime with `phi`?
2. Why is the same message always transformed identically by textbook RSA?
3. What does malleability mean?
4. How are encryption and signatures different even when the same trapdoor is used?
