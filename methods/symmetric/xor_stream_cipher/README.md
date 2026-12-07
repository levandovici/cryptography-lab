# Insecure XOR stream cipher demonstration

## Idea

A stream cipher creates a keystream and XORs it with plaintext:

```text
ciphertext = plaintext XOR keystream
plaintext = ciphertext XOR keystream
```

XOR is reversible: applying the same keystream twice cancels it.

## The reuse failure

If two messages are encrypted with the same keystream:

```text
C1 = P1 XOR K
C2 = P2 XOR K
```

then the keystream cancels when ciphertexts are XORed:

```text
C1 XOR C2 = P1 XOR P2
```

The attacker does not immediately recover both plaintexts, but natural-language
redundancy often makes recovery possible. The important lesson is that nonce or
keystream reuse destroys confidentiality guarantees.

## Why this implementation is intentionally insecure

The demonstration uses xorshift32, which is not a cryptographically secure
pseudorandom generator. It also uses a tiny seed and no authentication. Its
only purpose is to make keystream reuse easy to see.

## Classroom questions

1. Why does XOR cancel when applied twice?
2. What is a nonce?
3. Why is encryption without authentication dangerous?
4. How does this relate to real stream ciphers such as ChaCha20?
