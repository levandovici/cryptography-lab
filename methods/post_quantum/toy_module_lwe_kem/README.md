# Toy module-LWE key encapsulation

## Important naming

This is a **toy teaching construction inspired by module-learning-with-errors
KEMs**. It is not ML-KEM, not Kyber, not interoperable, and not safe for real
use. The word `toy` is intentional.

## Core idea

Learning-with-errors cryptography uses noisy linear equations. A simplified
public key looks like:

```text
b = a*s + e
```

- `a` is public and uniformly distributed;
- `s` is a small secret;
- `e` is small random error; and
- `b` is public.

Without `e`, linear algebra could recover `s`. With carefully chosen noise,
recovering secrets becomes connected to hard lattice problems. Decryption must
still work, so the noise must remain small relative to the modulus.

## Encapsulation shape

The sender chooses a fresh small ephemeral secret `r` and new noise values:

```text
u = a*r + e1
v = b*r + e2 + encode(secret)
```

The key owner computes approximately:

```text
v - s*u
```

Because polynomial multiplication is commutative in the ring, the large `a*r*s`
components cancel. Small noise remains, and rounding recovers the encoded bits.

## Ring arithmetic

Polynomials are multiplied modulo `x^128 + 1` and modulo `q = 12289`. When a
term wraps past degree 128, its sign flips because `x^128 = -1` in the quotient
ring.

## What is missing compared with real ML-KEM

- standardized parameter sets and encoding;
- compression and serialization;
- Fujisaki-Okamoto style decapsulation checks;
- cryptographically secure randomness;
- constant-time implementation;
- side-channel protection;
- interoperability tests; and
- expert-reviewed security analysis.

## Classroom questions

1. Why does noise help security but hurt correctness?
2. Why must ephemeral randomness be fresh?
3. Why is polynomial multiplication commutativity important here?
4. What attacks appear when implementation timing depends on secrets?
