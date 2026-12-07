# Caesar cipher

## Idea

The Caesar cipher is a substitution cipher. A fixed shift moves every plaintext
letter forward through the alphabet. For example, with shift 3:

```text
A -> D
B -> E
Z -> C
```

Decryption shifts every letter backward by the same amount.

## Mathematical view

For a letter position `x` in `{0, ..., 25}` and shift `k`:

```text
encryption: E(x) = (x + k) mod 26
decryption: D(x) = (x - k) mod 26
```

Modular arithmetic makes the alphabet wrap around after `Z`.

## Why it fails

There are only 25 useful shifts. An attacker can try every shift and choose the
output that looks most like a natural language. This repository demonstrates
that attack with a simple English frequency score.

## Classroom questions

1. Why is hiding the algorithm not enough?
2. Why does a small key space make brute force practical?
3. What assumptions does frequency analysis make about the plaintext language?

## Security status

Completely insecure for real confidentiality. Use only as an introduction to
substitution, modular arithmetic, and brute-force attack thinking.
