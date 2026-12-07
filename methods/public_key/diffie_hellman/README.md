# Diffie-Hellman key agreement

## Idea

Diffie-Hellman lets two parties create a shared secret over a public channel.
The shared secret can later feed a key-derivation function and symmetric
encryption system.

Using a public prime `p` and generator `g`:

```text
Alice chooses a and publishes A = g^a mod p
Bob chooses b and publishes B = g^b mod p

Alice computes B^a mod p = g^(ab) mod p
Bob computes   A^b mod p = g^(ab) mod p
```

Both arrive at the same value.

## Security intuition

Given `g`, `p`, and `g^a mod p`, recovering `a` is the discrete logarithm
problem. In correctly chosen large groups, this is difficult for classical
computers.

## Quantum weakness

A sufficiently large fault-tolerant quantum computer running Shor's algorithm
would solve this discrete logarithm problem efficiently. Classical finite-field
Diffie-Hellman and elliptic-curve Diffie-Hellman are therefore not post-quantum.

## Implementation boundary

The example uses tiny values so students can print everything. It does not use
safe production groups, key validation, secure randomness, authentication, or a
proper key-derivation function.

## Classroom questions

1. Why do both sides compute the same shared value?
2. What does an observer know?
3. Why is unauthenticated key exchange vulnerable to a man in the middle?
