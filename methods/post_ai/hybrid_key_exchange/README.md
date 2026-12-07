# Hybrid key exchange concept

## Idea

During migration to post-quantum cryptography, systems can combine two
independent key-establishment secrets:

1. a classical secret, such as elliptic-curve Diffie-Hellman; and
2. a post-quantum secret, such as a standardized KEM secret.

A key-derivation function then produces the final shared key. The design goal
is that an attacker must break both mechanisms, not merely the weaker-looking
one.

## Why hybrid is useful

Classical algorithms are well understood but vulnerable to large quantum
computers. Newer post-quantum algorithms resist known quantum techniques but
have less deployment history. Hybrid deployment can reduce migration risk while
standards and implementations mature.

## Implementation boundary

This folder uses a finite-field toy Diffie-Hellman integer and the repository's
toy lattice KEM secret. It hashes a length-prefixed domain-separated encoding
with SHA-256. Real protocols should use standardized KDFs such as HKDF,
authenticated handshakes, transcript binding, and reviewed implementations.

## Classroom questions

1. Why is concatenating secrets not enough by itself?
2. Why bind derived keys to protocol context?
3. Why does key exchange still need authentication?
4. What is a downgrade attack?
