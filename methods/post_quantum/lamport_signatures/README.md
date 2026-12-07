# Lamport one-time signatures

## Idea

Lamport signatures are a simple hash-based signature construction. For each of
the 256 bits of a message digest, the private key contains two random 32-byte
blocks: one for bit 0 and one for bit 1.

The public key contains the hash of every private block.

Signing reveals the private block selected by each digest bit. Verification
hashes the revealed blocks and compares them with the public key.

## Why it can be post-quantum

The security depends mainly on preimage resistance of the hash function rather
than factoring or discrete logarithms. Shor's algorithm does not directly solve
hash preimage search.

## Why the key is one-time

If a signer signs two messages whose digests differ in many positions, the two
signatures reveal a mixture of secret blocks. An attacker may recombine those
revealed blocks to sign additional messages. Stateful or stateless hash-based
signature systems solve this usability problem with more structure.

## Implementation boundary

This implementation uses deterministic key generation for reproducible lessons.
It does not protect key memory, enforce one-time use, or provide production key
management. Signature and public-key sizes are intentionally visible because
they are an important cost of the design.

## Classroom questions

1. Why does verification only require hashing?
2. Why is the private key much larger than an RSA or elliptic-curve key?
3. Why does reusing a one-time key become catastrophic?
4. How do Merkle trees reduce the many-key management problem?
