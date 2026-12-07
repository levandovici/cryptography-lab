# Post-quantum cryptography notes

## The quantum problem

A sufficiently large, fault-tolerant quantum computer running Shor's algorithm
would efficiently solve integer factorization and discrete logarithms in the
groups used by RSA, classical Diffie-Hellman, DSA, and elliptic-curve systems.

Symmetric cryptography is affected differently. Grover's algorithm gives a
quadratic speedup for brute-force search, so larger keys reduce the margin
concern. This is why AES-256 is often discussed in long-term systems.

## Important post-quantum families

1. **Lattice-based cryptography** relies on hard problems involving noisy
   linear equations or short vectors in lattices.
2. **Hash-based signatures** rely primarily on the security of hash functions.
3. **Code-based cryptography** relies on decoding random-looking linear codes.
4. **Multivariate cryptography** relies on solving systems of nonlinear
   equations, although many proposals have difficult security histories.
5. **Isogeny-based cryptography** used maps between elliptic curves; several
   prominent constructions were broken, showing why public scrutiny matters.

## What this repository implements

- `toy_module_lwe_kem` demonstrates the shape of lattice key encapsulation:
  a public noisy linear relation, ephemeral randomness, and reconciliation of
  a shared bit string. It is not ML-KEM and is not secure for real use.
- `lamport_signatures` is a real one-time hash-based signature concept, but
  this implementation is still educational because key generation, storage,
  memory clearing, and side channels are not production-grade.

## Real-world migration terms

- **ML-KEM** is the standardized key-establishment mechanism derived from
  CRYSTALS-Kyber.
- **ML-DSA** is the standardized signature scheme derived from CRYSTALS-Dilithium.
- **SLH-DSA** is the standardized stateless hash-based signature scheme.
- **Hybrid key establishment** combines a classical secret and a post-quantum
  secret so an attacker must break both during migration.

Always consult current standards because parameter sets, names, and deployment
recommendations evolve.
