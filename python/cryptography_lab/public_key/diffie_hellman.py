"""Small-parameter Diffie-Hellman key-agreement demonstration."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DiffieHellmanParameters:
    prime_modulus: int
    generator: int


CLASSROOM_PARAMETERS = DiffieHellmanParameters(prime_modulus=23, generator=5)


def private_key_from_seed(seed: int, parameters: DiffieHellmanParameters = CLASSROOM_PARAMETERS) -> int:
    """Derive a deterministic classroom private key from a seed.

    Deterministic keys make lessons reproducible. Real private keys must be
    generated with secure randomness and must never be derived from a public seed.
    """
    if parameters.prime_modulus < 5:
        raise ValueError("the prime modulus is too small")
    seed &= 0xFFFFFFFFFFFFFFFF
    seed ^= seed >> 30
    seed = (seed * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    seed ^= seed >> 27
    seed = (seed * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    seed ^= seed >> 31
    return 2 + seed % (parameters.prime_modulus - 3)


def public_key_from_private(private_key: int, parameters: DiffieHellmanParameters = CLASSROOM_PARAMETERS) -> int:
    """Compute generator^private_key modulo the public prime."""
    return pow(parameters.generator, private_key, parameters.prime_modulus)


def compute_shared_secret(
    private_key: int,
    peer_public_key: int,
    parameters: DiffieHellmanParameters = CLASSROOM_PARAMETERS,
) -> int:
    """Compute the shared modular exponent both participants can derive."""
    if peer_public_key <= 1 or peer_public_key >= parameters.prime_modulus:
        raise ValueError("peer public key is outside the classroom group")
    return pow(peer_public_key, private_key, parameters.prime_modulus)
