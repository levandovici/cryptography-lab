"""Hybrid classical plus post-quantum key-derivation demonstration."""

from __future__ import annotations

from cryptography_lab.common.byte_utils import u64_big_endian
from cryptography_lab.hashing.sha256 import sha256


def derive_hybrid_shared_key(
    classical_diffie_hellman_secret: int,
    post_quantum_secret: bytes,
    application_context: str,
) -> bytes:
    """Combine independent classical and post-quantum secrets.

    The domain and length prefixes make the encoding unambiguous and bind the
    output to a protocol context. Real protocols should use standardized HKDF
    and an authenticated transcript rather than this minimal teaching KDF.
    """
    if len(post_quantum_secret) != 16:
        raise ValueError("the toy post-quantum secret must contain exactly 16 bytes")

    domain = b"crypto-education-hybrid-v1"
    context = application_context.encode("utf-8")
    kdf_input = (
        u64_big_endian(len(domain)) + domain +
        u64_big_endian(classical_diffie_hellman_secret) +
        u64_big_endian(len(post_quantum_secret)) + post_quantum_secret +
        u64_big_endian(len(context)) + context
    )
    return sha256(kdf_input)
