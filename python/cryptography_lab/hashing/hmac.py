"""Educational HMAC-SHA-256 implementation."""

from __future__ import annotations

from cryptography_lab.hashing.sha256 import sha256


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Authenticate a message with HMAC-SHA-256.

    HMAC uses different inner and outer pads. This structure is safer than
    naively concatenating a key and message before hashing.
    """
    block_size = 64
    normalized_key = sha256(key) if len(key) > block_size else key
    normalized_key = normalized_key.ljust(block_size, b"\x00")

    inner_pad = bytes(value ^ 0x36 for value in normalized_key)
    outer_pad = bytes(value ^ 0x5C for value in normalized_key)
    return sha256(outer_pad + sha256(inner_pad + message))


def hmac_sha256_text(key: str, message: str) -> bytes:
    """Compute HMAC-SHA-256 over UTF-8 classroom strings."""
    return hmac_sha256(key.encode("utf-8"), message.encode("utf-8"))
