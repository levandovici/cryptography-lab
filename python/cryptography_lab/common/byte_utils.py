"""Byte conversion helpers used by the Python educational examples."""

from __future__ import annotations

import os


def bytes_from_hex(hexadecimal: str) -> bytes:
    """Convert a hexadecimal test vector into bytes."""
    return bytes.fromhex(hexadecimal)


def bytes_to_hex(data: bytes) -> str:
    """Convert bytes into lowercase hexadecimal for compact printing."""
    return data.hex()


def concatenate_bytes(*parts: bytes) -> bytes:
    """Concatenate byte strings in the order supplied by the caller."""
    return b"".join(parts)


def ascii_bytes(text: str) -> bytes:
    """Convert ASCII text to bytes without performing any encryption."""
    return text.encode("ascii")


def random_bytes(length: int) -> bytes:
    """Return operating-system random bytes for classroom demonstrations.

    Production systems still need a complete key-management design. Randomness
    alone does not make a protocol safe.
    """
    return os.urandom(length)


def u64_big_endian(value: int) -> bytes:
    """Encode a nonnegative 64-bit integer in network-independent byte order."""
    if value < 0 or value >= 1 << 64:
        raise ValueError("value must fit into an unsigned 64-bit integer")
    return value.to_bytes(8, "big")
