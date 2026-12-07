"""Deliberately insecure XOR stream-cipher demonstration."""

from __future__ import annotations


def _xorshift32(state: int) -> int:
    """Advance a tiny xorshift state; this is not cryptographic randomness."""
    state ^= (state << 13) & 0xFFFFFFFF
    state ^= state >> 17
    state ^= (state << 5) & 0xFFFFFFFF
    return state & 0xFFFFFFFF


def insecure_xor_stream_crypt(message: bytes, seed: int) -> bytes:
    """XOR a message with a predictable xorshift32 keystream.

    Encryption and decryption are the same operation. The function exists only
    to demonstrate why keystream reuse is catastrophic.
    """
    if seed == 0:
        raise ValueError("xorshift32 requires a nonzero seed")
    state = seed
    output = bytearray()
    for index, byte in enumerate(message):
        if index % 4 == 0:
            state = _xorshift32(state)
        keystream_byte = (state >> ((index % 4) * 8)) & 0xFF
        output.append(byte ^ keystream_byte)
    return bytes(output)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR equal-length byte strings."""
    if len(left) != len(right):
        raise ValueError("xor_bytes requires equal-length inputs")
    return bytes(a ^ b for a, b in zip(left, right))
