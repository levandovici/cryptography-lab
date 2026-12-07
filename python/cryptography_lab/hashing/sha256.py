"""Readable educational SHA-256 implementation."""

from __future__ import annotations

_MASK = 0xFFFFFFFF

_ROUND_CONSTANTS = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _rotate_right(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (32 - bits))) & _MASK


def _process_block(block: bytes, state: list[int]) -> None:
    if len(block) != 64:
        raise ValueError("SHA-256 compression input must be one 64-byte block")

    schedule = [int.from_bytes(block[index:index + 4], "big") for index in range(0, 64, 4)]
    for index in range(16, 64):
        small_sigma0 = _rotate_right(schedule[index - 15], 7) ^ _rotate_right(schedule[index - 15], 18) ^ (schedule[index - 15] >> 3)
        small_sigma1 = _rotate_right(schedule[index - 2], 17) ^ _rotate_right(schedule[index - 2], 19) ^ (schedule[index - 2] >> 10)
        schedule.append((schedule[index - 16] + small_sigma0 + schedule[index - 7] + small_sigma1) & _MASK)

    a, b, c, d, e, f, g, h = state
    for round_number in range(64):
        big_sigma1 = _rotate_right(e, 6) ^ _rotate_right(e, 11) ^ _rotate_right(e, 25)
        choose = (e & f) ^ ((~e) & g)
        temporary1 = (h + big_sigma1 + choose + _ROUND_CONSTANTS[round_number] + schedule[round_number]) & _MASK
        big_sigma0 = _rotate_right(a, 2) ^ _rotate_right(a, 13) ^ _rotate_right(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temporary2 = (big_sigma0 + majority) & _MASK

        h, g, f, e, d, c, b, a = g, f, e, (d + temporary1) & _MASK, c, b, a, (temporary1 + temporary2) & _MASK

    for index, value in enumerate((a, b, c, d, e, f, g, h)):
        state[index] = (state[index] + value) & _MASK


def sha256(message: bytes) -> bytes:
    """Compute a 32-byte SHA-256 digest over a complete message."""
    state = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]

    # Merkle-Damgard padding: one set bit, zero bits, then the original bit
    # length as a 64-bit big-endian integer.
    padded = bytearray(message)
    bit_length = len(message) * 8
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded.extend(bit_length.to_bytes(8, "big"))

    for offset in range(0, len(padded), 64):
        _process_block(bytes(padded[offset:offset + 64]), state)
    return b"".join(word.to_bytes(4, "big") for word in state)


def sha256_text(text: str) -> bytes:
    """Compute SHA-256 over ASCII or UTF-8 text for classroom examples."""
    return sha256(text.encode("utf-8"))
