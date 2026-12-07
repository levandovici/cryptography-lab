"""Readable educational AES-128 block-cipher implementation.

The implementation follows FIPS-197 structure and operates on exactly one
16-byte block. It is not constant-time and does not provide a mode of operation.
"""

from __future__ import annotations

Aes128Key = bytes
Aes128Block = bytes


def _gf_multiply(left: int, right: int) -> int:
    """Multiply two bytes in the AES finite field GF(2^8)."""
    result = 0
    while right:
        if right & 1:
            result ^= left
        high_bit = left & 0x80
        left = (left << 1) & 0xFF
        if high_bit:
            left ^= 0x1B
        right >>= 1
    return result


def _gf_power(value: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf_multiply(result, value)
        value = _gf_multiply(value, value)
        exponent >>= 1
    return result


def _rotate_left_byte(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (8 - bits))) & 0xFF


def _build_sboxes() -> tuple[list[int], list[int]]:
    """Build the AES S-box mathematically instead of hiding it in a table.

    AES first replaces zero with zero and otherwise takes the multiplicative
    inverse in GF(2^8). It then applies a fixed affine bit transformation.
    """
    sbox: list[int] = []
    for value in range(256):
        inverse = 0 if value == 0 else _gf_power(value, 254)
        substituted = inverse
        for bits in (1, 2, 3, 4):
            substituted ^= _rotate_left_byte(inverse, bits)
        substituted ^= 0x63
        sbox.append(substituted)

    inverse_sbox = [0] * 256
    for value, substituted in enumerate(sbox):
        inverse_sbox[substituted] = value
    return sbox, inverse_sbox


_SBOX, _INVERSE_SBOX = _build_sboxes()
_ROUND_CONSTANTS = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _require_block(data: bytes, name: str) -> None:
    if len(data) != 16:
        raise ValueError(f"{name} must contain exactly 16 bytes")


def aes128_expand_key(key: Aes128Key) -> bytes:
    """Expand a 128-bit key into eleven 128-bit round keys."""
    _require_block(key, "AES-128 key")
    expanded = bytearray(key)
    bytes_generated = 16
    round_constant_index = 0

    while bytes_generated < 176:
        temporary = list(expanded[bytes_generated - 4:bytes_generated])
        if bytes_generated % 16 == 0:
            # RotWord, SubWord, and the round constant break simple symmetry
            # between the generated round keys.
            temporary = temporary[1:] + temporary[:1]
            temporary = [_SBOX[value] for value in temporary]
            temporary[0] ^= _ROUND_CONSTANTS[round_constant_index]
            round_constant_index += 1

        for value in temporary:
            expanded.append(expanded[bytes_generated - 16] ^ value)
            bytes_generated += 1
    return bytes(expanded)


def _add_round_key(state: bytearray, round_keys: bytes, round_number: int) -> None:
    offset = round_number * 16
    for index in range(16):
        state[index] ^= round_keys[offset + index]


def _substitute_bytes(state: bytearray) -> None:
    for index, value in enumerate(state):
        state[index] = _SBOX[value]


def _inverse_substitute_bytes(state: bytearray) -> None:
    for index, value in enumerate(state):
        state[index] = _INVERSE_SBOX[value]


def _shift_rows(state: bytearray) -> None:
    copy = state[:]
    for row in range(1, 4):
        for column in range(4):
            state[row + 4 * column] = copy[row + 4 * ((column + row) % 4)]


def _inverse_shift_rows(state: bytearray) -> None:
    copy = state[:]
    for row in range(1, 4):
        for column in range(4):
            state[row + 4 * column] = copy[row + 4 * ((column + 4 - row) % 4)]


def _mix_columns(state: bytearray) -> None:
    for column in range(4):
        base = 4 * column
        a0, a1, a2, a3 = state[base:base + 4]
        state[base] = _gf_multiply(a0, 2) ^ _gf_multiply(a1, 3) ^ a2 ^ a3
        state[base + 1] = a0 ^ _gf_multiply(a1, 2) ^ _gf_multiply(a2, 3) ^ a3
        state[base + 2] = a0 ^ a1 ^ _gf_multiply(a2, 2) ^ _gf_multiply(a3, 3)
        state[base + 3] = _gf_multiply(a0, 3) ^ a1 ^ a2 ^ _gf_multiply(a3, 2)


def _inverse_mix_columns(state: bytearray) -> None:
    for column in range(4):
        base = 4 * column
        a0, a1, a2, a3 = state[base:base + 4]
        state[base] = _gf_multiply(a0, 14) ^ _gf_multiply(a1, 11) ^ _gf_multiply(a2, 13) ^ _gf_multiply(a3, 9)
        state[base + 1] = _gf_multiply(a0, 9) ^ _gf_multiply(a1, 14) ^ _gf_multiply(a2, 11) ^ _gf_multiply(a3, 13)
        state[base + 2] = _gf_multiply(a0, 13) ^ _gf_multiply(a1, 9) ^ _gf_multiply(a2, 14) ^ _gf_multiply(a3, 11)
        state[base + 3] = _gf_multiply(a0, 11) ^ _gf_multiply(a1, 13) ^ _gf_multiply(a2, 9) ^ _gf_multiply(a3, 14)


def aes128_encrypt_block(plaintext: Aes128Block, key: Aes128Key) -> Aes128Block:
    """Encrypt exactly one 16-byte block with AES-128."""
    _require_block(plaintext, "AES plaintext block")
    round_keys = aes128_expand_key(key)
    state = bytearray(plaintext)

    _add_round_key(state, round_keys, 0)
    for round_number in range(1, 10):
        _substitute_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys, round_number)

    # The final AES round intentionally omits MixColumns.
    _substitute_bytes(state)
    _shift_rows(state)
    _add_round_key(state, round_keys, 10)
    return bytes(state)


def aes128_decrypt_block(ciphertext: Aes128Block, key: Aes128Key) -> Aes128Block:
    """Decrypt exactly one 16-byte block with AES-128."""
    _require_block(ciphertext, "AES ciphertext block")
    round_keys = aes128_expand_key(key)
    state = bytearray(ciphertext)

    _add_round_key(state, round_keys, 10)
    for round_number in range(9, 0, -1):
        _inverse_shift_rows(state)
        _inverse_substitute_bytes(state)
        _add_round_key(state, round_keys, round_number)
        _inverse_mix_columns(state)

    _inverse_shift_rows(state)
    _inverse_substitute_bytes(state)
    _add_round_key(state, round_keys, 0)
    return bytes(state)
