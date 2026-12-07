"""Vigenere polyalphabetic substitution cipher."""

from __future__ import annotations


def _key_shift(character: str) -> int:
    lowered = character.lower()
    if not ("a" <= lowered <= "z"):
        raise ValueError("Vigenere keys must contain only ASCII letters")
    return ord(lowered) - ord("a")


def _shift_letter(character: str, shift: int) -> str:
    if "a" <= character <= "z":
        return chr(ord("a") + (ord(character) - ord("a") + shift) % 26)
    if "A" <= character <= "Z":
        return chr(ord("A") + (ord(character) - ord("A") + shift) % 26)
    return character


def _transform(text: str, key: str, decrypt: bool) -> str:
    if not key:
        raise ValueError("Vigenere key must not be empty")

    output: list[str] = []
    key_index = 0
    for character in text:
        if not character.isascii() or not character.isalpha():
            output.append(character)
            continue
        shift = _key_shift(key[key_index % len(key)])
        if decrypt:
            shift = -shift
        output.append(_shift_letter(character, shift))
        key_index += 1
    return "".join(output)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Encrypt letters with a repeating sequence of Caesar shifts."""
    return _transform(plaintext, key, decrypt=False)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Reverse the repeating key shifts."""
    return _transform(ciphertext, key, decrypt=True)
