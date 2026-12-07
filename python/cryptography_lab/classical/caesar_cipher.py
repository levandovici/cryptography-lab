"""Caesar substitution cipher and simple frequency-analysis attack."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CaesarCandidate:
    shift: int
    plaintext: str
    english_score: float


def _shift_letter(character: str, shift: int) -> str:
    if "a" <= character <= "z":
        return chr(ord("a") + (ord(character) - ord("a") + shift) % 26)
    if "A" <= character <= "Z":
        return chr(ord("A") + (ord(character) - ord("A") + shift) % 26)
    return character


def caesar_encrypt(plaintext: str, shift: int) -> str:
    """Move every ASCII letter forward through the alphabet."""
    return "".join(_shift_letter(character, shift) for character in plaintext)


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """Move every ASCII letter backward through the alphabet."""
    return caesar_encrypt(ciphertext, -shift)


def english_frequency_score(text: str) -> float:
    """Return a chi-square style score; lower means closer to English prose."""
    expected = [
        8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0,
        0.2, 0.8, 4.0, 2.4, 6.7, 7.5, 1.9, 0.1, 6.0,
        6.3, 9.1, 2.8, 1.0, 2.4, 0.2, 2.0, 0.1,
    ]
    observed = [0] * 26
    letters = 0
    for character in text.lower():
        if "a" <= character <= "z":
            observed[ord(character) - ord("a")] += 1
            letters += 1
    if letters == 0:
        return 1_000_000.0

    score = 0.0
    for index, percentage in enumerate(expected):
        expected_count = letters * percentage / 100.0
        difference = observed[index] - expected_count
        score += difference * difference / max(expected_count, 0.01)
    return score


def caesar_bruteforce_candidates(ciphertext: str) -> list[CaesarCandidate]:
    """Try every useful shift because the Caesar key space is tiny."""
    return [
        CaesarCandidate(
            shift=shift,
            plaintext=(plaintext := caesar_decrypt(ciphertext, shift)),
            english_score=english_frequency_score(plaintext),
        )
        for shift in range(1, 26)
    ]


def caesar_break(ciphertext: str) -> CaesarCandidate:
    """Choose the brute-force candidate that most closely resembles English."""
    return min(caesar_bruteforce_candidates(ciphertext), key=lambda candidate: candidate.english_score)
