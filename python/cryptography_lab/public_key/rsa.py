"""Textbook RSA with small integers for mathematical demonstrations."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class RsaPublicKey:
    modulus: int
    public_exponent: int


@dataclass(frozen=True)
class RsaPrivateKey:
    modulus: int
    private_exponent: int


@dataclass(frozen=True)
class RsaKeyPair:
    public_key: RsaPublicKey
    private_key: RsaPrivateKey


def is_prime_trial_division(value: int) -> bool:
    """Test primality by trial division; readable but not suitable for real keys."""
    if value < 2:
        return False
    if value % 2 == 0:
        return value == 2
    divisor = 3
    while divisor <= value // divisor:
        if value % divisor == 0:
            return False
        divisor += 2
    return True


def rsa_create_keypair(prime_p: int, prime_q: int, public_exponent: int) -> RsaKeyPair:
    """Build a textbook RSA key pair from two small distinct primes.

    Real RSA requires large random primes, strict validation, secure padding,
    constant-time implementation techniques, and protected private-key storage.
    """
    if not is_prime_trial_division(prime_p) or not is_prime_trial_division(prime_q):
        raise ValueError("RSA requires two prime numbers")
    if prime_p == prime_q:
        raise ValueError("RSA primes must be distinct")

    modulus = prime_p * prime_q
    phi = (prime_p - 1) * (prime_q - 1)
    if public_exponent <= 1 or public_exponent >= phi or math.gcd(public_exponent, phi) != 1:
        raise ValueError("public exponent must be coprime with phi")

    private_exponent = pow(public_exponent, -1, phi)
    return RsaKeyPair(
        public_key=RsaPublicKey(modulus, public_exponent),
        private_key=RsaPrivateKey(modulus, private_exponent),
    )


def _validate_message(message: int, modulus: int) -> None:
    if message < 0 or message >= modulus:
        raise ValueError("message representative must be smaller than the RSA modulus")


def rsa_encrypt(message: int, public_key: RsaPublicKey) -> int:
    """Apply the public textbook RSA exponent."""
    _validate_message(message, public_key.modulus)
    return pow(message, public_key.public_exponent, public_key.modulus)


def rsa_decrypt(ciphertext: int, private_key: RsaPrivateKey) -> int:
    """Apply the private textbook RSA exponent."""
    _validate_message(ciphertext, private_key.modulus)
    return pow(ciphertext, private_key.private_exponent, private_key.modulus)


def rsa_sign(message: int, private_key: RsaPrivateKey) -> int:
    """Produce a textbook RSA signature; real systems use hashing and padding."""
    _validate_message(message, private_key.modulus)
    return pow(message, private_key.private_exponent, private_key.modulus)


def rsa_verify(message: int, signature: int, public_key: RsaPublicKey) -> bool:
    """Verify a textbook RSA signature by applying the public exponent."""
    _validate_message(message, public_key.modulus)
    _validate_message(signature, public_key.modulus)
    return pow(signature, public_key.public_exponent, public_key.modulus) == message
