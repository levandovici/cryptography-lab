"""Toy module-learning-with-errors key encapsulation demonstration.

This is not ML-KEM, not Kyber, not interoperable, and not safe for real use.
It preserves only the algebraic shape of noisy lattice key establishment.
"""

from __future__ import annotations

from dataclasses import dataclass

TOY_POLYNOMIAL_DEGREE = 128
TOY_MODULUS = 12289

Polynomial = list[int]


@dataclass(frozen=True)
class ToyKemPublicKey:
    uniform_polynomial: Polynomial
    noisy_public_polynomial: Polynomial


@dataclass(frozen=True)
class ToyKemSecretKey:
    small_secret_polynomial: Polynomial


@dataclass(frozen=True)
class ToyKemKeyPair:
    public_key: ToyKemPublicKey
    secret_key: ToyKemSecretKey


@dataclass(frozen=True)
class ToyKemCiphertext:
    u: Polynomial
    v: Polynomial


@dataclass(frozen=True)
class ToyKemEncapsulation:
    ciphertext: ToyKemCiphertext
    shared_secret: bytes


class DeterministicToyRng:
    """Small deterministic generator used only for reproducible lessons."""

    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return value ^ (value >> 31)

    def below(self, upper_bound: int) -> int:
        # Modulo bias is ignored in this toy but must be considered in real
        # cryptographic randomness generation.
        return self.next() % upper_bound


def _add(left: Polynomial, right: Polynomial) -> Polynomial:
    return [(a + b) % TOY_MODULUS for a, b in zip(left, right)]


def _subtract(left: Polynomial, right: Polynomial) -> Polynomial:
    return [(a - b) % TOY_MODULUS for a, b in zip(left, right)]


def _multiply(left: Polynomial, right: Polynomial) -> Polynomial:
    """Multiply modulo x^128 + 1 and q; wrapped terms change sign."""
    result = [0] * TOY_POLYNOMIAL_DEGREE
    for left_index, left_value in enumerate(left):
        for right_index, right_value in enumerate(right):
            exponent = left_index + right_index
            target = exponent % TOY_POLYNOMIAL_DEGREE
            product = left_value * right_value
            if exponent >= TOY_POLYNOMIAL_DEGREE:
                product = -product
            result[target] = (result[target] + product) % TOY_MODULUS
    return result


def _uniform_polynomial(rng: DeterministicToyRng) -> Polynomial:
    return [rng.below(TOY_MODULUS) for _ in range(TOY_POLYNOMIAL_DEGREE)]


def _small_noise_polynomial(rng: DeterministicToyRng) -> Polynomial:
    return [rng.below(3) - 1 for _ in range(TOY_POLYNOMIAL_DEGREE)]


def _random_shared_secret(rng: DeterministicToyRng) -> bytes:
    return bytes(rng.below(256) for _ in range(16))


def _encode_secret(secret: bytes) -> Polynomial:
    if len(secret) != 16:
        raise ValueError("toy shared secrets must contain exactly 16 bytes")
    half_modulus = (TOY_MODULUS + 1) // 2
    encoded = []
    for bit_index in range(TOY_POLYNOMIAL_DEGREE):
        bit = (secret[bit_index // 8] >> (7 - bit_index % 8)) & 1
        encoded.append(half_modulus if bit else 0)
    return encoded


def _center(value: int) -> int:
    reduced = value % TOY_MODULUS
    return reduced - TOY_MODULUS if reduced > TOY_MODULUS // 2 else reduced


def _decode_secret(noisy_encoded: Polynomial) -> bytes:
    output = bytearray(16)
    for bit_index, coefficient in enumerate(noisy_encoded):
        if abs(_center(coefficient)) > TOY_MODULUS // 4:
            output[bit_index // 8] |= 1 << (7 - bit_index % 8)
    return bytes(output)


def toy_kem_generate_keypair(seed: int) -> ToyKemKeyPair:
    """Generate a deterministic toy key pair for reproducible classroom use."""
    rng = DeterministicToyRng(seed)
    uniform = _uniform_polynomial(rng)
    secret = _small_noise_polynomial(rng)
    error = _small_noise_polynomial(rng)

    # Public relation: b = a*s + e. The error is small enough for correct
    # decapsulation but large enough conceptually to hide the exact linear system.
    noisy_public = _add(_multiply(uniform, secret), error)
    return ToyKemKeyPair(
        public_key=ToyKemPublicKey(uniform, noisy_public),
        secret_key=ToyKemSecretKey(secret),
    )


def toy_kem_encapsulate(public_key: ToyKemPublicKey, seed: int) -> ToyKemEncapsulation:
    """Hide a random 128-bit secret using fresh ephemeral noise."""
    rng = DeterministicToyRng(seed)
    shared_secret = _random_shared_secret(rng)
    ephemeral_secret = _small_noise_polynomial(rng)
    error_u = _small_noise_polynomial(rng)
    error_v = _small_noise_polynomial(rng)

    u = _add(_multiply(public_key.uniform_polynomial, ephemeral_secret), error_u)
    masked = _add(_multiply(public_key.noisy_public_polynomial, ephemeral_secret), error_v)
    v = _add(masked, _encode_secret(shared_secret))
    return ToyKemEncapsulation(ToyKemCiphertext(u, v), shared_secret)


def toy_kem_decapsulate(secret_key: ToyKemSecretKey, ciphertext: ToyKemCiphertext) -> bytes:
    """Remove the secret-key component and round away the remaining small noise."""
    secret_component = _multiply(secret_key.small_secret_polynomial, ciphertext.u)
    noisy_encoded = _subtract(ciphertext.v, secret_component)
    return _decode_secret(noisy_encoded)
