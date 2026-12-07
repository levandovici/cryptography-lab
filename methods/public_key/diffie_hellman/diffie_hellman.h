#pragma once

#include <cstdint>

namespace cryptoedu::publickey {

struct DiffieHellmanParameters {
    std::uint64_t prime_modulus;
    std::uint64_t generator;
};

// Computes base^exponent modulo modulus by square-and-multiply. The exponent is
// never inverted or brute-forced; only its binary bits are inspected.
std::uint64_t modular_pow(
    std::uint64_t base,
    std::uint64_t exponent,
    std::uint64_t modulus);

// Small values are deliberately used in examples so students can print every
// quantity. Real Diffie-Hellman requires much larger, carefully chosen groups.
constexpr DiffieHellmanParameters classroom_parameters{23, 5};

// Derives a deterministic private key from a seed. Deterministic keys are for
// reproducible lessons only; real private keys must use secure randomness and
// remain secret.
std::uint64_t private_key_from_seed(std::uint64_t seed, DiffieHellmanParameters parameters);

// Computes public_value = generator^private_key mod prime_modulus.
std::uint64_t public_key_from_private(
    std::uint64_t private_key,
    DiffieHellmanParameters parameters);

// Computes the shared value peer_public^private_key mod prime_modulus.
// Both parties arrive at the same value because exponentiation is commutative
// in this modular setting.
std::uint64_t compute_shared_secret(
    std::uint64_t private_key,
    std::uint64_t peer_public_key,
    DiffieHellmanParameters parameters);

}  // namespace cryptoedu::publickey
