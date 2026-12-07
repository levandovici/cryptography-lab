#pragma once

#include <array>
#include <cstdint>

namespace cryptoedu::postquantum {

// These parameters are deliberately small and simple. They are selected for
// reliable classroom demonstrations, not for real-world security.
inline constexpr std::size_t toy_polynomial_degree = 128;
inline constexpr std::int32_t toy_modulus = 12289;

using ToyPolynomial = std::array<std::int16_t, toy_polynomial_degree>;
using ToySharedSecret = std::array<std::uint8_t, 16>;

struct ToyKemPublicKey {
    ToyPolynomial uniform_polynomial;
    ToyPolynomial noisy_public_polynomial;
};

struct ToyKemSecretKey {
    ToyPolynomial small_secret_polynomial;
};

struct ToyKemKeyPair {
    ToyKemPublicKey public_key;
    ToyKemSecretKey secret_key;
};

struct ToyKemCiphertext {
    ToyPolynomial u;
    ToyPolynomial v;
};

struct ToyKemEncapsulation {
    ToyKemCiphertext ciphertext;
    ToySharedSecret shared_secret;
};

// Generates a deterministic key pair for reproducible lessons. A real KEM uses
// secure randomness, domain separation, strict encoding checks, and standardized
// parameter sets. This toy is only the algebraic shape of a lattice KEM.
ToyKemKeyPair toy_kem_generate_keypair(std::uint64_t seed);

// Creates a random shared secret and hides it using noisy ring arithmetic.
// The method is inspired by module-learning-with-errors systems such as the
// family behind ML-KEM, but it is not ML-KEM.
ToyKemEncapsulation toy_kem_encapsulate(
    const ToyKemPublicKey& public_key,
    std::uint64_t seed);

// Removes the secret-key component and rounds away small noise. Correctness
// depends on the noise remaining much smaller than one quarter of the modulus.
ToySharedSecret toy_kem_decapsulate(
    const ToyKemSecretKey& secret_key,
    const ToyKemCiphertext& ciphertext);

}  // namespace cryptoedu::postquantum
