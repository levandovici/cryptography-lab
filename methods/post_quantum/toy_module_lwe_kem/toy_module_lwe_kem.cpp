#include "methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.h"

#include <cstdlib>

namespace cryptoedu::postquantum {
namespace {

// SplitMix64 is tiny and deterministic, which makes lessons reproducible. It is
// not a cryptographic random number generator. Real implementations must use
// operating-system cryptographic randomness and must protect secret seeds.
class DeterministicToyRng {
public:
    explicit DeterministicToyRng(std::uint64_t seed) : state_(seed) {}

    std::uint64_t next() {
        state_ += 0x9e3779b97f4a7c15ULL;
        std::uint64_t value = state_;
        value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
        value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
        return value ^ (value >> 31);
    }

    std::uint32_t below(std::uint32_t upper_bound) {
        // Modulo bias is irrelevant for this toy demonstration, but it is an
        // important implementation issue in real cryptographic randomness.
        return static_cast<std::uint32_t>(next() % upper_bound);
    }

private:
    std::uint64_t state_;
};

std::int32_t reduce_mod_q(std::int32_t value) {
    std::int32_t result = value % toy_modulus;
    if (result < 0) {
        result += toy_modulus;
    }
    return result;
}

std::int32_t center_mod_q(std::int32_t value) {
    const std::int32_t reduced = reduce_mod_q(value);
    return reduced > toy_modulus / 2 ? reduced - toy_modulus : reduced;
}

ToyPolynomial zero_polynomial() {
    ToyPolynomial result{};
    result.fill(0);
    return result;
}

ToyPolynomial add_polynomials(const ToyPolynomial& left, const ToyPolynomial& right) {
    ToyPolynomial result{};
    for (std::size_t index = 0; index < toy_polynomial_degree; ++index) {
        result[index] = static_cast<std::int16_t>(reduce_mod_q(left[index] + right[index]));
    }
    return result;
}

ToyPolynomial subtract_polynomials(const ToyPolynomial& left, const ToyPolynomial& right) {
    ToyPolynomial result{};
    for (std::size_t index = 0; index < toy_polynomial_degree; ++index) {
        result[index] = static_cast<std::int16_t>(reduce_mod_q(left[index] - right[index]));
    }
    return result;
}

// Multiplies polynomials modulo x^128 + 1 and modulo q. When i+j wraps around
// the ring, the x^128 term becomes -1 because x^128 = -1 in this quotient ring.
// That sign change is an important part of ring-learning-with-errors systems.
ToyPolynomial multiply_polynomials(const ToyPolynomial& left, const ToyPolynomial& right) {
    ToyPolynomial result = zero_polynomial();
    for (std::size_t left_index = 0; left_index < toy_polynomial_degree; ++left_index) {
        for (std::size_t right_index = 0; right_index < toy_polynomial_degree; ++right_index) {
            const std::size_t exponent = left_index + right_index;
            const std::size_t target = exponent % toy_polynomial_degree;
            const bool wraps = exponent >= toy_polynomial_degree;
            const std::int32_t product = static_cast<std::int32_t>(left[left_index]) * right[right_index];
            const std::int32_t signed_product = wraps ? -product : product;
            result[target] = static_cast<std::int16_t>(reduce_mod_q(result[target] + signed_product));
        }
    }
    return result;
}

ToyPolynomial uniform_polynomial(DeterministicToyRng& rng) {
    ToyPolynomial result{};
    for (auto& coefficient : result) {
        coefficient = static_cast<std::int16_t>(rng.below(static_cast<std::uint32_t>(toy_modulus)));
    }
    return result;
}

ToyPolynomial small_noise_polynomial(DeterministicToyRng& rng) {
    ToyPolynomial result{};
    for (auto& coefficient : result) {
        // Coefficients -1, 0, and +1 are easy to print and understand. Real
        // lattice schemes choose precisely analyzed centered binomial or other
        // distributions. The noise must be unpredictable but not too large.
        coefficient = static_cast<std::int16_t>(static_cast<int>(rng.below(3)) - 1);
    }
    return result;
}

ToySharedSecret random_shared_secret(DeterministicToyRng& rng) {
    ToySharedSecret secret{};
    for (auto& byte : secret) {
        byte = static_cast<std::uint8_t>(rng.below(256));
    }
    return secret;
}

ToyPolynomial encode_secret(const ToySharedSecret& secret) {
    ToyPolynomial encoded{};
    constexpr std::int16_t half_modulus = static_cast<std::int16_t>((toy_modulus + 1) / 2);
    for (std::size_t bit_index = 0; bit_index < toy_polynomial_degree; ++bit_index) {
        const std::size_t byte_index = bit_index / 8;
        const int bit_in_byte = 7 - static_cast<int>(bit_index % 8);
        const bool bit = ((secret[byte_index] >> bit_in_byte) & 1) != 0;
        encoded[bit_index] = bit ? half_modulus : 0;
    }
    return encoded;
}

ToySharedSecret decode_secret(const ToyPolynomial& noisy_encoded) {
    ToySharedSecret secret{};
    for (std::size_t bit_index = 0; bit_index < toy_polynomial_degree; ++bit_index) {
        const std::int32_t centered = center_mod_q(noisy_encoded[bit_index]);
        const bool bit = std::abs(centered) > toy_modulus / 4;
        if (bit) {
            const std::size_t byte_index = bit_index / 8;
            const int bit_in_byte = 7 - static_cast<int>(bit_index % 8);
            secret[byte_index] = static_cast<std::uint8_t>(secret[byte_index] | (1U << bit_in_byte));
        }
    }
    return secret;
}

}  // namespace

ToyKemKeyPair toy_kem_generate_keypair(std::uint64_t seed) {
    DeterministicToyRng rng(seed);

    ToyKemKeyPair key_pair{};
    key_pair.public_key.uniform_polynomial = uniform_polynomial(rng);
    key_pair.secret_key.small_secret_polynomial = small_noise_polynomial(rng);
    const ToyPolynomial error = small_noise_polynomial(rng);

    // Public relation: b = a*s + e. Without the small error e, linear algebra
    // would recover s quickly. With error, the problem resembles noisy linear
    // algebra, which is the intuition behind learning-with-errors cryptography.
    key_pair.public_key.noisy_public_polynomial = add_polynomials(
        multiply_polynomials(key_pair.public_key.uniform_polynomial,
                             key_pair.secret_key.small_secret_polynomial),
        error);
    return key_pair;
}

ToyKemEncapsulation toy_kem_encapsulate(
    const ToyKemPublicKey& public_key,
    std::uint64_t seed) {
    DeterministicToyRng rng(seed);

    ToyKemEncapsulation result{};
    result.shared_secret = random_shared_secret(rng);

    const ToyPolynomial ephemeral_secret = small_noise_polynomial(rng);
    const ToyPolynomial error_u = small_noise_polynomial(rng);
    const ToyPolynomial error_v = small_noise_polynomial(rng);

    // The sender creates a new noisy sample rather than reusing randomness.
    // u = a*r + e1 carries the ephemeral mask.
    result.ciphertext.u = add_polynomials(
        multiply_polynomials(public_key.uniform_polynomial, ephemeral_secret),
        error_u);

    // v = b*r + e2 + encode(secret). The key owner can subtract s*u because
    // b*r approximately equals a*s*r and s*u approximately equals a*r*s.
    const ToyPolynomial masked = add_polynomials(
        multiply_polynomials(public_key.noisy_public_polynomial, ephemeral_secret),
        error_v);
    result.ciphertext.v = add_polynomials(masked, encode_secret(result.shared_secret));
    return result;
}

ToySharedSecret toy_kem_decapsulate(
    const ToyKemSecretKey& secret_key,
    const ToyKemCiphertext& ciphertext) {
    const ToyPolynomial secret_component = multiply_polynomials(
        secret_key.small_secret_polynomial,
        ciphertext.u);
    const ToyPolynomial noisy_encoded = subtract_polynomials(ciphertext.v, secret_component);
    return decode_secret(noisy_encoded);
}

}  // namespace cryptoedu::postquantum
