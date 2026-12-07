#include "methods/public_key/diffie_hellman/diffie_hellman.h"

#include <stdexcept>

namespace cryptoedu::publickey {
namespace {

void validate_parameters(DiffieHellmanParameters parameters) {
    if (parameters.prime_modulus < 5) {
        throw std::invalid_argument("the prime modulus is too small");
    }
    if (parameters.generator <= 1 || parameters.generator >= parameters.prime_modulus) {
        throw std::invalid_argument("the generator must be inside the modular group");
    }
}

}  // namespace

std::uint64_t modular_pow(
    std::uint64_t base,
    std::uint64_t exponent,
    std::uint64_t modulus) {
    if (modulus == 0) {
        throw std::invalid_argument("modulus must not be zero");
    }

    // This implementation is clear for small classroom values. It relies on
    // operands being small enough that base * base does not overflow uint64_t.
    // Production implementations use specialized big-integer arithmetic.
    std::uint64_t result = 1 % modulus;
    base %= modulus;
    while (exponent != 0) {
        if ((exponent & 1) != 0) {
            result = (result * base) % modulus;
        }
        base = (base * base) % modulus;
        exponent >>= 1;
    }
    return result;
}

std::uint64_t private_key_from_seed(std::uint64_t seed, DiffieHellmanParameters parameters) {
    validate_parameters(parameters);

    // Mixing the seed is not a substitute for secure random generation. It is
    // deterministic so a lesson can be repeated exactly by every student.
    seed ^= seed >> 30;
    seed *= 0xbf58476d1ce4e5b9ULL;
    seed ^= seed >> 27;
    seed *= 0x94d049bb133111ebULL;
    seed ^= seed >> 31;

    const std::uint64_t range = parameters.prime_modulus - 3;
    return 2 + (seed % range);
}

std::uint64_t public_key_from_private(
    std::uint64_t private_key,
    DiffieHellmanParameters parameters) {
    validate_parameters(parameters);
    if (private_key < 2 || private_key >= parameters.prime_modulus - 1) {
        throw std::invalid_argument("private key is outside the classroom range");
    }
    return modular_pow(parameters.generator, private_key, parameters.prime_modulus);
}

std::uint64_t compute_shared_secret(
    std::uint64_t private_key,
    std::uint64_t peer_public_key,
    DiffieHellmanParameters parameters) {
    validate_parameters(parameters);
    if (peer_public_key <= 1 || peer_public_key >= parameters.prime_modulus) {
        throw std::invalid_argument("peer public key is outside the modular group");
    }
    return modular_pow(peer_public_key, private_key, parameters.prime_modulus);
}

}  // namespace cryptoedu::publickey
