#pragma once

#include <cstdint>

namespace cryptoedu::publickey {

struct RsaPublicKey {
    std::uint64_t modulus;
    std::uint64_t public_exponent;
};

struct RsaPrivateKey {
    std::uint64_t modulus;
    std::uint64_t private_exponent;
};

struct RsaKeyPair {
    RsaPublicKey public_key;
    RsaPrivateKey private_key;
};

// Builds a textbook RSA key pair from two prime numbers. This function is for
// small numeric demonstrations. Real RSA generation uses large random primes,
// careful validation, secure memory handling, and standardized padding schemes.
RsaKeyPair rsa_create_keypair(
    std::uint64_t prime_p,
    std::uint64_t prime_q,
    std::uint64_t public_exponent);

std::uint64_t rsa_encrypt(std::uint64_t message, RsaPublicKey public_key);
std::uint64_t rsa_decrypt(std::uint64_t ciphertext, RsaPrivateKey private_key);

// Textbook RSA signatures use the same trapdoor in the opposite direction.
// Real signatures hash and pad messages with schemes such as RSA-PSS.
std::uint64_t rsa_sign(std::uint64_t message, RsaPrivateKey private_key);
bool rsa_verify(std::uint64_t message, std::uint64_t signature, RsaPublicKey public_key);

// Trial division is readable but much too slow for real RSA-sized primes.
bool is_prime_trial_division(std::uint64_t value);

}  // namespace cryptoedu::publickey
