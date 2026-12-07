#include "methods/public_key/rsa/rsa.h"

#include <limits>
#include <numeric>
#include <stdexcept>

namespace cryptoedu::publickey {
namespace {

std::uint64_t add_mod(std::uint64_t left, std::uint64_t right, std::uint64_t modulus) {
    left %= modulus;
    right %= modulus;
    if (left >= modulus - right) {
        return left - (modulus - right);
    }
    return left + right;
}

// Multiplies modulo without overflowing uint64_t by using repeated doubling.
// This is slower than machine multiplication but is portable and easy to audit.
std::uint64_t multiply_mod(std::uint64_t left, std::uint64_t right, std::uint64_t modulus) {
    std::uint64_t result = 0;
    left %= modulus;
    while (right != 0) {
        if ((right & 1) != 0) {
            result = add_mod(result, left, modulus);
        }
        left = add_mod(left, left, modulus);
        right >>= 1;
    }
    return result;
}

std::uint64_t pow_mod(std::uint64_t base, std::uint64_t exponent, std::uint64_t modulus) {
    std::uint64_t result = 1 % modulus;
    base %= modulus;
    while (exponent != 0) {
        if ((exponent & 1) != 0) {
            result = multiply_mod(result, base, modulus);
        }
        base = multiply_mod(base, base, modulus);
        exponent >>= 1;
    }
    return result;
}

std::int64_t extended_gcd(std::int64_t a, std::int64_t b, std::int64_t& x, std::int64_t& y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    std::int64_t x1 = 0;
    std::int64_t y1 = 0;
    const std::int64_t gcd = extended_gcd(b, a % b, x1, y1);
    x = y1;
    y = x1 - (a / b) * y1;
    return gcd;
}

std::uint64_t modular_inverse(std::uint64_t value, std::uint64_t modulus) {
    std::int64_t x = 0;
    std::int64_t y = 0;
    const std::int64_t gcd = extended_gcd(
        static_cast<std::int64_t>(value),
        static_cast<std::int64_t>(modulus), x, y);
    if (gcd != 1) {
        throw std::invalid_argument("value has no inverse modulo the given modulus");
    }

    std::int64_t result = x % static_cast<std::int64_t>(modulus);
    if (result < 0) {
        result += static_cast<std::int64_t>(modulus);
    }
    return static_cast<std::uint64_t>(result);
}

void validate_message(std::uint64_t message, std::uint64_t modulus) {
    if (message >= modulus) {
        throw std::invalid_argument("message representative must be smaller than the RSA modulus");
    }
}

}  // namespace

bool is_prime_trial_division(std::uint64_t value) {
    if (value < 2) {
        return false;
    }
    if (value % 2 == 0) {
        return value == 2;
    }
    for (std::uint64_t divisor = 3; divisor <= value / divisor; divisor += 2) {
        if (value % divisor == 0) {
            return false;
        }
    }
    return true;
}

RsaKeyPair rsa_create_keypair(
    std::uint64_t prime_p,
    std::uint64_t prime_q,
    std::uint64_t public_exponent) {
    if (!is_prime_trial_division(prime_p) || !is_prime_trial_division(prime_q)) {
        throw std::invalid_argument("RSA requires two prime numbers");
    }
    if (prime_p == prime_q) {
        throw std::invalid_argument("RSA primes must be distinct");
    }
    if (prime_p > std::numeric_limits<std::uint64_t>::max() / prime_q) {
        throw std::invalid_argument("RSA modulus would overflow uint64_t");
    }

    const std::uint64_t modulus = prime_p * prime_q;
    const std::uint64_t phi = (prime_p - 1) * (prime_q - 1);
    if (public_exponent <= 1 || public_exponent >= phi || std::gcd(public_exponent, phi) != 1) {
        throw std::invalid_argument("public exponent must be coprime with phi");
    }

    const std::uint64_t private_exponent = modular_inverse(public_exponent, phi);
    return {{modulus, public_exponent}, {modulus, private_exponent}};
}

std::uint64_t rsa_encrypt(std::uint64_t message, RsaPublicKey public_key) {
    validate_message(message, public_key.modulus);
    return pow_mod(message, public_key.public_exponent, public_key.modulus);
}

std::uint64_t rsa_decrypt(std::uint64_t ciphertext, RsaPrivateKey private_key) {
    validate_message(ciphertext, private_key.modulus);
    return pow_mod(ciphertext, private_key.private_exponent, private_key.modulus);
}

std::uint64_t rsa_sign(std::uint64_t message, RsaPrivateKey private_key) {
    validate_message(message, private_key.modulus);
    return pow_mod(message, private_key.private_exponent, private_key.modulus);
}

bool rsa_verify(std::uint64_t message, std::uint64_t signature, RsaPublicKey public_key) {
    validate_message(message, public_key.modulus);
    validate_message(signature, public_key.modulus);
    return pow_mod(signature, public_key.public_exponent, public_key.modulus) == message;
}

}  // namespace cryptoedu::publickey
