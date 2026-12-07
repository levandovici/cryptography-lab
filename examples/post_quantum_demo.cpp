#include "methods/common/bytes/bytes.h"
#include "methods/post_quantum/lamport_signatures/lamport_signatures.h"
#include "methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.h"

#include <iostream>

int main() {
    using namespace cryptoedu::common;
    using namespace cryptoedu::postquantum;

    // Fixed seeds make the output reproducible in class. That is useful for
    // teaching and testing, but a real key establishment system must use fresh
    // cryptographic randomness.
    const auto key_pair = toy_kem_generate_keypair(42);
    const auto encapsulation = toy_kem_encapsulate(key_pair.public_key, 1000);
    const auto decapsulated = toy_kem_decapsulate(key_pair.secret_key, encapsulation.ciphertext);

    std::cout << "Toy module-LWE key encapsulation\n";
    std::cout << "  encapsulated secret: " << bytes_to_hex(encapsulation.shared_secret) << '\n';
    std::cout << "  decapsulated secret: " << bytes_to_hex(decapsulated) << '\n';
    std::cout << "  secrets agree:       " << (encapsulation.shared_secret == decapsulated ? "yes" : "no") << '\n';
    std::cout << "  security note:       toy algebra only, not ML-KEM\n\n";

    // Lamport signatures are large and one-time, but they are conceptually
    // simple: a signer reveals hash preimages selected by bits of the message hash.
    const auto lamport_keys = lamport_generate_keypair(77);
    const std::string message = "post-quantum signatures can rely on hash functions";
    const auto signature = lamport_sign_text(message, lamport_keys.private_key);
    const bool valid = lamport_verify_text(message, signature, lamport_keys.public_key);
    const bool modified_valid = lamport_verify_text(message + "!", signature, lamport_keys.public_key);

    std::cout << "Lamport one-time hash-based signature\n";
    std::cout << "  original message verifies: " << (valid ? "yes" : "no") << '\n';
    std::cout << "  modified message verifies: " << (modified_valid ? "yes" : "no") << '\n';
    std::cout << "  signature blocks:          " << signature.size() << " x 32 bytes\n";

    std::cout << "\nLesson: post-quantum cryptography replaces number-theoretic assumptions "
                 "with different hard problems and new implementation challenges.\n";
    return 0;
}
