#include "methods/public_key/diffie_hellman/diffie_hellman.h"
#include "methods/public_key/rsa/rsa.h"

#include <iostream>

int main() {
    using namespace cryptoedu::publickey;

    // The prime 23 is tiny so every value can be printed. Real finite-field
    // Diffie-Hellman uses much larger groups, and many modern systems use
    // elliptic-curve groups instead.
    constexpr auto parameters = classroom_parameters;
    const std::uint64_t alice_private = private_key_from_seed(1001, parameters);
    const std::uint64_t bob_private = private_key_from_seed(2002, parameters);
    const std::uint64_t alice_public = public_key_from_private(alice_private, parameters);
    const std::uint64_t bob_public = public_key_from_private(bob_private, parameters);
    const std::uint64_t alice_shared = compute_shared_secret(alice_private, bob_public, parameters);
    const std::uint64_t bob_shared = compute_shared_secret(bob_private, alice_public, parameters);

    std::cout << "Diffie-Hellman with tiny classroom parameters\n";
    std::cout << "  prime and generator: p=" << parameters.prime_modulus
              << ", g=" << parameters.generator << '\n';
    std::cout << "  Alice public: " << alice_public << '\n';
    std::cout << "  Bob public:   " << bob_public << '\n';
    std::cout << "  Alice shared: " << alice_shared << '\n';
    std::cout << "  Bob shared:   " << bob_shared << "\n\n";

    // p=61, q=53, e=17 is a classic textbook RSA example. The modulus 3233 is
    // instantly factorable and the message is a number, not protected data.
    const auto rsa_keys = rsa_create_keypair(61, 53, 17);
    constexpr std::uint64_t message = 65;
    const std::uint64_t ciphertext = rsa_encrypt(message, rsa_keys.public_key);
    const std::uint64_t decrypted = rsa_decrypt(ciphertext, rsa_keys.private_key);
    const std::uint64_t signature = rsa_sign(message, rsa_keys.private_key);

    std::cout << "Textbook RSA with tiny primes\n";
    std::cout << "  modulus:    " << rsa_keys.public_key.modulus << '\n';
    std::cout << "  message:    " << message << '\n';
    std::cout << "  ciphertext: " << ciphertext << '\n';
    std::cout << "  decrypted:  " << decrypted << '\n';
    std::cout << "  signature verifies: " << (rsa_verify(message, signature, rsa_keys.public_key) ? "yes" : "no") << '\n';

    std::cout << "\nLesson: these constructions rely on problems that large quantum "
                 "computers running Shor's algorithm would solve efficiently.\n";
    return 0;
}
