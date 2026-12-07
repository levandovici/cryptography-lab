#include "methods/common/bytes/bytes.h"
#include "methods/post_ai/crypto_agility/crypto_agility.h"
#include "methods/post_ai/hybrid_key_exchange/hybrid_key_exchange.h"
#include "methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.h"
#include "methods/public_key/diffie_hellman/diffie_hellman.h"

#include <iostream>
#include <vector>

int main() {
    using namespace cryptoedu;

    // A transition system can combine a classical secret with a post-quantum
    // secret. An attacker must break both independent mechanisms to recover the
    // combined key. Authentication is still required in a real protocol.
    constexpr auto dh_parameters = publickey::classroom_parameters;
    const std::uint64_t alice_private = publickey::private_key_from_seed(501, dh_parameters);
    const std::uint64_t bob_private = publickey::private_key_from_seed(502, dh_parameters);
    const std::uint64_t alice_public = publickey::public_key_from_private(alice_private, dh_parameters);
    const std::uint64_t bob_public = publickey::public_key_from_private(bob_private, dh_parameters);
    const std::uint64_t alice_dh_secret = publickey::compute_shared_secret(alice_private, bob_public, dh_parameters);
    const std::uint64_t bob_dh_secret = publickey::compute_shared_secret(bob_private, alice_public, dh_parameters);

    const auto kem_keys = postquantum::toy_kem_generate_keypair(900);
    const auto encapsulated = postquantum::toy_kem_encapsulate(kem_keys.public_key, 901);
    const auto decapsulated = postquantum::toy_kem_decapsulate(kem_keys.secret_key, encapsulated.ciphertext);

    const auto alice_hybrid = postai::derive_hybrid_shared_key(
        alice_dh_secret, decapsulated, "classroom file transfer v1");
    const auto bob_hybrid = postai::derive_hybrid_shared_key(
        bob_dh_secret, decapsulated, "classroom file transfer v1");

    std::cout << "Hybrid key establishment concept\n";
    std::cout << "  classical secrets agree: " << (alice_dh_secret == bob_dh_secret ? "yes" : "no") << '\n';
    std::cout << "  post-quantum secrets agree: "
              << (encapsulated.shared_secret == decapsulated ? "yes" : "no") << '\n';
    std::cout << "  hybrid key:               " << common::bytes_to_hex(alice_hybrid) << '\n';
    std::cout << "  hybrid keys agree:        " << (alice_hybrid == bob_hybrid ? "yes" : "no") << "\n\n";

    // Crypto agility means algorithms can be inventoried and replaced. It does
    // not mean accepting weaker algorithms merely because a peer asks for them.
    const auto registry = postai::create_classroom_algorithm_registry();
    const std::vector<std::string> peer_preferences = {
        "rsa-2048-textbook",
        "toy-module-lwe-kem",
        "x25519-concept"
    };
    const auto chosen = registry.negotiate(peer_preferences, true);

    std::cout << "Crypto-agility negotiation\n";
    if (chosen.has_value()) {
        std::cout << "  selected: " << chosen->name << '\n';
    } else {
        std::cout << "  selected: none\n";
    }
    std::cout << "  deprecated RSA choice was rejected before a quantum-resistant choice.\n";

    std::cout << "\nLesson: post-AI readiness is mainly disciplined engineering: inventory, "
                 "review, authenticated negotiation, migration, and no unreviewed custom cryptography.\n";
    return 0;
}
