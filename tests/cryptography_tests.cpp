#include "methods/classical/caesar_cipher/caesar_cipher.h"
#include "methods/classical/vigenere_cipher/vigenere_cipher.h"
#include "methods/common/bytes/bytes.h"
#include "methods/hashing/hmac/hmac.h"
#include "methods/hashing/sha256/sha256.h"
#include "methods/post_ai/crypto_agility/crypto_agility.h"
#include "methods/post_ai/hybrid_key_exchange/hybrid_key_exchange.h"
#include "methods/post_quantum/lamport_signatures/lamport_signatures.h"
#include "methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.h"
#include "methods/public_key/diffie_hellman/diffie_hellman.h"
#include "methods/public_key/rsa/rsa.h"
#include "methods/symmetric/aes128/aes128.h"
#include "methods/symmetric/xor_stream_cipher/xor_stream_cipher.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int failure_count = 0;

void check(bool condition, std::string_view test_name) {
    if (condition) {
        std::cout << "PASS: " << test_name << '\n';
    } else {
        std::cout << "FAIL: " << test_name << '\n';
        ++failure_count;
    }
}

template <std::size_t Size>
std::array<std::uint8_t, Size> array_from_hex(const std::string& hexadecimal) {
    const auto bytes = cryptoedu::common::bytes_from_hex(hexadecimal);
    std::array<std::uint8_t, Size> output{};
    std::copy_n(bytes.begin(), Size, output.begin());
    return output;
}

std::string hex_of(const cryptoedu::hashing::Sha256Digest& digest) {
    return cryptoedu::common::bytes_to_hex(digest);
}

void test_classical() {
    using namespace cryptoedu::classical;
    const std::string plaintext = "the quick brown fox jumps over the lazy dog several times";
    const std::string ciphertext = caesar_encrypt(plaintext, 7);
    check(caesar_decrypt(ciphertext, 7) == plaintext, "Caesar round trip");
    check(caesar_break(ciphertext).plaintext == plaintext, "Caesar frequency-analysis break");

    const std::string vigenere_plaintext = "attack at dawn";
    const std::string vigenere_ciphertext = vigenere_encrypt(vigenere_plaintext, "LEMON");
    check(vigenere_decrypt(vigenere_ciphertext, "LEMON") == vigenere_plaintext, "Vigenere round trip");
}

void test_symmetric() {
    using namespace cryptoedu::symmetric;
    const auto key = array_from_hex<16>("000102030405060708090a0b0c0d0e0f");
    const auto plaintext = array_from_hex<16>("00112233445566778899aabbccddeeff");
    const auto expected = array_from_hex<16>("69c4e0d86a7b0430d8cdb78070b4c55a");
    const auto ciphertext = aes128_encrypt_block(plaintext, key);
    check(ciphertext == expected, "AES-128 FIPS-197 encryption vector");
    check(aes128_decrypt_block(ciphertext, key) == plaintext, "AES-128 decryption vector");

    const auto first = cryptoedu::common::ascii_bytes("attack at dawn!!");
    const auto second = cryptoedu::common::ascii_bytes("defend the fort!");
    const auto first_cipher = insecure_xor_stream_crypt(first, 99);
    const auto second_cipher = insecure_xor_stream_crypt(second, 99);
    check(xor_bytes(first_cipher, second_cipher) == xor_bytes(first, second), "XOR keystream reuse relation");
}

void test_hashing() {
    using namespace cryptoedu::hashing;
    check(hex_of(sha256_text("")) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 empty message vector");
    check(hex_of(sha256_text("abc")) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 abc vector");

    // RFC 4231 HMAC-SHA-256 test case 1.
    const std::vector<std::uint8_t> key(20, 0x0b);
    const auto message = cryptoedu::common::ascii_bytes("Hi There");
    const auto mac = hmac_sha256(key, message);
    check(hex_of(mac) ==
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
          "HMAC-SHA-256 RFC 4231 vector");
}

void test_public_key() {
    using namespace cryptoedu::publickey;
    constexpr auto parameters = classroom_parameters;
    const auto alice_private = private_key_from_seed(1, parameters);
    const auto bob_private = private_key_from_seed(2, parameters);
    const auto alice_public = public_key_from_private(alice_private, parameters);
    const auto bob_public = public_key_from_private(bob_private, parameters);
    check(compute_shared_secret(alice_private, bob_public, parameters) ==
              compute_shared_secret(bob_private, alice_public, parameters),
          "Diffie-Hellman shared-secret agreement");

    const auto keys = rsa_create_keypair(61, 53, 17);
    constexpr std::uint64_t message = 65;
    const auto ciphertext = rsa_encrypt(message, keys.public_key);
    check(ciphertext == 2790, "RSA textbook encryption vector");
    check(rsa_decrypt(ciphertext, keys.private_key) == message, "RSA decryption round trip");
    check(rsa_verify(message, rsa_sign(message, keys.private_key), keys.public_key), "RSA signature verification");
}

void test_post_quantum() {
    using namespace cryptoedu::postquantum;
    bool all_kem_round_trips = true;
    for (std::uint64_t seed = 0; seed < 20; ++seed) {
        const auto keys = toy_kem_generate_keypair(100 + seed);
        const auto encapsulated = toy_kem_encapsulate(keys.public_key, 200 + seed);
        const auto decapsulated = toy_kem_decapsulate(keys.secret_key, encapsulated.ciphertext);
        all_kem_round_trips = all_kem_round_trips && (encapsulated.shared_secret == decapsulated);
    }
    check(all_kem_round_trips, "toy module-LWE KEM deterministic round trips");

    const auto keys = lamport_generate_keypair(123);
    const std::string message = "hash based signatures";
    const auto signature = lamport_sign_text(message, keys.private_key);
    check(lamport_verify_text(message, signature, keys.public_key), "Lamport valid signature");
    check(!lamport_verify_text(message + "!", signature, keys.public_key), "Lamport rejects modified message");
}

void test_post_ai() {
    using namespace cryptoedu;
    const auto kem_keys = postquantum::toy_kem_generate_keypair(77);
    const auto encapsulated = postquantum::toy_kem_encapsulate(kem_keys.public_key, 78);
    const auto first = postai::derive_hybrid_shared_key(12, encapsulated.shared_secret, "test context");
    const auto same = postai::derive_hybrid_shared_key(12, encapsulated.shared_secret, "test context");
    const auto different_context = postai::derive_hybrid_shared_key(12, encapsulated.shared_secret, "other context");
    check(first.size() == 32, "hybrid key length");
    check(first == same, "hybrid key deterministic for same input");
    check(first != different_context, "hybrid key is context separated");

    const auto registry = postai::create_classroom_algorithm_registry();
    const auto chosen = registry.negotiate(
        {"rsa-2048-textbook", "toy-module-lwe-kem", "x25519-concept"}, true);
    check(chosen.has_value() && chosen->name == "toy-module-lwe-kem", "crypto-agility policy negotiation");
}

}  // namespace

int main() {
    test_classical();
    test_symmetric();
    test_hashing();
    test_public_key();
    test_post_quantum();
    test_post_ai();

    if (failure_count != 0) {
        std::cout << failure_count << " test(s) failed\n";
        return 1;
    }
    std::cout << "All tests passed\n";
    return 0;
}
