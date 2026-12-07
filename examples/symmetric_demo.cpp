#include "methods/common/bytes/bytes.h"
#include "methods/symmetric/aes128/aes128.h"
#include "methods/symmetric/xor_stream_cipher/xor_stream_cipher.h"

#include <algorithm>
#include <array>
#include <string>
#include <iostream>
#include <vector>

namespace {

template <std::size_t Size>
std::array<std::uint8_t, Size> array_from_hex(const std::string& hexadecimal) {
    const auto bytes = cryptoedu::common::bytes_from_hex(hexadecimal);
    std::array<std::uint8_t, Size> output{};
    std::copy_n(bytes.begin(), Size, output.begin());
    return output;
}

}  // namespace

int main() {
    using namespace cryptoedu::common;
    using namespace cryptoedu::symmetric;

    // This is the standard AES-128 test vector from FIPS-197. Using a public
    // vector lets students distinguish an implementation mistake from a
    // misunderstanding of the algorithm.
    const auto key = array_from_hex<16>("000102030405060708090a0b0c0d0e0f");
    const auto plaintext = array_from_hex<16>("00112233445566778899aabbccddeeff");
    const auto ciphertext = aes128_encrypt_block(plaintext, key);
    const auto decrypted = aes128_decrypt_block(ciphertext, key);

    std::cout << "AES-128 single block\n";
    std::cout << "  key:        " << bytes_to_hex(key) << '\n';
    std::cout << "  plaintext:  " << bytes_to_hex(plaintext) << '\n';
    std::cout << "  ciphertext: " << bytes_to_hex(ciphertext) << '\n';
    std::cout << "  decrypted:  " << bytes_to_hex(decrypted) << "\n\n";

    // Two messages are encrypted with the same toy keystream. Because encryption
    // is XOR, the keystream cancels when the ciphertexts are XORed together.
    const std::string first_text = "attack at dawn!!";
    const std::string second_text = "defend the fort!";
    const auto first_plaintext = ascii_bytes(first_text);
    const auto second_plaintext = ascii_bytes(second_text);
    constexpr std::uint32_t reused_seed = 123456789;

    const auto first_ciphertext = insecure_xor_stream_crypt(first_plaintext, reused_seed);
    const auto second_ciphertext = insecure_xor_stream_crypt(second_plaintext, reused_seed);
    const auto ciphertext_xor = xor_bytes(first_ciphertext, second_ciphertext);
    const auto plaintext_xor = xor_bytes(first_plaintext, second_plaintext);

    std::cout << "Reused XOR keystream failure\n";
    std::cout << "  first ciphertext:       " << bytes_to_hex(first_ciphertext) << '\n';
    std::cout << "  second ciphertext:      " << bytes_to_hex(second_ciphertext) << '\n';
    std::cout << "  ciphertext XOR:         " << bytes_to_hex(ciphertext_xor) << '\n';
    std::cout << "  plaintext XOR:          " << bytes_to_hex(plaintext_xor) << '\n';
    std::cout << "  attacker learns equality without knowing the key: "
              << (ciphertext_xor == plaintext_xor ? "yes" : "no") << '\n';

    std::cout << "\nLesson: AES is a block cipher primitive, and secure systems also need "
                 "correct modes, nonces, authentication, and reviewed implementations.\n";
    return 0;
}
