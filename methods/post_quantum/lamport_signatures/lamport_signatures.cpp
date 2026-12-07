#include "methods/post_quantum/lamport_signatures/lamport_signatures.h"

#include <algorithm>
#include <cstddef>
#include <vector>

namespace cryptoedu::postquantum {
namespace {

std::vector<std::uint8_t> deterministic_bytes(std::uint64_t seed, std::size_t length) {
    std::vector<std::uint8_t> output;
    output.reserve(length);

    // This deterministic expansion is designed only to make examples repeatable.
    // A real system must use fresh operating-system randomness and protect the
    // private key in memory and storage.
    std::uint64_t counter = 0;
    while (output.size() < length) {
        std::vector<std::uint8_t> input;
        input.reserve(24);
        for (int shift = 56; shift >= 0; shift -= 8) {
            input.push_back(static_cast<std::uint8_t>((seed >> shift) & 0xff));
        }
        for (int shift = 56; shift >= 0; shift -= 8) {
            input.push_back(static_cast<std::uint8_t>((counter >> shift) & 0xff));
        }
        const auto block = cryptoedu::hashing::sha256(input);
        output.insert(output.end(), block.begin(), block.end());
        ++counter;
    }
    output.resize(length);
    return output;
}

bool digest_bit(const cryptoedu::hashing::Sha256Digest& digest, std::size_t bit_index) {
    const std::size_t byte_index = bit_index / 8;
    const int bit_in_byte = 7 - static_cast<int>(bit_index % 8);
    return ((digest[byte_index] >> bit_in_byte) & 1) != 0;
}

}  // namespace

LamportKeyPair lamport_generate_keypair(std::uint64_t seed) {
    constexpr std::size_t secret_byte_count = 256 * 2 * 32;
    const auto bytes = deterministic_bytes(seed, secret_byte_count);

    LamportKeyPair key_pair{};
    std::size_t offset = 0;
    for (std::size_t bit_index = 0; bit_index < 256; ++bit_index) {
        for (std::size_t bit_choice = 0; bit_choice < 2; ++bit_choice) {
            auto& secret_block = key_pair.private_key[bit_index][bit_choice];
            std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), 32, secret_block.begin());
            offset += 32;

            // A public-key block is the hash of the corresponding secret block.
            // Reversing it requires finding a preimage, not solving factoring or
            // discrete logarithms. That is why the idea is post-quantum when the
            // hash remains preimage-resistant.
            key_pair.public_key[bit_index][bit_choice] = cryptoedu::hashing::sha256(secret_block);
        }
    }
    return key_pair;
}

LamportSignature lamport_sign(
    std::span<const std::uint8_t> message,
    const LamportPrivateKey& private_key) {
    const auto digest = cryptoedu::hashing::sha256(message);
    LamportSignature signature{};

    for (std::size_t bit_index = 0; bit_index < 256; ++bit_index) {
        const std::size_t selected = digest_bit(digest, bit_index) ? 1U : 0U;
        signature[bit_index] = private_key[bit_index][selected];
    }
    return signature;
}

bool lamport_verify(
    std::span<const std::uint8_t> message,
    const LamportSignature& signature,
    const LamportPublicKey& public_key) {
    const auto digest = cryptoedu::hashing::sha256(message);

    for (std::size_t bit_index = 0; bit_index < 256; ++bit_index) {
        const std::size_t selected = digest_bit(digest, bit_index) ? 1U : 0U;
        if (cryptoedu::hashing::sha256(signature[bit_index]) != public_key[bit_index][selected]) {
            return false;
        }
    }
    return true;
}

LamportSignature lamport_sign_text(std::string_view message, const LamportPrivateKey& private_key) {
    return lamport_sign(
        {reinterpret_cast<const std::uint8_t*>(message.data()), message.size()},
        private_key);
}

bool lamport_verify_text(std::string_view message, const LamportSignature& signature, const LamportPublicKey& public_key) {
    return lamport_verify(
        {reinterpret_cast<const std::uint8_t*>(message.data()), message.size()},
        signature,
        public_key);
}

}  // namespace cryptoedu::postquantum
