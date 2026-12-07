#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace cryptoedu::symmetric {

// This is a deliberately insecure teaching cipher. It generates a byte stream
// from a tiny xorshift generator and XORs that stream with the message. It is
// useful for demonstrating keystream reuse, not for protecting information.
std::vector<std::uint8_t> insecure_xor_stream_crypt(
    std::span<const std::uint8_t> message,
    std::uint32_t seed);

// XORs equal-length plaintexts or ciphertexts. In a reused-keystream attack,
// ciphertext1 XOR ciphertext2 equals plaintext1 XOR plaintext2.
std::vector<std::uint8_t> xor_bytes(
    std::span<const std::uint8_t> left,
    std::span<const std::uint8_t> right);

}  // namespace cryptoedu::symmetric
