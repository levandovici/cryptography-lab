#include "methods/hashing/hmac/hmac.h"

#include <algorithm>
#include <cstddef>
#include <vector>

namespace cryptoedu::hashing {
namespace {

std::vector<std::uint8_t> to_vector(std::span<const std::uint8_t> input) {
    return {input.begin(), input.end()};
}

}  // namespace

Sha256Digest hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message) {
    constexpr std::size_t block_size = 64;

    std::vector<std::uint8_t> normalized_key;
    if (key.size() > block_size) {
        const auto hashed_key = sha256(key);
        normalized_key.assign(hashed_key.begin(), hashed_key.end());
    } else {
        normalized_key = to_vector(key);
    }
    normalized_key.resize(block_size, 0x00);

    std::vector<std::uint8_t> inner(block_size + message.size());
    std::vector<std::uint8_t> outer_prefix(block_size);
    for (std::size_t index = 0; index < block_size; ++index) {
        inner[index] = static_cast<std::uint8_t>(normalized_key[index] ^ 0x36);
        outer_prefix[index] = static_cast<std::uint8_t>(normalized_key[index] ^ 0x5c);
    }
    std::copy(message.begin(), message.end(), inner.begin() + static_cast<std::ptrdiff_t>(block_size));

    const Sha256Digest inner_hash = sha256(inner);
    outer_prefix.insert(outer_prefix.end(), inner_hash.begin(), inner_hash.end());
    return sha256(outer_prefix);
}

Sha256Digest hmac_sha256_text(std::string_view key, std::string_view message) {
    return hmac_sha256(
        {reinterpret_cast<const std::uint8_t*>(key.data()), key.size()},
        {reinterpret_cast<const std::uint8_t*>(message.data()), message.size()});
}

}  // namespace cryptoedu::hashing
