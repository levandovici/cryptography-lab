#pragma once

#include "methods/hashing/sha256/sha256.h"

#include <cstdint>
#include <span>
#include <string_view>

namespace cryptoedu::hashing {

// Computes HMAC-SHA-256. HMAC authenticates a message with a shared secret and
// is carefully constructed so length-extension properties of Merkle-Damgard
// hashes do not directly apply.
Sha256Digest hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message);

// Convenience overload for ASCII classroom examples.
Sha256Digest hmac_sha256_text(std::string_view key, std::string_view message);

}  // namespace cryptoedu::hashing
