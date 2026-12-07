#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace cryptoedu::hashing {

using Sha256Digest = std::array<std::uint8_t, 32>;

// Computes SHA-256 over a complete message. This one-shot interface is easier
// for students to use than a streaming interface, although real libraries use
// streaming when messages are large.
Sha256Digest sha256(std::span<const std::uint8_t> message);

// Convenience overload for ASCII examples.
Sha256Digest sha256_text(std::string_view text);

}  // namespace cryptoedu::hashing
