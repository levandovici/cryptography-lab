#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cryptoedu::common {

// Converts a lowercase or uppercase hexadecimal string into bytes.
// A hex string is used in examples because cryptographic test vectors are
// conventionally written in hexadecimal.
std::vector<std::uint8_t> bytes_from_hex(std::string_view hexadecimal);

// Converts bytes into lowercase hexadecimal for compact printing.
std::string bytes_to_hex(std::span<const std::uint8_t> bytes);

// Copies several byte sequences into one vector. Concatenation is common in
// key derivation, but real protocols must use unambiguous encodings.
std::vector<std::uint8_t> concatenate_bytes(
    std::initializer_list<std::span<const std::uint8_t>> parts);

// Converts ASCII text into bytes without encryption or encoding tricks.
std::vector<std::uint8_t> ascii_bytes(std::string_view text);

// Fills a vector with random bytes using the operating system's random_device.
// This is sufficient for classroom demonstrations, but production systems use
// a precisely specified operating-system cryptographic randomness interface.
std::vector<std::uint8_t> random_bytes(std::size_t length);

// Stores a 64-bit integer in big-endian order. Big-endian encoding is common
// in cryptographic specifications because it does not depend on CPU layout.
void append_u64_big_endian(std::vector<std::uint8_t>& output, std::uint64_t value);

}  // namespace cryptoedu::common
