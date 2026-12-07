#include "methods/common/bytes/bytes.h"

#include <algorithm>
#include <cctype>
#include <random>
#include <stdexcept>

namespace cryptoedu::common {
namespace {

int hex_value(char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    throw std::invalid_argument("invalid hexadecimal character");
}

}  // namespace

std::vector<std::uint8_t> bytes_from_hex(std::string_view hexadecimal) {
    if (hexadecimal.size() % 2 != 0) {
        throw std::invalid_argument("hexadecimal input must contain complete bytes");
    }

    std::vector<std::uint8_t> output;
    output.reserve(hexadecimal.size() / 2);
    for (std::size_t index = 0; index < hexadecimal.size(); index += 2) {
        const int high = hex_value(hexadecimal[index]);
        const int low = hex_value(hexadecimal[index + 1]);
        output.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }
    return output;
}

std::string bytes_to_hex(std::span<const std::uint8_t> bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(bytes.size() * 2);
    for (const std::uint8_t byte : bytes) {
        output.push_back(digits[byte >> 4]);
        output.push_back(digits[byte & 0x0f]);
    }
    return output;
}

std::vector<std::uint8_t> concatenate_bytes(
    std::initializer_list<std::span<const std::uint8_t>> parts) {
    std::size_t total_size = 0;
    for (const auto& part : parts) {
        total_size += part.size();
    }

    std::vector<std::uint8_t> output;
    output.reserve(total_size);
    for (const auto& part : parts) {
        output.insert(output.end(), part.begin(), part.end());
    }
    return output;
}

std::vector<std::uint8_t> ascii_bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

std::vector<std::uint8_t> random_bytes(std::size_t length) {
    std::random_device random_device;
    std::mt19937_64 generator(random_device());
    std::uniform_int_distribution<unsigned int> distribution(0, 255);

    std::vector<std::uint8_t> output(length);
    std::generate(output.begin(), output.end(), [&] {
        return static_cast<std::uint8_t>(distribution(generator));
    });
    return output;
}

void append_u64_big_endian(std::vector<std::uint8_t>& output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

}  // namespace cryptoedu::common
