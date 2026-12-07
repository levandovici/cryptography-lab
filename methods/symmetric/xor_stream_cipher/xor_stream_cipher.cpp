#include "methods/symmetric/xor_stream_cipher/xor_stream_cipher.h"

#include <algorithm>
#include <stdexcept>

namespace cryptoedu::symmetric {
namespace {

// xorshift32 is fast and easy to print in a classroom, but it is not a
// cryptographically secure pseudorandom generator. Its state is small and its
// output is predictable after observation.
std::uint32_t xorshift32(std::uint32_t& state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

}  // namespace

std::vector<std::uint8_t> insecure_xor_stream_crypt(
    std::span<const std::uint8_t> message,
    std::uint32_t seed) {
    if (seed == 0) {
        throw std::invalid_argument("xorshift32 requires a nonzero seed");
    }

    std::uint32_t state = seed;
    std::vector<std::uint8_t> output(message.size());
    for (std::size_t index = 0; index < message.size(); ++index) {
        if (index % 4 == 0) {
            xorshift32(state);
        }
        const std::uint8_t keystream_byte = static_cast<std::uint8_t>((state >> ((index % 4) * 8)) & 0xff);
        output[index] = static_cast<std::uint8_t>(message[index] ^ keystream_byte);
    }
    return output;
}

std::vector<std::uint8_t> xor_bytes(
    std::span<const std::uint8_t> left,
    std::span<const std::uint8_t> right) {
    if (left.size() != right.size()) {
        throw std::invalid_argument("xor_bytes requires equal-length inputs");
    }

    std::vector<std::uint8_t> output(left.size());
    std::transform(left.begin(), left.end(), right.begin(), output.begin(), [](auto a, auto b) {
        return static_cast<std::uint8_t>(a ^ b);
    });
    return output;
}

}  // namespace cryptoedu::symmetric
