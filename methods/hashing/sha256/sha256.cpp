#include "methods/hashing/sha256/sha256.h"

#include <cstring>

namespace cryptoedu::hashing {
namespace {

constexpr std::uint32_t round_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

constexpr std::uint32_t rotate_right(std::uint32_t value, int bits) {
    return (value >> bits) | (value << (32 - bits));
}

std::uint32_t load_big_endian_u32(const std::uint8_t* bytes) {
    return (static_cast<std::uint32_t>(bytes[0]) << 24) |
           (static_cast<std::uint32_t>(bytes[1]) << 16) |
           (static_cast<std::uint32_t>(bytes[2]) << 8) |
           static_cast<std::uint32_t>(bytes[3]);
}

void append_big_endian_u64(std::vector<std::uint8_t>& output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

void process_block(const std::uint8_t* block, std::array<std::uint32_t, 8>& state) {
    std::uint32_t schedule[64] = {};
    for (int index = 0; index < 16; ++index) {
        schedule[index] = load_big_endian_u32(block + 4 * index);
    }

    // The message schedule expands sixteen input words into sixty-four words.
    // Small differences spread through later rounds because every schedule word
    // is combined with rotations, XORs, and addition.
    for (int index = 16; index < 64; ++index) {
        const std::uint32_t small_sigma0 = rotate_right(schedule[index - 15], 7) ^
                                           rotate_right(schedule[index - 15], 18) ^
                                           (schedule[index - 15] >> 3);
        const std::uint32_t small_sigma1 = rotate_right(schedule[index - 2], 17) ^
                                           rotate_right(schedule[index - 2], 19) ^
                                           (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16] + small_sigma0 + schedule[index - 7] + small_sigma1;
    }

    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];
    std::uint32_t f = state[5];
    std::uint32_t g = state[6];
    std::uint32_t h = state[7];

    for (int round = 0; round < 64; ++round) {
        const std::uint32_t big_sigma1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        const std::uint32_t choose = (e & f) ^ ((~e) & g);
        const std::uint32_t temporary1 = h + big_sigma1 + choose + round_constants[round] + schedule[round];
        const std::uint32_t big_sigma0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temporary2 = big_sigma0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

}  // namespace

Sha256Digest sha256(std::span<const std::uint8_t> message) {
    std::array<std::uint32_t, 8> state = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    // SHA-256 uses Merkle-Damgard padding: append one bit, then zero bits,
    // then the original bit length as a 64-bit big-endian integer.
    std::vector<std::uint8_t> padded(message.begin(), message.end());
    const std::uint64_t bit_length = static_cast<std::uint64_t>(message.size()) * 8;
    padded.push_back(0x80);
    while (padded.size() % 64 != 56) {
        padded.push_back(0x00);
    }
    append_big_endian_u64(padded, bit_length);

    for (std::size_t offset = 0; offset < padded.size(); offset += 64) {
        process_block(padded.data() + offset, state);
    }

    Sha256Digest digest{};
    for (std::size_t word = 0; word < state.size(); ++word) {
        digest[word * 4] = static_cast<std::uint8_t>((state[word] >> 24) & 0xff);
        digest[word * 4 + 1] = static_cast<std::uint8_t>((state[word] >> 16) & 0xff);
        digest[word * 4 + 2] = static_cast<std::uint8_t>((state[word] >> 8) & 0xff);
        digest[word * 4 + 3] = static_cast<std::uint8_t>(state[word] & 0xff);
    }
    return digest;
}

Sha256Digest sha256_text(std::string_view text) {
    return sha256({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

}  // namespace cryptoedu::hashing
