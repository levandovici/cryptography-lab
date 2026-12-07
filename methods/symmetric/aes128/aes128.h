#pragma once

#include <array>
#include <cstdint>

namespace cryptoedu::symmetric {

using Aes128Key = std::array<std::uint8_t, 16>;
using Aes128Block = std::array<std::uint8_t, 16>;

// Encrypts exactly one 16-byte block with AES-128. A block cipher by itself is
// not a complete encryption system: real data also needs a secure mode,
// authentication, padding or stream handling, and nonce management.
Aes128Block aes128_encrypt_block(Aes128Block plaintext, const Aes128Key& key);

// Decrypts exactly one 16-byte block with AES-128.
Aes128Block aes128_decrypt_block(Aes128Block ciphertext, const Aes128Key& key);

// Expands the 128-bit cipher key into eleven 128-bit round keys. The expanded
// key is returned as 176 contiguous bytes so students can inspect the layout.
std::array<std::uint8_t, 176> aes128_expand_key(const Aes128Key& key);

}  // namespace cryptoedu::symmetric
