#pragma once

#include <string>

namespace cryptoedu::classical {

// Encrypts letters using a repeating alphabetic key. Each key letter selects
// one Caesar shift, so the cipher is a sequence of interleaved Caesar ciphers.
std::string vigenere_encrypt(std::string plaintext, const std::string& key);

// Reverses the repeating key shifts.
std::string vigenere_decrypt(std::string ciphertext, const std::string& key);

}  // namespace cryptoedu::classical
