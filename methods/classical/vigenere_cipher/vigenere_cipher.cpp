#include "methods/classical/vigenere_cipher/vigenere_cipher.h"

#include <cctype>
#include <stdexcept>
#include <utility>

namespace cryptoedu::classical {
namespace {

int key_shift(char key_character) {
    const unsigned char lowered = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(key_character)));
    if (lowered < 'a' || lowered > 'z') {
        throw std::invalid_argument("Vigenere keys must contain only ASCII letters");
    }
    return static_cast<int>(lowered - 'a');
}

char shift_ascii_letter(char character, int shift) {
    if (character >= 'a' && character <= 'z') {
        return static_cast<char>('a' + (character - 'a' + shift + 26) % 26);
    }
    if (character >= 'A' && character <= 'Z') {
        return static_cast<char>('A' + (character - 'A' + shift + 26) % 26);
    }
    return character;
}

std::string vigenere_transform(std::string text, const std::string& key, bool decrypt) {
    if (key.empty()) {
        throw std::invalid_argument("Vigenere key must not be empty");
    }

    std::size_t key_index = 0;
    for (char& character : text) {
        const bool is_ascii_letter = (character >= 'a' && character <= 'z') ||
                                     (character >= 'A' && character <= 'Z');
        if (!is_ascii_letter) {
            continue;
        }

        int shift = key_shift(key[key_index % key.size()]);
        if (decrypt) {
            shift = -shift;
        }
        character = shift_ascii_letter(character, shift);
        ++key_index;
    }
    return text;
}

}  // namespace

std::string vigenere_encrypt(std::string plaintext, const std::string& key) {
    return vigenere_transform(std::move(plaintext), key, false);
}

std::string vigenere_decrypt(std::string ciphertext, const std::string& key) {
    return vigenere_transform(std::move(ciphertext), key, true);
}

}  // namespace cryptoedu::classical
