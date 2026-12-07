#include "methods/classical/caesar_cipher/caesar_cipher.h"
#include "methods/classical/vigenere_cipher/vigenere_cipher.h"

#include <iostream>
#include <string>

int main() {
    using namespace cryptoedu::classical;

    const std::string lesson_text = "Cryptography protects meaning, not just letters.";
    constexpr int caesar_shift = 11;

    // Caesar encryption is only a substitution. Anyone who knows the alphabet
    // can test all 25 useful shifts, so secrecy cannot depend on the method.
    const std::string caesar_ciphertext = caesar_encrypt(lesson_text, caesar_shift);
    const auto recovered = caesar_break(caesar_ciphertext);

    std::cout << "Caesar cipher\n";
    std::cout << "  plaintext:  " << lesson_text << '\n';
    std::cout << "  ciphertext: " << caesar_ciphertext << '\n';
    std::cout << "  brute-force shift guess: " << recovered.shift << '\n';
    std::cout << "  brute-force plaintext:   " << recovered.plaintext << "\n\n";

    // Vigenere uses several Caesar shifts selected by a repeating key. It looks
    // stronger, but repeating the key creates structure that statistical attacks
    // can use when enough ciphertext is available.
    const std::string key = "LEMON";
    const std::string vigenere_ciphertext = vigenere_encrypt(lesson_text, key);

    std::cout << "Vigenere cipher\n";
    std::cout << "  key:        " << key << '\n';
    std::cout << "  ciphertext: " << vigenere_ciphertext << '\n';
    std::cout << "  decrypted:  " << vigenere_decrypt(vigenere_ciphertext, key) << '\n';

    std::cout << "\nLesson: classical ciphers are useful puzzles, but public algorithms "
                 "need large key spaces and resistance to statistical analysis.\n";
    return 0;
}
