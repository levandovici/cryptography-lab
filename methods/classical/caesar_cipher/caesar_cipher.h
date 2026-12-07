#pragma once

#include <string>
#include <vector>

namespace cryptoedu::classical {

struct CaesarCandidate {
    int shift;
    std::string plaintext;
    double english_score;
};

// Encrypts alphabetic characters by moving each letter forward in the alphabet.
// Digits, spaces, punctuation, and non-ASCII characters are left unchanged.
std::string caesar_encrypt(std::string plaintext, int shift);

// Decrypts by shifting in the opposite direction.
std::string caesar_decrypt(std::string ciphertext, int shift);

// Scores text by comparing letter frequencies with English frequencies. A lower
// score means the text looks more like ordinary English in this simple model.
double english_frequency_score(const std::string& text);

// Tries every one of the 25 useful shifts. This demonstrates why a tiny key
// space cannot protect information: exhaustion of all keys is inexpensive.
std::vector<CaesarCandidate> caesar_bruteforce_candidates(const std::string& ciphertext);

// Returns the candidate with the best English-frequency score.
CaesarCandidate caesar_break(const std::string& ciphertext);

}  // namespace cryptoedu::classical
