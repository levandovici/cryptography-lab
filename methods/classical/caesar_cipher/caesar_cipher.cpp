#include "methods/classical/caesar_cipher/caesar_cipher.h"

#include <algorithm>
#include <cmath>
#include <cctype>
#include <stdexcept>
#include <utility>

namespace cryptoedu::classical {
namespace {

int positive_modulo(int value, int modulus) {
    const int remainder = value % modulus;
    return remainder < 0 ? remainder + modulus : remainder;
}

char shift_letter(char character, int shift) {
    if (character >= 'a' && character <= 'z') {
        return static_cast<char>('a' + positive_modulo(character - 'a' + shift, 26));
    }
    if (character >= 'A' && character <= 'Z') {
        return static_cast<char>('A' + positive_modulo(character - 'A' + shift, 26));
    }
    return character;
}

}  // namespace

std::string caesar_encrypt(std::string plaintext, int shift) {
    for (char& character : plaintext) {
        character = shift_letter(character, shift);
    }
    return plaintext;
}

std::string caesar_decrypt(std::string ciphertext, int shift) {
    return caesar_encrypt(std::move(ciphertext), -shift);
}

double english_frequency_score(const std::string& text) {
    // Frequencies are percentages for letters A-Z in ordinary English prose.
    constexpr double expected[26] = {
        8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0,
        0.2, 0.8, 4.0, 2.4, 6.7, 7.5, 1.9, 0.1, 6.0,
        6.3, 9.1, 2.8, 1.0, 2.4, 0.2, 2.0, 0.1
    };

    std::size_t observed[26] = {};
    std::size_t letter_count = 0;
    for (const unsigned char raw_character : text) {
        const char character = static_cast<char>(std::tolower(raw_character));
        if (character >= 'a' && character <= 'z') {
            ++observed[character - 'a'];
            ++letter_count;
        }
    }

    if (letter_count == 0) {
        return 1'000'000.0;
    }

    // Chi-square style scoring: large differences between expected and observed
    // frequencies are penalized more strongly than small differences.
    double score = 0.0;
    for (std::size_t index = 0; index < 26; ++index) {
        const double expected_count = static_cast<double>(letter_count) * expected[index] / 100.0;
        const double difference = static_cast<double>(observed[index]) - expected_count;
        score += (difference * difference) / std::max(expected_count, 0.01);
    }
    return score;
}

std::vector<CaesarCandidate> caesar_bruteforce_candidates(const std::string& ciphertext) {
    std::vector<CaesarCandidate> candidates;
    candidates.reserve(25);
    for (int shift = 1; shift < 26; ++shift) {
        std::string plaintext = caesar_decrypt(ciphertext, shift);
        candidates.push_back({shift, plaintext, english_frequency_score(plaintext)});
    }
    return candidates;
}

CaesarCandidate caesar_break(const std::string& ciphertext) {
    auto candidates = caesar_bruteforce_candidates(ciphertext);
    if (candidates.empty()) {
        throw std::invalid_argument("no Caesar candidates were generated");
    }
    return *std::min_element(candidates.begin(), candidates.end(), [](const auto& left, const auto& right) {
        return left.english_score < right.english_score;
    });
}

}  // namespace cryptoedu::classical
