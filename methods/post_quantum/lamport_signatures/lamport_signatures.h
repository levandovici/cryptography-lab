#pragma once

#include "methods/hashing/sha256/sha256.h"

#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace cryptoedu::postquantum {

using LamportSecretBlock = cryptoedu::hashing::Sha256Digest;
using LamportSecretPair = std::array<LamportSecretBlock, 2>;
using LamportPrivateKey = std::array<LamportSecretPair, 256>;
using LamportPublicKey = std::array<LamportSecretPair, 256>;
using LamportSignature = std::array<LamportSecretBlock, 256>;

struct LamportKeyPair {
    LamportPrivateKey private_key;
    LamportPublicKey public_key;
};

// Deterministically generates a one-time Lamport key pair for reproducible
// lessons. Reusing a Lamport private key for two different messages can expose
// enough secret blocks for an attacker to forge additional signatures.
LamportKeyPair lamport_generate_keypair(std::uint64_t seed);

// Signs a message by revealing one secret preimage for each bit of SHA-256(message).
LamportSignature lamport_sign(
    std::span<const std::uint8_t> message,
    const LamportPrivateKey& private_key);

// Verifies that hashing every revealed block produces the public-key block
// selected by the corresponding message-digest bit.
bool lamport_verify(
    std::span<const std::uint8_t> message,
    const LamportSignature& signature,
    const LamportPublicKey& public_key);

LamportSignature lamport_sign_text(std::string_view message, const LamportPrivateKey& private_key);
bool lamport_verify_text(std::string_view message, const LamportSignature& signature, const LamportPublicKey& public_key);

}  // namespace cryptoedu::postquantum
