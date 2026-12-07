#pragma once

#include "methods/post_quantum/toy_module_lwe_kem/toy_module_lwe_kem.h"

#include <cstdint>
#include <string_view>
#include <vector>

namespace cryptoedu::postai {

// Combines a classical Diffie-Hellman integer with a post-quantum KEM secret.
// The context string binds the key to a protocol and application. Real systems
// should use a standardized KDF such as HKDF rather than this minimal teaching
// construction.
std::vector<std::uint8_t> derive_hybrid_shared_key(
    std::uint64_t classical_diffie_hellman_secret,
    const cryptoedu::postquantum::ToySharedSecret& post_quantum_secret,
    std::string_view application_context);

}  // namespace cryptoedu::postai
