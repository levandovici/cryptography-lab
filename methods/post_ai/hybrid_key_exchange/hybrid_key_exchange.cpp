#include "methods/post_ai/hybrid_key_exchange/hybrid_key_exchange.h"

#include "methods/common/bytes/bytes.h"
#include "methods/hashing/sha256/sha256.h"

namespace cryptoedu::postai {

std::vector<std::uint8_t> derive_hybrid_shared_key(
    std::uint64_t classical_diffie_hellman_secret,
    const cryptoedu::postquantum::ToySharedSecret& post_quantum_secret,
    std::string_view application_context) {
    // Domain separation prevents the same input bytes from being interpreted as
    // valid key material in an unrelated protocol. Length prefixes make the
    // encoding unambiguous when variable-length context strings are present.
    std::vector<std::uint8_t> kdf_input;
    const std::string_view domain = "crypto-education-hybrid-v1";
    cryptoedu::common::append_u64_big_endian(kdf_input, domain.size());
    kdf_input.insert(kdf_input.end(), domain.begin(), domain.end());

    cryptoedu::common::append_u64_big_endian(kdf_input, classical_diffie_hellman_secret);
    cryptoedu::common::append_u64_big_endian(kdf_input, post_quantum_secret.size());
    kdf_input.insert(kdf_input.end(), post_quantum_secret.begin(), post_quantum_secret.end());

    cryptoedu::common::append_u64_big_endian(kdf_input, application_context.size());
    kdf_input.insert(kdf_input.end(), application_context.begin(), application_context.end());

    const auto digest = cryptoedu::hashing::sha256(kdf_input);
    return {digest.begin(), digest.end()};
}

}  // namespace cryptoedu::postai
