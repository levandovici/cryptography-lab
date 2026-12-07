#include "methods/post_ai/crypto_agility/crypto_agility.h"

#include <utility>

namespace cryptoedu::postai {

void AlgorithmRegistry::add_algorithm(AlgorithmInfo algorithm) {
    algorithms_.push_back(std::move(algorithm));
}

std::optional<AlgorithmInfo> AlgorithmRegistry::find(const std::string& name) const {
    for (const auto& algorithm : algorithms_) {
        if (algorithm.name == name) {
            return algorithm;
        }
    }
    return std::nullopt;
}

const std::vector<AlgorithmInfo>& AlgorithmRegistry::algorithms() const {
    return algorithms_;
}

std::optional<AlgorithmInfo> AlgorithmRegistry::negotiate(
    const std::vector<std::string>& peer_preference_order,
    bool require_quantum_resistant) const {
    for (const std::string& peer_name : peer_preference_order) {
        const auto local_algorithm = find(peer_name);
        if (!local_algorithm.has_value()) {
            continue;
        }
        if (local_algorithm->classification == AlgorithmClass::deprecated) {
            continue;
        }
        if (require_quantum_resistant && !is_quantum_resistant_choice(*local_algorithm)) {
            continue;
        }
        return local_algorithm;
    }
    return std::nullopt;
}

AlgorithmRegistry create_classroom_algorithm_registry() {
    AlgorithmRegistry registry;
    registry.add_algorithm({"rsa-2048-textbook", AlgorithmClass::deprecated, false, 112});
    registry.add_algorithm({"x25519-concept", AlgorithmClass::classical, true, 128});
    registry.add_algorithm({"toy-module-lwe-kem", AlgorithmClass::post_quantum, false, 32});
    registry.add_algorithm({"hybrid-x25519-plus-ml-kem-concept", AlgorithmClass::hybrid, true, 128});
    return registry;
}

bool is_quantum_resistant_choice(const AlgorithmInfo& algorithm) {
    return algorithm.classification == AlgorithmClass::post_quantum ||
           algorithm.classification == AlgorithmClass::hybrid;
}

}  // namespace cryptoedu::postai
