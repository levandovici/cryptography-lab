#pragma once

#include <optional>
#include <string>
#include <vector>

namespace cryptoedu::postai {

enum class AlgorithmClass {
    classical,
    post_quantum,
    hybrid,
    deprecated
};

struct AlgorithmInfo {
    std::string name;
    AlgorithmClass classification;
    bool standardized;
    int approximate_security_bits;
};

// A tiny algorithm inventory. Inventories are an essential migration tool:
// organizations cannot replace algorithms they have not identified.
class AlgorithmRegistry {
public:
    void add_algorithm(AlgorithmInfo algorithm);
    std::optional<AlgorithmInfo> find(const std::string& name) const;
    const std::vector<AlgorithmInfo>& algorithms() const;

    // Walks the peer's preference order and selects the first acceptable local
    // algorithm. When require_quantum_resistant is true, classical algorithms
    // are not accepted. Real protocol negotiation must also authenticate the
    // negotiation to prevent downgrade attacks.
    std::optional<AlgorithmInfo> negotiate(
        const std::vector<std::string>& peer_preference_order,
        bool require_quantum_resistant) const;

private:
    std::vector<AlgorithmInfo> algorithms_;
};

AlgorithmRegistry create_classroom_algorithm_registry();
bool is_quantum_resistant_choice(const AlgorithmInfo& algorithm);

}  // namespace cryptoedu::postai
