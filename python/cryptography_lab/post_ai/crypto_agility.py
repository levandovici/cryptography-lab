"""Tiny crypto-agility registry used for migration lessons."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class AlgorithmClass(Enum):
    CLASSICAL = "classical"
    POST_QUANTUM = "post_quantum"
    HYBRID = "hybrid"
    DEPRECATED = "deprecated"


@dataclass(frozen=True)
class AlgorithmInfo:
    name: str
    classification: AlgorithmClass
    standardized: bool
    approximate_security_bits: int


def is_quantum_resistant_choice(algorithm: AlgorithmInfo) -> bool:
    return algorithm.classification in {AlgorithmClass.POST_QUANTUM, AlgorithmClass.HYBRID}


class AlgorithmRegistry:
    """A small algorithm inventory; migration begins with knowing what is used."""

    def __init__(self) -> None:
        self._algorithms: list[AlgorithmInfo] = []

    @property
    def algorithms(self) -> tuple[AlgorithmInfo, ...]:
        return tuple(self._algorithms)

    def add_algorithm(self, algorithm: AlgorithmInfo) -> None:
        self._algorithms.append(algorithm)

    def find(self, name: str) -> AlgorithmInfo | None:
        return next((algorithm for algorithm in self._algorithms if algorithm.name == name), None)

    def negotiate(self, peer_preference_order: list[str], require_quantum_resistant: bool) -> AlgorithmInfo | None:
        """Select the first mutually acceptable non-deprecated algorithm.

        Real protocol negotiation must authenticate the transcript. Otherwise an
        attacker may remove stronger choices and cause a downgrade attack.
        """
        for name in peer_preference_order:
            algorithm = self.find(name)
            if algorithm is None or algorithm.classification == AlgorithmClass.DEPRECATED:
                continue
            if require_quantum_resistant and not is_quantum_resistant_choice(algorithm):
                continue
            return algorithm
        return None


def create_classroom_algorithm_registry() -> AlgorithmRegistry:
    registry = AlgorithmRegistry()
    registry.add_algorithm(AlgorithmInfo("rsa-2048-textbook", AlgorithmClass.DEPRECATED, False, 112))
    registry.add_algorithm(AlgorithmInfo("x25519-concept", AlgorithmClass.CLASSICAL, True, 128))
    registry.add_algorithm(AlgorithmInfo("toy-module-lwe-kem", AlgorithmClass.POST_QUANTUM, False, 32))
    registry.add_algorithm(AlgorithmInfo("hybrid-x25519-plus-ml-kem-concept", AlgorithmClass.HYBRID, True, 128))
    return registry
