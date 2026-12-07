"""Lamport one-time hash-based signatures."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography_lab.hashing.sha256 import sha256

LamportPrivateKey = list[tuple[bytes, bytes]]
LamportPublicKey = list[tuple[bytes, bytes]]
LamportSignature = list[bytes]


@dataclass(frozen=True)
class LamportKeyPair:
    private_key: LamportPrivateKey
    public_key: LamportPublicKey


def _deterministic_bytes(seed: int, length: int) -> bytes:
    """Expand a seed deterministically so classroom examples are reproducible."""
    output = bytearray()
    counter = 0
    while len(output) < length:
        input_bytes = seed.to_bytes(8, "big") + counter.to_bytes(8, "big")
        output.extend(sha256(input_bytes))
        counter += 1
    return bytes(output[:length])


def _digest_bit(digest: bytes, bit_index: int) -> int:
    return (digest[bit_index // 8] >> (7 - bit_index % 8)) & 1


def lamport_generate_keypair(seed: int) -> LamportKeyPair:
    """Generate a one-time Lamport key pair.

    Every digest bit has two secret blocks: one representing bit 0 and one
    representing bit 1. The public blocks are hashes of the secret blocks.
    """
    deterministic = _deterministic_bytes(seed, 256 * 2 * 32)
    private_key: LamportPrivateKey = []
    public_key: LamportPublicKey = []
    offset = 0
    for _ in range(256):
        zero_secret = deterministic[offset:offset + 32]
        one_secret = deterministic[offset + 32:offset + 64]
        offset += 64
        private_key.append((zero_secret, one_secret))
        public_key.append((sha256(zero_secret), sha256(one_secret)))
    return LamportKeyPair(private_key, public_key)


def lamport_sign(message: bytes, private_key: LamportPrivateKey) -> LamportSignature:
    """Reveal one preimage for each bit of SHA-256(message).

    A Lamport key is one-time. Signing two different messages with the same key
    can reveal enough blocks for an attacker to forge signatures.
    """
    digest = sha256(message)
    return [private_key[bit_index][_digest_bit(digest, bit_index)] for bit_index in range(256)]


def lamport_verify(message: bytes, signature: LamportSignature, public_key: LamportPublicKey) -> bool:
    """Hash every revealed block and compare it with the selected public block."""
    if len(signature) != 256 or len(public_key) != 256:
        return False
    digest = sha256(message)
    for bit_index in range(256):
        selected = _digest_bit(digest, bit_index)
        if sha256(signature[bit_index]) != public_key[bit_index][selected]:
            return False
    return True


def lamport_sign_text(message: str, private_key: LamportPrivateKey) -> LamportSignature:
    return lamport_sign(message.encode("utf-8"), private_key)


def lamport_verify_text(message: str, signature: LamportSignature, public_key: LamportPublicKey) -> bool:
    return lamport_verify(message.encode("utf-8"), signature, public_key)
