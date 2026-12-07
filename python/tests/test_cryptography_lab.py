from __future__ import annotations

import unittest

from cryptography_lab.classical.caesar_cipher import caesar_break, caesar_decrypt, caesar_encrypt
from cryptography_lab.classical.vigenere_cipher import vigenere_decrypt, vigenere_encrypt
from cryptography_lab.common.byte_utils import ascii_bytes
from cryptography_lab.hashing.hmac import hmac_sha256
from cryptography_lab.hashing.sha256 import sha256_text
from cryptography_lab.post_ai.crypto_agility import create_classroom_algorithm_registry
from cryptography_lab.post_ai.hybrid_key_exchange import derive_hybrid_shared_key
from cryptography_lab.post_quantum.lamport_signatures import (
    lamport_generate_keypair,
    lamport_sign_text,
    lamport_verify_text,
)
from cryptography_lab.post_quantum.toy_module_lwe_kem import (
    toy_kem_decapsulate,
    toy_kem_encapsulate,
    toy_kem_generate_keypair,
)
from cryptography_lab.public_key.diffie_hellman import (
    CLASSROOM_PARAMETERS,
    compute_shared_secret,
    private_key_from_seed,
    public_key_from_private,
)
from cryptography_lab.public_key.rsa import rsa_create_keypair, rsa_decrypt, rsa_encrypt, rsa_sign, rsa_verify
from cryptography_lab.symmetric.aes128 import aes128_decrypt_block, aes128_encrypt_block
from cryptography_lab.symmetric.xor_stream_cipher import insecure_xor_stream_crypt, xor_bytes


class ClassicalTests(unittest.TestCase):
    def test_caesar_round_trip_and_break(self) -> None:
        plaintext = "the quick brown fox jumps over the lazy dog several times"
        ciphertext = caesar_encrypt(plaintext, 7)
        self.assertEqual(caesar_decrypt(ciphertext, 7), plaintext)
        self.assertEqual(caesar_break(ciphertext).plaintext, plaintext)

    def test_vigenere_round_trip(self) -> None:
        ciphertext = vigenere_encrypt("attack at dawn", "LEMON")
        self.assertEqual(vigenere_decrypt(ciphertext, "LEMON"), "attack at dawn")


class SymmetricTests(unittest.TestCase):
    def test_aes128_fips197_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        ciphertext = aes128_encrypt_block(plaintext, key)
        self.assertEqual(ciphertext, expected)
        self.assertEqual(aes128_decrypt_block(ciphertext, key), plaintext)

    def test_xor_keystream_reuse_relation(self) -> None:
        first = ascii_bytes("attack at dawn!!")
        second = ascii_bytes("defend the fort!")
        first_cipher = insecure_xor_stream_crypt(first, 99)
        second_cipher = insecure_xor_stream_crypt(second, 99)
        self.assertEqual(xor_bytes(first_cipher, second_cipher), xor_bytes(first, second))


class HashingTests(unittest.TestCase):
    def test_sha256_vectors(self) -> None:
        self.assertEqual(
            sha256_text("").hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            sha256_text("abc").hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_hmac_rfc4231_vector(self) -> None:
        mac = hmac_sha256(bytes([0x0B]) * 20, b"Hi There")
        self.assertEqual(mac.hex(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")


class PublicKeyTests(unittest.TestCase):
    def test_diffie_hellman_agreement(self) -> None:
        alice_private = private_key_from_seed(1, CLASSROOM_PARAMETERS)
        bob_private = private_key_from_seed(2, CLASSROOM_PARAMETERS)
        alice_public = public_key_from_private(alice_private, CLASSROOM_PARAMETERS)
        bob_public = public_key_from_private(bob_private, CLASSROOM_PARAMETERS)
        self.assertEqual(
            compute_shared_secret(alice_private, bob_public, CLASSROOM_PARAMETERS),
            compute_shared_secret(bob_private, alice_public, CLASSROOM_PARAMETERS),
        )

    def test_textbook_rsa_vectors(self) -> None:
        keys = rsa_create_keypair(61, 53, 17)
        ciphertext = rsa_encrypt(65, keys.public_key)
        self.assertEqual(ciphertext, 2790)
        self.assertEqual(rsa_decrypt(ciphertext, keys.private_key), 65)
        self.assertTrue(rsa_verify(65, rsa_sign(65, keys.private_key), keys.public_key))


class PostQuantumTests(unittest.TestCase):
    def test_toy_kem_round_trips(self) -> None:
        for seed in range(20):
            keys = toy_kem_generate_keypair(100 + seed)
            encapsulated = toy_kem_encapsulate(keys.public_key, 200 + seed)
            decapsulated = toy_kem_decapsulate(keys.secret_key, encapsulated.ciphertext)
            self.assertEqual(encapsulated.shared_secret, decapsulated)

    def test_lamport_signature(self) -> None:
        keys = lamport_generate_keypair(123)
        message = "hash based signatures"
        signature = lamport_sign_text(message, keys.private_key)
        self.assertTrue(lamport_verify_text(message, signature, keys.public_key))
        self.assertFalse(lamport_verify_text(message + "!", signature, keys.public_key))


class PostAiTests(unittest.TestCase):
    def test_hybrid_key_derivation(self) -> None:
        keys = toy_kem_generate_keypair(77)
        encapsulated = toy_kem_encapsulate(keys.public_key, 78)
        first = derive_hybrid_shared_key(12, encapsulated.shared_secret, "test context")
        same = derive_hybrid_shared_key(12, encapsulated.shared_secret, "test context")
        different = derive_hybrid_shared_key(12, encapsulated.shared_secret, "other context")
        self.assertEqual(len(first), 32)
        self.assertEqual(first, same)
        self.assertNotEqual(first, different)

    def test_crypto_agility_negotiation(self) -> None:
        registry = create_classroom_algorithm_registry()
        chosen = registry.negotiate(
            ["rsa-2048-textbook", "toy-module-lwe-kem", "x25519-concept"],
            require_quantum_resistant=True,
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen.name, "toy-module-lwe-kem")


if __name__ == "__main__":
    unittest.main()
