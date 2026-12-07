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

key_pair = toy_kem_generate_keypair(42)
encapsulation = toy_kem_encapsulate(key_pair.public_key, 1000)
decapsulated = toy_kem_decapsulate(key_pair.secret_key, encapsulation.ciphertext)

print("Toy module-LWE key encapsulation")
print(f"  encapsulated secret: {encapsulation.shared_secret.hex()}")
print(f"  decapsulated secret: {decapsulated.hex()}")
print(f"  secrets agree:       {'yes' if encapsulation.shared_secret == decapsulated else 'no'}")
print("  security note:       toy algebra only, not ML-KEM\n")

lamport_keys = lamport_generate_keypair(77)
message = "post-quantum signatures can rely on hash functions"
signature = lamport_sign_text(message, lamport_keys.private_key)

print("Lamport one-time hash-based signature")
print(f"  original message verifies: {'yes' if lamport_verify_text(message, signature, lamport_keys.public_key) else 'no'}")
print(f"  modified message verifies: {'yes' if lamport_verify_text(message + '!', signature, lamport_keys.public_key) else 'no'}")
print(f"  signature blocks:          {len(signature)} x 32 bytes")
print("\nLesson: post-quantum systems use different assumptions and have different costs.")
