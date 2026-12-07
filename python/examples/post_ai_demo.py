from cryptography_lab.post_ai.crypto_agility import create_classroom_algorithm_registry
from cryptography_lab.post_ai.hybrid_key_exchange import derive_hybrid_shared_key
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

alice_private = private_key_from_seed(501, CLASSROOM_PARAMETERS)
bob_private = private_key_from_seed(502, CLASSROOM_PARAMETERS)
alice_public = public_key_from_private(alice_private, CLASSROOM_PARAMETERS)
bob_public = public_key_from_private(bob_private, CLASSROOM_PARAMETERS)
alice_dh = compute_shared_secret(alice_private, bob_public, CLASSROOM_PARAMETERS)
bob_dh = compute_shared_secret(bob_private, alice_public, CLASSROOM_PARAMETERS)

kem_keys = toy_kem_generate_keypair(900)
encapsulated = toy_kem_encapsulate(kem_keys.public_key, 901)
decapsulated = toy_kem_decapsulate(kem_keys.secret_key, encapsulated.ciphertext)
alice_hybrid = derive_hybrid_shared_key(alice_dh, decapsulated, "classroom file transfer v1")
bob_hybrid = derive_hybrid_shared_key(bob_dh, decapsulated, "classroom file transfer v1")

print("Hybrid key establishment concept")
print(f"  classical secrets agree: {'yes' if alice_dh == bob_dh else 'no'}")
print(f"  post-quantum secrets agree: {'yes' if encapsulated.shared_secret == decapsulated else 'no'}")
print(f"  hybrid key:               {alice_hybrid.hex()}")
print(f"  hybrid keys agree:        {'yes' if alice_hybrid == bob_hybrid else 'no'}\n")

registry = create_classroom_algorithm_registry()
chosen = registry.negotiate(
    ["rsa-2048-textbook", "toy-module-lwe-kem", "x25519-concept"],
    require_quantum_resistant=True,
)
print("Crypto-agility negotiation")
print(f"  selected: {chosen.name if chosen else 'none'}")
print("  deprecated RSA choice was rejected before a quantum-resistant choice.")
print("\nLesson: migration requires inventory, authenticated negotiation, review, and agility.")
