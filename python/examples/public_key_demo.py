from cryptography_lab.public_key.diffie_hellman import (
    CLASSROOM_PARAMETERS,
    compute_shared_secret,
    private_key_from_seed,
    public_key_from_private,
)
from cryptography_lab.public_key.rsa import rsa_create_keypair, rsa_decrypt, rsa_encrypt, rsa_sign, rsa_verify

alice_private = private_key_from_seed(1001, CLASSROOM_PARAMETERS)
bob_private = private_key_from_seed(2002, CLASSROOM_PARAMETERS)
alice_public = public_key_from_private(alice_private, CLASSROOM_PARAMETERS)
bob_public = public_key_from_private(bob_private, CLASSROOM_PARAMETERS)
alice_shared = compute_shared_secret(alice_private, bob_public, CLASSROOM_PARAMETERS)
bob_shared = compute_shared_secret(bob_private, alice_public, CLASSROOM_PARAMETERS)

print("Diffie-Hellman with tiny classroom parameters")
print(f"  Alice public: {alice_public}")
print(f"  Bob public:   {bob_public}")
print(f"  Alice shared: {alice_shared}")
print(f"  Bob shared:   {bob_shared}\n")

keys = rsa_create_keypair(61, 53, 17)
message = 65
ciphertext = rsa_encrypt(message, keys.public_key)
signature = rsa_sign(message, keys.private_key)

print("Textbook RSA with tiny primes")
print(f"  modulus:    {keys.public_key.modulus}")
print(f"  ciphertext: {ciphertext}")
print(f"  decrypted:  {rsa_decrypt(ciphertext, keys.private_key)}")
print(f"  signature verifies: {'yes' if rsa_verify(message, signature, keys.public_key) else 'no'}")
print("\nLesson: Shor's algorithm threatens the hardness assumptions behind these systems.")
