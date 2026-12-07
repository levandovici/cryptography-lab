from cryptography_lab.common.byte_utils import ascii_bytes
from cryptography_lab.symmetric.aes128 import aes128_decrypt_block, aes128_encrypt_block
from cryptography_lab.symmetric.xor_stream_cipher import insecure_xor_stream_crypt, xor_bytes

key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
ciphertext = aes128_encrypt_block(plaintext, key)

print("AES-128 single block")
print(f"  key:        {key.hex()}")
print(f"  plaintext:  {plaintext.hex()}")
print(f"  ciphertext: {ciphertext.hex()}")
print(f"  decrypted:  {aes128_decrypt_block(ciphertext, key).hex()}\n")

first_plaintext = ascii_bytes("attack at dawn!!")
second_plaintext = ascii_bytes("defend the fort!")
first_ciphertext = insecure_xor_stream_crypt(first_plaintext, 123456789)
second_ciphertext = insecure_xor_stream_crypt(second_plaintext, 123456789)
ciphertext_xor = xor_bytes(first_ciphertext, second_ciphertext)
plaintext_xor = xor_bytes(first_plaintext, second_plaintext)

print("Reused XOR keystream failure")
print(f"  ciphertext XOR: {ciphertext_xor.hex()}")
print(f"  plaintext XOR:  {plaintext_xor.hex()}")
print(f"  values agree without key: {'yes' if ciphertext_xor == plaintext_xor else 'no'}")
print("\nLesson: primitives are not complete systems; modes, nonces, and authentication matter.")
