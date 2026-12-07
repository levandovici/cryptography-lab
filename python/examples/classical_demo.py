from cryptography_lab.classical.caesar_cipher import caesar_break, caesar_encrypt
from cryptography_lab.classical.vigenere_cipher import vigenere_decrypt, vigenere_encrypt

lesson_text = "Cryptography protects meaning, not just letters."

caesar_ciphertext = caesar_encrypt(lesson_text, 11)
recovered = caesar_break(caesar_ciphertext)

print("Caesar cipher")
print(f"  plaintext:  {lesson_text}")
print(f"  ciphertext: {caesar_ciphertext}")
print(f"  brute-force shift guess: {recovered.shift}")
print(f"  brute-force plaintext:   {recovered.plaintext}\n")

key = "LEMON"
vigenere_ciphertext = vigenere_encrypt(lesson_text, key)
print("Vigenere cipher")
print(f"  key:        {key}")
print(f"  ciphertext: {vigenere_ciphertext}")
print(f"  decrypted:  {vigenere_decrypt(vigenere_ciphertext, key)}")
print("\nLesson: small and repeating key spaces are inexpensive to attack.")
