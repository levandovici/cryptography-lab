# Examples

Each example is a small C++ program that prints the values students normally
hide behind library interfaces. Python counterparts live in `python/examples`. Printed secrets are acceptable here only because the
parameters and seeds are classroom material.

## Programs

- `classical_demo` — Caesar and Vigenere ciphers plus brute-force intuition;
- `symmetric_demo` — AES-128 test vector and XOR keystream reuse;
- `public_key_demo` — small Diffie-Hellman and textbook RSA operations;
- `post_quantum_demo` — toy lattice KEM and Lamport signatures; and
- `post_ai_demo` — hybrid key derivation and algorithm negotiation.

## Discussion prompt

After each run, ask: what does the attacker know, what must remain secret, and
which real-world control is missing from the demonstration?
