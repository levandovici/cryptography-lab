# Post-AI cryptography notes

## Definition used in this repository

"Post-AI cryptography" is not a standardized cryptographic category. Here it
means engineering cryptography for a world where AI systems increasingly help
write, review, analyze, and attack software.

AI does not change mathematical proofs by itself, but it can accelerate:

- code auditing and vulnerability discovery;
- protocol misuse discovery;
- implementation translation between languages;
- side-channel experiment analysis;
- phishing and social engineering; and
- large-scale migration work.

## Sensible post-AI design principles

1. **Do not use AI output as cryptographic authority.** Generated code can be
   syntactically correct and cryptographically wrong.
2. **Prefer standardized constructions.** Standards concentrate expert review.
3. **Use crypto agility carefully.** Systems must be able to migrate, but
   negotiation must prevent downgrade attacks.
4. **Use hybrid key establishment during migration.** A classical secret and a
   post-quantum secret can be combined so both must be broken.
5. **Maintain a cryptographic inventory.** You cannot migrate algorithms you
   do not know you use.
6. **Increase operational assurance.** Test vectors, reproducible builds,
   dependency review, and side-channel testing matter more as generated code
   becomes easier to produce.
7. **Protect metadata and keys operationally.** AI-assisted attacks often target
   the easiest implementation or human weakness rather than the mathematics.

## What is implemented here

- `crypto_agility` demonstrates a tiny algorithm registry and safe negotiation
  concepts.
- `hybrid_key_exchange` demonstrates combining a finite-field Diffie-Hellman
  secret with a toy post-quantum KEM secret.

Both are educational and deliberately small.
