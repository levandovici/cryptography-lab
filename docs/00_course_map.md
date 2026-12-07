# Course map

## Language tracks

The course is bilingual:

- the **C++20 track** lives in `methods/`, `examples/`, and `tests/`; and
- the **Python track** lives in `python/cryptography_lab`, `python/examples`,
  and `python/tests`.

Students should first understand a concept in either language, then compare the
two implementations. C++ makes memory layout, integer width, and systems-level
costs more visible. Python makes mathematical control flow shorter and easier
to experiment with. Neither implementation is production-hardened.

## Module 1: why cryptography is difficult

- confidentiality, integrity, authenticity, and non-repudiation;
- attackers can observe, modify, replay, and sometimes choose messages;
- security must remain even when the algorithm is public.

## Module 2: classical ciphers

Study:

- Caesar substitution;
- Vigenere polyalphabetic substitution;
- frequency analysis.

Questions:

1. Why does a larger key than Caesar still fail?
2. What information leaks through letter frequency?
3. Why should keys not be reused or predictable?

## Module 3: symmetric cryptography

Study:

- block ciphers and rounds;
- AES substitution-permutation structure;
- stream-cipher keystream reuse failure.

Questions:

1. Why is encryption alone not the same as authentication?
2. Why must real encryption use a mode such as GCM or an AEAD construction?
3. What happens if a nonce repeats?

## Module 4: hashes and authentication

Study:

- SHA-256 padding and compression;
- avalanche effect;
- HMAC and message authentication.

Questions:

1. Why is a hash not encryption?
2. Why is `hash(key || message)` not a safe MAC design in general?
3. What does collision resistance mean?

## Module 5: public-key cryptography

Study:

- modular exponentiation;
- Diffie-Hellman key agreement;
- RSA keys, encryption, and signatures.

Questions:

1. What does the discrete logarithm assumption say?
2. Why does textbook RSA need secure padding before real use?
3. How are encryption and signatures different?

## Module 6: post-quantum cryptography

Study:

- Shor's algorithm at a high level;
- why RSA and discrete-logarithm systems are vulnerable;
- lattice noise and the module-learning-with-errors idea;
- hash-based signatures.

Questions:

1. Why does adding controlled noise help lattice cryptography?
2. Why must noise be small enough for correct decryption?
3. Why is a Lamport private key one-time only?

## Module 7: post-AI engineering

Post-AI cryptography is not a formal algorithm family. Treat it as a migration
and assurance discipline:

- keep an inventory of algorithms and key sizes;
- prefer standardized, reviewed algorithms;
- make algorithms replaceable through crypto agility;
- use hybrid key establishment during the post-quantum transition;
- monitor standards and implementation guidance; and
- avoid custom cryptography even if AI tools generate plausible code.

Questions:

1. Can AI-generated cryptographic code be trusted without review?
2. Why does algorithm negotiation create downgrade risks?
3. Why is migration often harder than implementing the algorithm?

## Module 8: bilingual implementation comparison

Choose one method, such as AES-128 or the toy lattice KEM, and compare the C++
and Python implementations.

Questions:

1. Which language makes integer size and overflow behavior more visible?
2. Which language makes the mathematical structure easier to read?
3. Why can the same algorithm be correct in one implementation and leaked
   through side channels in another?
4. Why are matching test vectors essential when maintaining implementations in
   multiple languages?
