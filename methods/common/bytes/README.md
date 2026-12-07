# Byte utilities

These helpers convert, print, concatenate, and generate byte strings. They are
not cryptographic algorithms. They exist because cryptographic specifications
normally operate on bytes rather than text.

## Lessons

1. Text, bytes, and hexadecimal are different representations.
2. Test vectors are usually written in hexadecimal.
3. Concatenating values in key derivation requires unambiguous encoding.
4. Randomness is an implementation dependency, not a minor detail.

The random-byte helper is suitable only for classroom demonstrations. Production
systems use the operating system's cryptographic randomness API and carefully
protect key material in memory.
