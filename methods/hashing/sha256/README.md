# SHA-256 educational implementation

## Idea

SHA-256 is a cryptographic hash function. It maps data of arbitrary length to a
fixed 256-bit digest. It is not encryption because there is no key and no
decryption operation.

Important properties include:

- **preimage resistance** — given a digest, finding an input should be hard;
- **second-preimage resistance** — given one input, finding another input with
  the same digest should be hard; and
- **collision resistance** — finding any two inputs with the same digest should
  be hard.

## High-level structure

SHA-256 pads the message, divides it into 512-bit blocks, and processes each
block through a compression function. The compression function uses rotations,
bitwise operations, modular addition, a message schedule, and 64 rounds.

## Implementation boundary

This implementation passes standard test vectors, but it is not constant-time
or hardened. It is written to make the compression function visible to students.

## Classroom questions

1. Why is hashing not encryption?
2. What is the avalanche effect?
3. Why does the message length need to be included in padding?
4. Why can a simple hash be unsafe as a message authentication code?
