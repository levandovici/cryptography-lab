# AES-128 educational implementation

## Idea

AES is a symmetric block cipher: the same secret key encrypts and decrypts.
AES-128 operates on 16-byte blocks using ten rounds of transformations.

Each round combines:

1. **SubBytes** — nonlinear substitution through the S-box;
2. **ShiftRows** — movement of bytes across state rows;
3. **MixColumns** — linear mixing inside each column; and
4. **AddRoundKey** — XOR with a round key.

The final round omits MixColumns.

## Why the design works conceptually

Substitution creates nonlinearity. Row shifting and column mixing spread local
changes through the state. Round keys make the transformation depend on the
secret key. Repeating these operations creates diffusion and confusion.

## Implementation boundary

This implementation follows the AES-128 test vector from FIPS-197 and is useful
for learning the algorithm. It is not constant-time and does not provide a mode
of operation. It encrypts one block only.

Real applications should not use raw block encryption. They should use an
authenticated encryption construction such as AES-GCM from a reviewed library.

## Classroom questions

1. Why are nonlinear substitutions necessary?
2. What does diffusion mean?
3. Why does a correct block cipher still need a secure mode?
4. Why can table lookups be dangerous on real hardware?
