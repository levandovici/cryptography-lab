# Contributing

Thank you for helping improve an educational cryptography repository.

## Educational-first rule

Every implementation must optimize for understandable mathematics and clear
security boundaries before performance or cleverness. Code that is shorter but
harder for a student to understand is usually not an improvement.

## Before contributing

1. Read `SECURITY.md` and the warning in `README.md`.
2. Read `COMMIT_MESSAGE_RULES.md`.
3. Build and run the tests locally.
4. Keep contributions non-commercial and educational under `LICENSE.md`.

## Implementation requirements

A new cryptographic method should include:

- a method folder under the correct family in `methods/`;
- a short `README.md` explaining the idea, the mathematics, and the limitations;
- a readable C++ implementation with explanatory comments;
- a matching pure-Python implementation in `python/cryptography_lab` when the
  method belongs to both language tracks;
- at least one test vector or behavioral test; and
- an example or a clear connection to an existing example.

## Cryptographic honesty

Do not present simplified constructions as standardized algorithms. If a
construction is inspired by a standard but simplified, name it clearly, for
example `toy_module_lwe_kem`, and explain exactly what was removed.

## Pull request checklist

- [ ] The change is educational and non-commercial.
- [ ] The security warning is preserved or strengthened.
- [ ] Tests pass.
- [ ] New examples compile.
- [ ] Comments explain the concept to a beginning student.
- [ ] Commit messages follow `COMMIT_MESSAGE_RULES.md`.
