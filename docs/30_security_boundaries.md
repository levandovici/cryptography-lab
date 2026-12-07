# Security boundaries

## Constant-time implementation

Real cryptographic implementations avoid branches and memory access patterns
that depend on secrets. This repository uses direct arithmetic and ordinary
standard-library containers for clarity. Those choices can leak timing or cache
information on real hardware.

## Randomness

Real cryptography requires a cryptographically secure random number generator
provided by the operating system. Some educational examples use deterministic
or simple randomness so behavior can be repeated and explained.

## Key sizes and parameters

Several examples use small numbers so students can print and understand them.
Small parameters are trivially breakable and must not be used operationally.

## Padding and modes

- Raw RSA is not secure encryption.
- A block cipher needs a secure mode.
- Real systems generally prefer authenticated encryption with associated data.
- Key establishment must include authentication or an attacker can perform a
  man-in-the-middle attack.

## Standards

The toy lattice KEM demonstrates concepts but does not implement a standard.
Use current standardized algorithms through reviewed libraries when building
real systems.

## Classroom activity

For each method, identify:

1. what secret must be protected;
2. what the attacker is allowed to know;
3. whether the implementation is constant-time;
4. whether key generation uses secure randomness;
5. whether authentication is present; and
6. what standardized replacement should be used in production.
