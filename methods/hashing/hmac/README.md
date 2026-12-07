# HMAC-SHA-256

## Idea

A message authentication code (MAC) proves that a message was created by someone
who knows a shared secret key and that the message was not modified.

HMAC combines a hash function with a secret key using two different padded key
variants:

```text
HMAC(key, message) = H((key' XOR opad) || H((key' XOR ipad) || message))
```

For SHA-256, `H` is SHA-256 and the block size is 64 bytes.

## Why not use `hash(key || message)`?

Merkle-Damgard hashes have structural properties that make naive constructions
difficult to reason about and vulnerable in some settings. HMAC wraps the hash
in a way that separates inner and outer processing.

## Implementation boundary

This implementation passes an RFC 4231 test vector. Equality checking in the
test is ordinary comparison because this is not production code. Real MAC
verification should use constant-time comparison.

## Classroom questions

1. What security property does a MAC add that encryption alone may not provide?
2. Why are the inner and outer pads different?
3. Why should verification avoid early-exit comparisons in production?
