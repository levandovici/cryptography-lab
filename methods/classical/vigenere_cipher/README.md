# Vigenere cipher

## Idea

The Vigenere cipher uses a repeating alphabetic key. Each key letter selects a
Caesar shift. If the key is `LEMON`, then `L` means shift 11, `E` means shift 4,
`M` means shift 12, and so on.

## Mathematical view

For plaintext letter position `p[i]` and key letter position `k[i]`:

```text
C[i] = (p[i] + k[i]) mod 26
P[i] = (C[i] - k[i]) mod 26
```

The key index repeats: `k[i] = key[i mod key_length]`.

## Why it fails

The cipher is stronger than Caesar because one plaintext letter does not always
map to the same ciphertext letter. However, key repetition creates structure.
Once the key length is estimated, the ciphertext can be separated into groups
that each behave like a Caesar cipher.

## Classroom questions

1. What does the key length reveal?
2. Why does repeating a key create statistical structure?
3. What changed historically when computers became fast enough to test patterns?

## Security status

Completely insecure for real confidentiality. It is valuable because it shows
why adding complexity does not automatically produce security.
