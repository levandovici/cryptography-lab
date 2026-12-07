# Crypto agility

## Idea

Crypto agility is the ability to replace cryptographic algorithms, parameters,
or protocol versions without redesigning an entire system. It is an engineering
property, not a cryptographic primitive.

Agility requires:

- an inventory of cryptographic algorithms and keys;
- clear ownership and migration plans;
- configuration or protocol support for replacements;
- test vectors and interoperability tests;
- defenses against downgrade attacks; and
- removal of deprecated algorithms.

## Why it matters in post-AI engineering

AI systems can rapidly generate or modify code, but plausible generated code is
not proof of cryptographic correctness. Organizations need inventories, review
processes, reproducible tests, and standards-based migration paths more than
they need custom algorithms.

## Implementation boundary

The registry in this folder is a tiny teaching model. Real negotiation protocols
must authenticate algorithm choices and transcript state. Simply selecting the
first mutually supported algorithm can be dangerous if attackers can alter the
negotiation.

## Classroom questions

1. Why is migration often an inventory problem before it is a coding problem?
2. Why can supporting more algorithms increase attack surface?
3. How should deprecated algorithms be removed?
4. Why does agility not mean accepting every algorithm a peer proposes?
