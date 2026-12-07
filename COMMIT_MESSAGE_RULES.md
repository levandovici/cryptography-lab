# Commit message rules

This repository follows a professional subset of Conventional Commits.

## Format

```text
<type>(<optional scope>): <short imperative summary>

<optional body explaining motivation, context, and consequences>

<optional footer>
```

## Allowed types

| Type       | Use |
|------------|-----|
| `feat`     | A new educational method, example, test capability, or learner-facing feature |
| `fix`      | A correction to code, mathematics, documentation, or examples |
| `docs`     | Documentation-only changes |
| `test`     | Test-only changes |
| `refactor` | Code restructuring without behavior changes |
| `build`    | Build system or dependency changes |
| `ci`       | Continuous integration changes |
| `chore`    | Repository maintenance |
| `style`    | Formatting or non-behavioral style changes |
| `perf`     | Performance improvements that preserve behavior |

## Scopes

Use a method, family, or repository area as the scope when useful:

- `classical`
- `symmetric`
- `hashing`
- `public-key`
- `post-quantum`
- `post-ai`
- `examples`
- `tests`
- `docs`
- `build`

Examples:

```text
feat(post-quantum): add toy module-LWE key encapsulation
docs(post-ai): explain cryptographic agility requirements
test(hashing): add SHA-256 standard test vectors
```

## Subject rules

1. Use imperative mood: write `add`, not `added` or `adds`.
2. Keep the subject at or below 72 characters.
3. Do not end the subject with a period.
4. Use lowercase after the type and scope unless a proper noun is required.
5. Make the subject specific enough to understand in a release note.

## Body rules

Use a body when the reason for the change is not obvious. Explain:

- the student-facing problem or concept;
- why this implementation or explanation was chosen;
- important limitations or security boundaries; and
- follow-up work that is intentionally excluded.

Wrap body lines at approximately 100 characters.

## Footer rules

- Use `Closes: #123` to close an issue.
- Use `Refs: #123` for related issues.
- Use `BREAKING CHANGE:` only when learner-facing APIs or build behavior change.
- Do not include generated-by, co-authored-by automation, or tool-attribution trailers.

## Commit hygiene

- Keep each commit focused on one logical change.
- Do not mix implementation, unrelated refactoring, and generated files in one commit.
- Run the tests before committing implementation changes.
- Never commit private keys, credentials, secrets, or real-world sensitive material.
