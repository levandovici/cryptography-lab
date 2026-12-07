#!/usr/bin/env python3
"""Validate the repository's Conventional Commit subject format.

Usage:
    python scripts/check_commit_message.py "feat(hashing): add SHA-256 vectors"
    python scripts/check_commit_message.py path/to/COMMIT_EDITMSG
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

TYPES = "feat|fix|docs|test|refactor|build|ci|chore|style|perf"
PATTERN = re.compile(rf"^({TYPES})(\([a-z0-9][a-z0-9-]*\))?: [^.\s].*[^.]$")


def first_meaningful_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return stripped
    return ""


def validate(message: str) -> list[str]:
    subject = first_meaningful_line(message)
    errors: list[str] = []
    if not subject:
        errors.append("missing commit subject")
        return errors
    if len(subject) > 72:
        errors.append("subject is longer than 72 characters")
    if not PATTERN.match(subject):
        errors.append("subject must match: type(optional-scope): imperative summary")
    forbidden = ("generated with", "tool-attribution", "automation-attribution")
    if any(marker in message.lower() for marker in forbidden):
        errors.append("tool attribution is not allowed in commit messages")
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2

    argument = sys.argv[1]
    candidate = Path(argument)
    message = candidate.read_text(encoding="utf-8") if candidate.exists() else argument
    errors = validate(message)
    if errors:
        for error in errors:
            print(f"error: {error}")
        return 1
    print("commit message format is valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
