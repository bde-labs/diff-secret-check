"""Credential patterns and redacted previews."""

import re
from typing import NamedTuple


class Match(NamedTuple):
    rule: str
    value: str


SPECIFIC = (
    ("private-key-header", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{10,}\b")),
    ("slack-token", re.compile(r"\bxox(?:b|p|a|r|s)-[A-Za-z0-9-]{10,}\b")),
)
GENERIC = re.compile(
    r"(?<![a-z0-9_])(?P<key_quote>['\"]?)[a-z0-9_]*(?:api_?key|secret|token|password|passwd|auth_?token|access_?key|private_?key)\b(?P=key_quote)\s*[:=]\s*(?P<value_quote>['\"])(?P<value>[^\r\n'\"\\]{12,})(?P=value_quote)",
    re.IGNORECASE,
)


def redact(value: str) -> str:
    prefix = value[:4] if len(value) > 4 else "***"
    return ''.join(char if char.isprintable() else char.encode('unicode_escape').decode('ascii')
                   for char in prefix) + "..."


def find_matches(line: str) -> list[Match]:
    matches: list[Match] = []
    spans: list[tuple[int, int]] = []
    for name, pattern in SPECIFIC:
        for found in pattern.finditer(line):
            matches.append(Match(name, found.group()))
            spans.append(found.span())
    for found in GENERIC.finditer(line):
        start, end = found.span("value")
        if not any(start <= left and right <= end for left, right in spans):
            matches.append(Match("generic-secret-assignment", found.group("value")))
    return matches
