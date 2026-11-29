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
    r"(?=(?<![a-z0-9_])(?P<key_quote>['\"]?)[a-z0-9_]*(?:api_?key|secret|token|password|passwd|auth_?token|access_?key|private_?key)\b(?P=key_quote)\s*(?:(?P<colon>:)|=)\s*(?:(?P<value_quote>['\"])(?P<value>[^\r\n'\"\\]{12,})(?P=value_quote)(?(colon)|(?=$|[\s,;)\]}+]))|(?(colon)(?P<colon_value>(?:\\[^\r\n]|[^\s'\"\\])(?:\\[^\r\n]|[^\r\n\\]){10,4095})|(?P<equal_value>(?:\\[^\r\n]|\"(?:\\[^\r\n]|[^\"\\\r\n])*\"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s'\"\\;|&<>]){1,4096}))))",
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
    quoted_spans: list[tuple[int, int]] = []
    for found in GENERIC.finditer(line):
        if any(left <= found.start() < right for left, right in quoted_spans):
            continue
        group = next(name for name in ("value", "colon_value", "equal_value") if found.group(name) is not None)
        start, end = found.span(group)
        value = found.group(group)
        if group == "value":
            quoted_spans.append((start, end))
        if group != "value":
            prefix = line[:found.start()]
            if group == 'colon_value':
                value = re.split(r'\s+#', value, maxsplit=1)[0].rstrip()
            if found.group("colon") and prefix.rfind('{') > prefix.rfind('}'):
                value = re.split(r''',(?=\s*(?:[A-Za-z_][A-Za-z0-9_]*|"[A-Za-z_][A-Za-z0-9_]*"|'[A-Za-z_][A-Za-z0-9_]*')\s*:)''', value, maxsplit=1)[0]
                value = value.rstrip(',')
                if not re.fullmatch(r'\$\{[A-Za-z_][A-Za-z0-9_]*\}', value):
                    value = value.rstrip(',;}')
            end = start + len(value)
            if (len(value) < 12
                    or (group == 'equal_value' and re.fullmatch(r'\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}),?', value))):
                continue
        if not any((start, end) == (left, right) for left, right in spans):
            matches.append(Match("generic-secret-assignment", value))
    return matches
