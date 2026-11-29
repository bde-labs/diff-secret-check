"""Read unified diff hunks and collect redacted findings."""

import re
import shlex
from typing import NamedTuple

from .rules import find_matches, redact

HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
DIFF = re.compile(r'^diff --git ("(?:\\.|[^"\\])*"|\S+) ("(?:\\.|[^"\\])*"|\S+)$')
UNQUOTED_DIFF = re.compile(r'^diff --git a/(.*) b/(.*)$')


def git_path(value: str) -> str:
    """Decode Git's C-quoted path, or hide a malformed path safely."""
    if not value.startswith('"'):
        return value
    if len(value) < 2 or not value.endswith('"'):
        return '<unreadable-path>'
    raw = bytearray()
    escapes = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
    i = 1
    while i < len(value) - 1:
        char = value[i]
        if char != '\\':
            raw.extend(char.encode('utf-8'))
            i += 1
            continue
        i += 1
        if i >= len(value) - 1:
            return '<unreadable-path>'
        char = value[i]
        if char in escapes:
            raw.append(escapes[char])
            i += 1
        elif i + 2 < len(value) - 1 and re.fullmatch(r'[0-7]{3}', value[i:i+3]):
            byte = int(value[i:i+3], 8)
            if byte > 255:
                return '<unreadable-path>'
            raw.append(byte)
            i += 3
        else:
            return '<unreadable-path>'
    return raw.decode('utf-8', errors='replace')


class Result(NamedTuple):
    findings: list[str]
    suppressed: int


def scan(diff: str) -> Result:
    path = "<unknown>"
    old_path = None
    default_prefixes = False
    rename_to = None
    new_line = old_rem = new_rem = 0
    in_hunk = False
    pending: list[tuple[str, int, str, str]] = []
    secrets: set[str] = set()
    uncertain_paths = False
    suppressed = 0
    lines = diff.split("\n")
    if lines[-1] == "":
        lines.pop()
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if in_hunk and old_rem == 0 and new_rem == 0:
            in_hunk = False
        if not in_hunk:
            header = DIFF.match(line)
            if header:
                old_header = git_path(header.group(1))
                path = git_path(header.group(2))
                default_prefixes = (old_header.startswith('a/') and path.startswith('b/')
                                    and old_header[2:] == path[2:])
                old_path = None
                rename_to = None
                if default_prefixes:
                    path = path[2:]
            elif line.startswith('diff --git '):
                fallback = UNQUOTED_DIFF.match(line)
                default_prefixes = bool(fallback and fallback.group(1) == fallback.group(2))
                path = fallback.group(2) if default_prefixes else '<unreadable-path>'
                old_path = None
                rename_to = None
            elif line.startswith(('rename to ', 'copy to ')):
                rename_to = git_path(line.split(' to ', 1)[1])
            elif line.startswith('--- '):
                old_path = git_path(line[4:].split('\t', 1)[0])
            elif line.startswith("+++ "):
                path = git_path(line[4:].split("\t", 1)[0])
                paired_prefixes = (old_path is not None and old_path.startswith('a/')
                                   and path.startswith('b/') and old_path[2:] == path[2:])
                if rename_to is not None:
                    path = rename_to
                elif path.startswith('b/') and (default_prefixes or paired_prefixes):
                    path = path[2:]
                old_path = None
            else:
                hunk = HUNK.match(line)
                if hunk:
                    old_rem = int(hunk.group(1) if hunk.group(1) is not None else "1")
                    new_line = int(hunk.group(2))
                    new_rem = int(hunk.group(3) if hunk.group(3) is not None else "1")
                    in_hunk = True
            continue
        if line.startswith("\\ No newline at end of file"):
            continue
        if line.startswith("+"):
            matches = find_matches(line[1:])
            secrets.update(match.value for match in matches)
            for match in matches:
                if match.rule == 'generic-secret-assignment' and any(c in match.value for c in ",$'\"\\(){}"):
                    # Shell expansion and syntax can synthesize a value we cannot infer.
                    uncertain_paths = True
                if match.rule == 'generic-secret-assignment' and len(match.value) >= 12:
                    # A captured value can include syntax after a literal. Redact
                    # its prefix too, so that syntax cannot expose the literal in a path.
                    secrets.add(match.value[:12])
                if match.rule == 'generic-secret-assignment' and any(c in match.value for c in "'\"\\"):
                    try:
                        pieces = shlex.split(match.value)
                        if len(pieces) == 1 and pieces[0]:
                            secrets.add(pieces[0])
                            if len(pieces[0]) >= 12:
                                secrets.add(pieces[0][:12])
                    except ValueError:
                        pass
            if "# secret-check: allow" in line:
                suppressed += len(matches)
            else:
                pending.extend((path, new_line, match.rule, match.value) for match in matches)
            new_line += 1
            new_rem -= 1
        elif line.startswith("-"):
            old_rem -= 1
        elif line.startswith(" ") or not line:
            new_line += 1
            old_rem -= 1
            new_rem -= 1
    findings: list[str] = []
    for finding_path, line_number, rule, value in pending:
        if uncertain_paths:
            finding_path = '<redacted-path>'
        path_secrets = secrets | {match.value for match in find_matches(finding_path)}
        for secret in sorted(path_secrets, key=len, reverse=True):
            finding_path = finding_path.replace(secret, "***...")
        finding_path = ''.join(char if char.isprintable() else char.encode('unicode_escape').decode('ascii')
                               for char in finding_path)
        findings.append(f"{finding_path}:{line_number}: {rule}: {redact(value)}")
    return Result(findings, suppressed)
