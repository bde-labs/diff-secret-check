"""Read unified diff hunks and collect redacted findings."""

import re
from typing import NamedTuple

from .rules import find_matches, redact

HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
DIFF = re.compile(r"^diff --git a/.* b/(.*)$")


class Result(NamedTuple):
    findings: list[str]
    suppressed: int


def scan(diff: str) -> Result:
    path = "<unknown>"
    new_line = old_rem = new_rem = 0
    in_hunk = False
    pending: list[tuple[str, int, str, str]] = []
    secrets: set[str] = set()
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
                path = header.group(1)
            elif line.startswith("+++ "):
                path = line[4:].split("\t", 1)[0]
                if path.startswith("b/"):
                    path = path[2:]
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
        path_secrets = secrets | {match.value for match in find_matches(finding_path)}
        for secret in sorted(path_secrets, key=len, reverse=True):
            finding_path = finding_path.replace(secret, "***...")
        findings.append(f"{finding_path}:{line_number}: {rule}: {redact(value)}")
    return Result(findings, suppressed)
