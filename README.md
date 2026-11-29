# diff-secret-check

Scan added lines in a unified diff offline with Python 3:

```sh
python3 -B -m diff_secret_check.cli changes.diff
git diff | python3 -B -m diff_secret_check.cli -
```

Each finding includes its file, new line number, rule, and redacted preview. Add `# secret-check: allow` to an added line to suppress its findings. The summary counts findings and suppressed matches. Exit codes are 0 for no findings, 1 for findings, and 2 for input errors.

Unquoted assignments are ambiguous across languages. The generic rule treats code references as possible secrets when it cannot distinguish them from literal values. Review and suppress a known safe reference with the allow marker.

An assignment containing a token inside a longer value produces both findings. The longer value is needed to redact any matching path.

When a detected generic assignment contains shell expansion or ambiguous syntax, finding paths are hidden. Such syntax can construct a secret that cannot be safely inferred from the diff.

Paths retain an ambiguous `b/` component when the diff does not establish that Git added it as a prefix.

This tool uses pattern matching only. A clean result is not proof that a diff is clean. Reverting a leak does not rotate a leaked key.

Run `bash check` to run the tests and scan the clean sample.
