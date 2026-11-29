# diff-secret-check

Scan added lines in a unified diff offline with Python 3:

```sh
python3 -B -m diff_secret_check.cli changes.diff
git diff | python3 -B -m diff_secret_check.cli -
```

Each finding includes its file, new line number, rule, and redacted preview. Add `# secret-check: allow` to an added line to suppress its findings. The summary counts findings and suppressed matches. Exit codes are 0 for no findings, 1 for findings, and 2 for input errors.

Paths retain an ambiguous `b/` component when the diff does not establish that Git added it as a prefix.

This tool uses pattern matching only. A clean result is not proof that a diff is clean. Reverting a leak does not rotate a leaked key.

Run `bash check` to run the tests and scan the clean sample.
