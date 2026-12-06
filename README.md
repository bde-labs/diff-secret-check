# diff-secret-check

Scan added lines in a unified diff offline for hardcoded tokens, keys, and suspicious secret assignments.

[![Checks](https://github.com/bde-labs/diff-secret-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/diff-secret-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.10+, standard library only):

```sh
# Run without installing
git diff | uvx --from git+https://github.com/bde-labs/diff-secret-check diff-secret-check -

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/diff-secret-check
diff-secret-check changes.diff

# Or clone and run on bundled samples
git clone https://github.com/bde-labs/diff-secret-check.git && cd diff-secret-check
python3 -B -m diff_secret_check.cli samples/clean.diff
git diff | python3 -B -m diff_secret_check.cli -
bash check
```

Example output on `samples/clean.diff` (exits `0`):

```text
Summary: 0 hit(s), 0 suppressed
```

Example output on `samples/aws-key.diff` (exits `1`):

```text
config:1: aws-access-key-id: AKIA...
Summary: 1 hit(s), 0 suppressed
```

## Behavior and rules

- Each finding includes its file, new line number, rule, and redacted preview.
- Add `# secret-check: allow` to an added line to suppress its findings. The summary counts findings and suppressed matches.
- Unquoted assignments are ambiguous across languages. The generic rule treats code references as possible secrets when it cannot distinguish them from literal values. Review and suppress a known safe reference with the allow marker.
- An assignment containing a token inside a longer value produces both findings. The longer value is needed to redact any matching path.
- When a detected generic assignment contains shell expansion or ambiguous syntax, finding paths are hidden. Such syntax can construct a secret that cannot be safely inferred from the diff.
- Paths retain an ambiguous `b/` component when the diff does not establish that Git added it as a prefix.

## Exit codes

- `0`: no findings
- `1`: one or more findings
- `2`: invalid arguments or input read error

## Scope and non-goals

This tool uses pattern matching only. A clean result is not proof that a diff is clean. Reverting a leak does not rotate a leaked key.

## Contributing

Bug reports, fixtures, and questions are welcome via [GitHub Issues](https://github.com/bde-labs/diff-secret-check/issues) and [GitHub Discussions](https://github.com/bde-labs/diff-secret-check/discussions). Run `bash check` before opening a pull request.
