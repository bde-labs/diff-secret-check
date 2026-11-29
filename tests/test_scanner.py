import contextlib
import io
import unittest
from unittest.mock import patch

from diff_secret_check.cli import main
from diff_secret_check.rules import find_matches, redact
from diff_secret_check.scanner import scan


class ScannerTests(unittest.TestCase):
    def test_git_quoted_paths_are_decoded_before_secret_redaction(self) -> None:
        path = r'"b/password=\"obviously-fake-secret-value\""'
        diff = f'+++ {path}\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n'
        result = scan(diff)
        self.assertNotIn('obviously-fake-secret-value', result.findings[0])
        self.assertIn('password=', result.findings[0])
        self.assertFalse(result.findings[0].startswith('b/'))
        octal = r'"b/caf\303\251.txt"'
        self.assertEqual(scan(f'+++ {octal}\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n').findings[0].split(':')[0], 'café.txt')

    def test_malformed_quoted_path_is_not_disclosed(self) -> None:
        result = scan('+++ "b/password=secret\\q"\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n')
        self.assertTrue(result.findings[0].startswith('<unreadable-path>:'))

    def test_decoded_control_characters_are_escaped(self) -> None:
        result = scan(r'+++ "b/evil\n\033[2J.txt"' + '\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n')
        self.assertTrue(result.findings[0].startswith(r'evil\n\x1b[2J.txt:'))
        self.assertNotIn('\n', result.findings[0])
        self.assertNotIn('\x1b', result.findings[0])

    def test_secret_preview_escapes_terminal_controls(self) -> None:
        for control, escaped in (('\x1b', r'\x1b'), ('\t', r'\t'),
                                 ('\x80', r'\x80'), ('\u202e', r'\u202e')):
            with self.subTest(control=control):
                diff = f'+++ b/config\n@@ -0,0 +1 @@\n+password="{control}[2Jabcdefghijk"\n'
                finding = scan(diff).findings[0]
                self.assertEqual(finding, f'config:1: generic-secret-assignment: {escaped}[2J...')
                self.assertNotIn(control, finding)

    def test_quoted_keys_detect_generic_secrets_and_preserve_deduplication(self) -> None:
        for key in ('"password"', "'api_key'", 'password'):
            with self.subTest(key=key):
                diff = f'+++ b/config.json\n@@ -0,0 +1 @@\n+{key}: "obviously-fake-password"\n'
                self.assertEqual(scan(diff).findings,
                                 ['config.json:1: generic-secret-assignment: obvi...'])
        self.assertEqual([m.rule for m in find_matches('"token": "ghp_FAKEFAKEFAKEFAKE"')],
                         ['github-token'])
        self.assertEqual(find_matches('"password\': "obviously-fake-password"'), [])

    def test_samples_and_exact_output(self) -> None:
        cases = {
            "private-key": "key.txt:1: private-key-header: ----...",
            "aws-key": "config:1: aws-access-key-id: AKIA...",
            "github-token": "config:1: github-token: ghp_...",
            "hf-token": "config:1: huggingface-token: hf_F...",
            "slack-token": "config:1: slack-token: xoxb...",
            "generic-assignment": "config:1: generic-secret-assignment: obvi...",
        }
        for sample, expected in cases.items():
            with self.subTest(sample=sample):
                with open(f"samples/{sample}.diff", encoding="utf-8") as stream:
                    data = stream.read()
                result = scan(data)
                self.assertEqual(result.findings, [expected])
                self.assertEqual(result.suppressed, 0)
        for sample in ("clean", "binary-rename"):
            with open(f"samples/{sample}.diff", encoding="utf-8") as stream:
                self.assertEqual(scan(stream.read()).findings, [])
        with open("samples/allow-marker.diff", encoding="utf-8") as stream:
            self.assertEqual(scan(stream.read()).suppressed, 1)

    def test_hunks_headers_and_line_numbers(self) -> None:
        fake = "AKIAIOSFODNN7EXAMPLE"
        diff = (f"diff --git a/old b/new\n--- a/old\n+++ b/new\tdate\n"
                f"@@ -3,3 +7,3 @@\n {fake}\n-{fake}\n+{fake}\n context\n"
                "\\ No newline at end of file\n+++ b/second\n"
                f"@@ -0,0 +4,1 @@\n+{fake}\n"
                f"diff --git a/x b/fallback\n@@ -1 +9 @@\n-{fake}\n+{fake}\n")
        self.assertEqual(scan(diff).findings, [
            "new:8: aws-access-key-id: AKIA...",
            "second:4: aws-access-key-id: AKIA...",
            "fallback:9: aws-access-key-id: AKIA...",
        ])

    def test_deleted_target_and_empty_context(self) -> None:
        diff = "--- a/a\n+++ /dev/null\n@@ -1,2 +1,2 @@\n\n-old\n+hf_FAKEFAKEFAKE\n"
        self.assertEqual(scan(diff).findings, ["/dev/null:2: huggingface-token: hf_F..."])

    def test_allow_and_specific_deduplication(self) -> None:
        diff = ('+++ b/config\n@@ -0,0 +1,3 @@\n'
                '+token="ghp_FAKEFAKEFAKEFAKE" # secret-check: allow\n'
                '+token="ordinary-fake-value" # secret-check: allow\n'
                '+token="ghp_FAKEFAKEFAKEFAKE"\n')
        result = scan(diff)
        self.assertEqual(result.suppressed, 2)
        self.assertEqual(result.findings, ["config:3: github-token: ghp_..."])
        self.assertEqual(len(find_matches('token="fakeprefix-ghp_FAKEFAKEFAKEFAKE"')), 1)
        self.assertEqual(redact("1234"), "***...")
        self.assertEqual(redact("12345"), "1234...")


class CliTests(unittest.TestCase):
    def run_cli(self, args: list[str], data: str | bytes = "") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        source = io.BytesIO(data) if isinstance(data, bytes) else io.StringIO(data)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(args, stdin=source)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_stdin_and_redaction(self) -> None:
        fake = "AKIAIOSFODNN7EXAMPLE"
        diff = f"+++ b/test\n@@ -0,0 +1 @@\n+{fake}\n"
        for args in ([], ["-"]):
            code, out, err = self.run_cli(args, diff)
            self.assertEqual(code, 1)
            self.assertEqual(out, "test:1: aws-access-key-id: AKIA...\nSummary: 1 hit(s), 0 suppressed\n")
            self.assertNotIn(fake, out + err)
            self.assertEqual(err, "")
        self.assertEqual(self.run_cli([], b"\xff\n"), (0, "Summary: 0 hit(s), 0 suppressed\n", ""))
        self.assertEqual(self.run_cli(["samples/clean.diff"]), (0, "Summary: 0 hit(s), 0 suppressed\n", ""))

    def test_unicode_separator_in_added_line(self) -> None:
        diff = "+++ b/test\n@@ -0,0 +1 @@\n+prefix\u0085AKIAIOSFODNN7EXAMPLE\n"
        self.assertEqual(self.run_cli([], diff), (
            1, "test:1: aws-access-key-id: AKIA...\nSummary: 1 hit(s), 0 suppressed\n", ""
        ))

    def test_secrets_in_paths_are_redacted(self) -> None:
        fake = "AKIAIOSFODNN7EXAMPLE"
        generic = "obviously-fake-secret-value"
        diff = (f"+++ b/{fake}/{generic}\n@@ -0,0 +1,2 @@\n"
                f"+{fake}\n+password=\"{generic}\"\n")
        code, out, err = self.run_cli([], diff)
        self.assertEqual(code, 1)
        self.assertEqual(out, "***.../***...:1: aws-access-key-id: AKIA...\n"
                         "***.../***...:2: generic-secret-assignment: obvi...\n"
                         "Summary: 2 hit(s), 0 suppressed\n")
        self.assertNotIn(fake, out + err)
        self.assertNotIn(generic, out + err)

    def test_errors_have_no_stdout(self) -> None:
        for args in (["missing-file"], ["samples"], ["--bad"], ["one", "two"]):
            with self.subTest(args=args):
                code, out, err = self.run_cli(args)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("error:"))
        with patch("builtins.open", side_effect=PermissionError("private details")):
            code, out, err = self.run_cli(["unreadable"])
            self.assertEqual((code, out, err), (2, "", "error: unable to read input\n"))


if __name__ == "__main__":
    unittest.main()
