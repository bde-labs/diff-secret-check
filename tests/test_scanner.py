import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from diff_secret_check.cli import main
from diff_secret_check.rules import find_matches, redact
from diff_secret_check.scanner import scan


class ScannerTests(unittest.TestCase):
    def test_github_token_families_outside_assignments(self) -> None:
        for kind in 'pousr':
            token = 'gh' + kind + '_' + 'FAKE' * 5
            with self.subTest(kind=kind):
                result = scan('+++ config\n@@ -0,0 +1 @@\n+export VALUE=' + token + '\n')
                self.assertEqual(result.findings, ['config:1: github-token: gh' + kind + '_...'])

    def test_real_git_diff_no_prefix_preserves_b_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['git', 'init', '-q', directory], check=True)
            path = Path(directory) / 'b' / 'config'
            path.parent.mkdir()
            path.write_text('AKIAIOSFODNN7EXAMPLE\n')
            subprocess.run(['git', '-C', directory, 'add', 'b/config'], check=True)
            for args in (['--no-prefix'], []):
                diff = subprocess.check_output(['git', '-C', directory, 'diff', '--cached', *args], text=True)
                self.assertEqual(scan(diff).findings, ['b/config:1: aws-access-key-id: AKIA...'])

    def test_ambiguous_standalone_header_preserves_path(self) -> None:
        diff = '+++ b/config\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n'
        self.assertEqual(scan(diff).findings, ['b/config:1: aws-access-key-id: AKIA...'])

    def test_real_git_rename_and_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['git', 'init', '-q', directory], check=True)
            old = Path(directory) / 'a' / 'config'
            old.parent.mkdir()
            old.write_text('ordinary line\n' * 12)
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            subprocess.run(['git', '-C', directory, '-c', 'user.name=Example', '-c',
                            'user.email=example@invalid', 'commit', '-qm', 'initial'], check=True)
            new = Path(directory) / 'b' / 'config'
            new.parent.mkdir()
            old.rename(new)
            with new.open('a') as output:
                output.write('AKIAIOSFODNN7EXAMPLE\n')
            spaced = Path(directory) / 'b' / 'new file'
            spaced.write_text('AKIAIOSFODNN7EXAMPLE\n')
            subprocess.run(['git', '-C', directory, 'add', '-A'], check=True)
            for args in (['--no-prefix'], []):
                diff = subprocess.check_output(['git', '-C', directory, 'diff', '--cached', '-M', *args], text=True)
                self.assertEqual(scan(diff).findings, ['b/config:13: aws-access-key-id: AKIA...',
                                                       'b/new file:1: aws-access-key-id: AKIA...'])

    def test_real_git_copy_with_and_without_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['git', 'init', '-q', directory], check=True)
            original = Path(directory) / 'a' / 'config'
            original.parent.mkdir()
            original.write_text('ordinary line\n' * 12)
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            subprocess.run(['git', '-C', directory, '-c', 'user.name=Example', '-c',
                            'user.email=example@invalid', 'commit', '-qm', 'initial'], check=True)
            copied = Path(directory) / 'b' / 'config'
            copied.parent.mkdir()
            copied.write_text(original.read_text() + 'AKIAIOSFODNN7EXAMPLE\n')
            subprocess.run(['git', '-C', directory, 'add', '.'], check=True)
            for args in (['--no-prefix'], []):
                diff = subprocess.check_output(['git', '-C', directory, 'diff', '--cached',
                                                '-C', '--find-copies-harder', *args], text=True)
                self.assertIn('copy to ', diff)
                self.assertEqual(scan(diff).findings, ['b/config:13: aws-access-key-id: AKIA...'])
    def test_git_quoted_paths_are_decoded_before_secret_redaction(self) -> None:
        path = r'"b/password=\"obviously-fake-secret-value\""'
        diff = f'+++ {path}\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n'
        result = scan(diff)
        self.assertNotIn('obviously-fake-secret-value', result.findings[0])
        self.assertIn('password=', result.findings[0])
        self.assertTrue(result.findings[0].startswith('b/'))
        octal = r'"b/caf\303\251.txt"'
        self.assertEqual(scan(f'+++ {octal}\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n').findings[0].split(':')[0], 'b/café.txt')

    def test_malformed_quoted_path_is_not_disclosed(self) -> None:
        result = scan('+++ "b/password=secret\\q"\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n')
        self.assertTrue(result.findings[0].startswith('<unreadable-path>:'))

    def test_decoded_control_characters_are_escaped(self) -> None:
        result = scan(r'+++ "b/evil\n\033[2J.txt"' + '\n@@ -0,0 +1 @@\n+AKIAIOSFODNN7EXAMPLE\n')
        self.assertTrue(result.findings[0].startswith(r'b/evil\n\x1b[2J.txt:'))
        self.assertNotIn('\n', result.findings[0])
        self.assertNotIn('\x1b', result.findings[0])

    def test_secret_preview_escapes_terminal_controls(self) -> None:
        for control, escaped in (('\x1b', r'\x1b'), ('\t', r'\t'),
                                 ('\x80', r'\x80'), ('\u202e', r'\u202e')):
            with self.subTest(control=control):
                diff = f'+++ b/config\n@@ -0,0 +1 @@\n+password="{control}[2Jabcdefghijk"\n'
                finding = scan(diff).findings[0]
                self.assertEqual(finding, f'b/config:1: generic-secret-assignment: {escaped}[2J...')
                self.assertNotIn(control, finding)

    def test_quoted_keys_detect_generic_secrets_and_preserve_deduplication(self) -> None:
        for key in ('"password"', "'api_key'", 'password'):
            with self.subTest(key=key):
                diff = f'+++ b/config.json\n@@ -0,0 +1 @@\n+{key}: "obviously-fake-password"\n'
                self.assertEqual(scan(diff).findings,
                                 ['b/config.json:1: generic-secret-assignment: obvi...'])
        self.assertEqual([m.rule for m in find_matches('"token": "ghp_FAKEFAKEFAKEFAKE"')],
                         ['github-token'])
        self.assertEqual(find_matches('"password\': "obviously-fake-password"'), [])

    def test_unquoted_config_and_shell_assignments(self) -> None:
        value = 'synthetic' + '-secret-value'
        for assignment in (f'password={value}', f'password: {value}',
                           f'export AWS_SECRET_ACCESS_KEY={value} # note',
                           f'{{"api_key": {value}, other: 1}}'):
            with self.subTest(assignment=assignment):
                matches = find_matches(assignment)
                self.assertEqual([(m.rule, m.value) for m in matches],
                                 [('generic-secret-assignment', value)])
                diff = f'+++ config\n@@ -0,0 +1 @@\n+{assignment}\n'
                self.assertEqual(scan(diff).findings,
                                 ['config:1: generic-secret-assignment: synt...'])
                self.assertNotIn(value, scan(diff).findings[0])

    def test_short_unquoted_values_do_not_trigger(self) -> None:
        self.assertEqual(find_matches('password=short # some-long-comment'), [])

    def test_unquoted_shell_values_can_contain_punctuation(self) -> None:
        for value in ('synthetic#secret-value', 'synthetic,secret-value'):
            self.assertEqual(find_matches('password=' + value)[0].value, value)

    def test_unquoted_variable_and_function_references_are_not_secrets(self) -> None:
        for line in ('token=${SYNTHETIC_TOKEN}', 'password=$SYNTHETIC_PASSWORD',
                     'token=$SYNTHETIC_TOKEN,'):
            self.assertEqual(find_matches(line), [])

    def test_separate_shell_assignments_are_scanned_and_redacted(self) -> None:
        secret = 'synthetic-secret-value'
        line = 'password=short;token="' + secret + '"'
        self.assertEqual([(m.rule, m.value) for m in find_matches(line)],
                         [('generic-secret-assignment', secret)])
        line = 'password=' + secret + ';echo ok'
        self.assertEqual(find_matches(line)[0].value, secret)
        line = 'password=' + secret + ', user=1'
        self.assertEqual(find_matches(line)[0].value, secret + ',')
        diff = f'+++ b/{secret}\n@@ -0,0 +1 @@\n+{line}\n'
        self.assertNotIn(secret, scan(diff).findings[0])

    def test_shell_literal_may_contain_assignment_like_comma(self) -> None:
        value = 'abcdefghijk,user=secretvalue'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password={value}\n'
        result = scan(diff)
        self.assertTrue(result.findings)
        self.assertTrue(all(value not in f for f in result.findings))

    def test_assignment_nested_in_function_reference_is_scanned(self) -> None:
        secret = 'synthetic-secret-value'
        matches = find_matches('password=resolve(token="' + secret + '")')
        self.assertIn(('generic-secret-assignment', secret), [(m.rule, m.value) for m in matches])

    def test_mixed_quoted_secret_is_redacted_from_path(self) -> None:
        value = 'synthetic-secret-' + 'value'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password=synthetic-secret-"value"\n'
        finding = scan(diff).findings[0]
        self.assertNotIn(value, finding)
        self.assertTrue(finding.startswith('<redacted-path>:'))

    def test_mixed_quoted_secret_with_spaces_is_redacted(self) -> None:
        value = 'abcdef ghijklmnop'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password=abc"def ghi"jklmnop\n'
        self.assertTrue(find_matches('password=abc"def ghi"jklmnop'))
        self.assertNotIn(value, scan(diff).findings[0])

    def test_syntax_after_secret_does_not_expose_path(self) -> None:
        value = 'synthetic-secret-value'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password={value})\n'
        self.assertNotIn(value, scan(diff).findings[0])

    def test_shell_control_operators_separate_assignments(self) -> None:
        value = 'synthetic-secret-value'
        token = 'ghp_' + 'FAKE' * 5
        for suffix in ('|cat', '&&token=' + token):
            diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password={value}{suffix}\n'
            result = scan(diff)
            self.assertTrue(any('generic-secret-assignment' in f for f in result.findings))
            self.assertTrue(all(value not in f for f in result.findings))

    def test_generic_value_containing_specific_token_is_redacted(self) -> None:
        token = 'ghp_' + 'FAKE' * 5
        value = 'synthetic-prefix-' + token
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password={value}\n'
        result = scan(diff)
        self.assertTrue(any('generic-secret-assignment' in f for f in result.findings))
        self.assertTrue(all(value not in f and 'synthetic-prefix-' not in f for f in result.findings))

    def test_shell_fallback_never_exposes_its_literal_in_path(self) -> None:
        value = 'synthetic-secret-value'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+password=${{CONFIG:-{value}}}\n'
        self.assertTrue(scan(diff).findings[0].startswith('<redacted-path>:'))
        self.assertNotIn(value, scan(diff).findings[0])

    def test_mixed_assignment_inside_expansion_hides_path(self) -> None:
        value = 'abcdefghijklmnopqrstuv'
        diff = f'+++ b/{value}\n@@ -0,0 +1 @@\n+echo ${{password=abc"defghijklmnopqrstuv"}}\n'
        self.assertTrue(scan(diff).findings[0].startswith('<redacted-path>:'))

    def test_quoted_value_followed_by_expression_is_detected(self) -> None:
        for suffix in ('+suffix', '.strip()'):
            line = '{"password": "abcdefghijklmnop"' + suffix + '}'
            self.assertEqual([m.value for m in find_matches(line)], ['abcdefghijklmnop'])

    def test_unquoted_shell_value_can_start_with_quotes_or_escape(self) -> None:
        for assignment in ('password="abc"defghijklmnop', r'password=\!abcdefghijklmnop'):
            with self.subTest(assignment=assignment):
                self.assertTrue(find_matches(assignment))

    def test_many_assignments_complete(self) -> None:
        line = '{' + ','.join('token: synthetic-secret-value' for _ in range(600)) + '}'
        self.assertEqual(len(find_matches(line)), 600)

    def test_no_duplicate_generic_assignment_inside_quoted_value(self) -> None:
        line = 'password="literal token=abcdefghijklmnop"'
        self.assertEqual([m.value for m in find_matches(line)], ['literal token=abcdefghijklmnop'])

    def test_inline_mapping_separates_adjacent_secrets(self) -> None:
        password = 'synthetic-password-value'
        token = 'ghp_' + 'FAKE' * 5
        matches = find_matches('{password: ' + password + ', "token": ' + token + '}')
        self.assertEqual({(m.rule, m.value) for m in matches},
                         {('generic-secret-assignment', password), ('github-token', token)})

    def test_unquoted_yaml_and_shell_punctuation(self) -> None:
        for line, value in (('password: abcdefghijk}', 'abcdefghijk}'),
                            ('password: abcdef;ghijklmn', 'abcdef;ghijklmn'),
                            ('password: short secretvalue # note', 'short secretvalue'),
                            ('password: examplelongvalue[123]', 'examplelongvalue[123]'),
                            ('password: process.abcdefghijklmnop', 'process.abcdefghijklmnop'),
                            (r'password: \abcdefghijklmnop', r'\abcdefghijklmnop'),
                            ('password: $abcdefghijklmnop', '$abcdefghijklmnop'),
                            ("password: abc'defghijklmnop", "abc'defghijklmnop"),
                            ('password=abc"defghijklmnop"', 'abc"defghijklmnop"'),
                            ('password=${CONFIG:-supersecretvalue123}', '${CONFIG:-supersecretvalue123}'),
                            ('password=abcdefghijklm(nop)', 'abcdefghijklm(nop)'),
                            (r'password=abcdefghijk\!', r'abcdefghijk\!')):
            self.assertEqual(find_matches(line)[0].value, value)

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
            "b/new:8: aws-access-key-id: AKIA...",
            "b/second:4: aws-access-key-id: AKIA...",
            "b/fallback:9: aws-access-key-id: AKIA...",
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
        self.assertEqual(result.findings, ["b/config:3: github-token: ghp_..."])
        self.assertEqual(len(find_matches('token="fakeprefix-ghp_FAKEFAKEFAKEFAKE"')), 2)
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
            self.assertEqual(out, "b/test:1: aws-access-key-id: AKIA...\nSummary: 1 hit(s), 0 suppressed\n")
            self.assertNotIn(fake, out + err)
            self.assertEqual(err, "")
        self.assertEqual(self.run_cli([], b"\xff\n"), (0, "Summary: 0 hit(s), 0 suppressed\n", ""))
        self.assertEqual(self.run_cli(["samples/clean.diff"]), (0, "Summary: 0 hit(s), 0 suppressed\n", ""))

    def test_unicode_separator_in_added_line(self) -> None:
        diff = "+++ b/test\n@@ -0,0 +1 @@\n+prefix\u0085AKIAIOSFODNN7EXAMPLE\n"
        self.assertEqual(self.run_cli([], diff), (
            1, "b/test:1: aws-access-key-id: AKIA...\nSummary: 1 hit(s), 0 suppressed\n", ""
        ))

    def test_secrets_in_paths_are_redacted(self) -> None:
        fake = "AKIAIOSFODNN7EXAMPLE"
        generic = "obviously-fake-secret-value"
        diff = (f"+++ b/{fake}/{generic}\n@@ -0,0 +1,2 @@\n"
                f"+{fake}\n+password=\"{generic}\"\n")
        code, out, err = self.run_cli([], diff)
        self.assertEqual(code, 1)
        self.assertEqual(out, "b/***.../***...:1: aws-access-key-id: AKIA...\n"
                         "b/***.../***...:2: generic-secret-assignment: obvi...\n"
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
