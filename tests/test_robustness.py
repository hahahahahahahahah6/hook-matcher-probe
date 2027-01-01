import json
import os
import subprocess
import sys
import tempfile
import unittest

from hook_matcher_probe import analyze as A
from hook_matcher_probe import semantics as S


def group(matcher='Bash', hooks=None):
    return {'matcher': matcher, 'hooks': hooks if hooks is not None else [{'type': 'command'}]}


def report(g):
    return A.analyze_settings({'hooks': {'PreToolUse': [g]}})


class Robustness(unittest.TestCase):
    def test_literal_names(self):
        for name in ('mcp__my-server__deploy', 'mcp__lab__run.tests'):
            self.assertEqual(A.analyze_matcher('PreToolUse', name)[0].severity, 'warn')
            self.assertEqual(A.analyze_matcher('PreToolUse', name, [name])[0].severity, 'ok')
            self.assertEqual(A.analyze_matcher('PreToolUse', name + '|Bash')[0].severity, 'warn')
        self.assertEqual(A.analyze_matcher('PreToolUse', 'unknown.name')[0].severity, 'never')
        self.assertEqual(S.classify_matcher('mcp__lab__.*')[0], 'regex')
        self.assertEqual(S.classify_matcher('Bash.*')[0], 'regex')
        self.assertEqual(A.analyze_matcher('PreToolUse', 'Bash*')[0].severity, 'warn')

    def test_bad_shapes(self):
        for value in (1, [], {}, True):
            self.assertTrue(report(group(value)).errors)
            self.assertEqual(A.analyze_matcher('PreToolUse', value)[0].severity, 'error')
            self.assertEqual(A.explain_matcher(value)[0].severity, 'error')
            self.assertTrue(report(group(hooks=[{'type': 'command', 'if': value}])).errors)
        for value in ('bad', {}):
            self.assertTrue(report(group(hooks=value)).errors)
        self.assertTrue(report(group(hooks=['bad'])).errors)
        self.assertEqual(A.analyze_matcher('PreToolUse', 'Bash', [[], {}, 1])[0].severity, 'ok')

    def test_hook_types(self):
        for value in ('command', 'http', 'mcp_tool', 'prompt', 'agent'):
            self.assertFalse(report(group(hooks=[{'type': value}])).warns)
        for value in ('unknown', [], None):
            self.assertTrue(report(group(hooks=[{'type': value}])).warns)

    def test_regex_and_open_domain(self):
        self.assertEqual(A.explain_matcher('(?<name>Bash)')[0].severity, 'ok')
        for value in (r'\p{L}+', r'\P{Letter}+'):
            self.assertEqual(A.explain_matcher(value)[0].severity, 'warn')
        for value in ('', '*', None):
            self.assertEqual(A.analyze_matcher('SubagentStart', value)[0].severity, 'ok')
        for value in ('Bash*', r'\p{L}+', 'custom'):
            self.assertEqual(A.analyze_matcher('SubagentStart', value)[0].severity, 'warn')
        self.assertEqual(A.analyze_matcher('SubagentStart', '[')[0].severity, 'never')

    def test_alternatives(self):
        for value in ('Edit|', '|Edit'):
            f = A.explain_matcher(value)[0]
            self.assertEqual(f.severity, 'warn')
            self.assertIn('empty alternative', f.reason)
        for value, trimmed in (('Edit | Write', 'Edit|Write'), (' Edit ', 'Edit')):
            f = A.explain_matcher(value)[0]
            self.assertEqual(f.severity, 'never')
            self.assertIn(trimmed, f.suggestion)
        self.assertEqual(A.explain_matcher('Edit|Edit')[0].matched, ['Edit'])

    def test_disable(self):
        for value, text in ((True, 'dormant'), ('true', 'not a boolean')):
            r = A.analyze_settings({'disableAllHooks': value, 'hooks': {}})
            self.assertTrue(any(text in f.reason for f in r.warns))

    def test_cli(self):
        def run(*args, input=None):
            return subprocess.run([sys.executable, '-m', 'hook_matcher_probe', *args], input=input, text=True, capture_output=True)
        data = json.dumps({'hooks': {'PreToolUse': [group()]}})
        self.assertEqual(run('-', input='\ufeff' + data).returncode, 0)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8-sig', delete=False) as f:
            f.write(data)
            path = f.name
        try:
            self.assertEqual(run(path).returncode, 0)
        finally:
            os.unlink(path)
        self.assertEqual(run('--version').stdout.strip(), '0.2.0')
        self.assertEqual(run('--version').returncode, 0)
        self.assertEqual(run('explain', 'nope').returncode, 1)
        self.assertEqual(run('explain', 'Bash').returncode, 0)
        self.assertEqual(run('explain', 'Bash', '--event', 'bad').returncode, 1)


if __name__ == '__main__':
    unittest.main()
