"""Full-repository scan CLI: real Semgrep on a small fixture tree that is written, scanned and never executed."""
import errno
import inspect
import json
import os
import random
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import scan_repo
from analyzers import semgrep_runner as runner

ROOT = Path(__file__).resolve().parent.parent

# path: source. Each file would leave a marker if anything ever ran it.
PROJECT = {
    'server.js': "require('fs').writeFileSync('EXECUTED', '');\nconst total = eval(req.body.preTax);",
    'routes/redirect.ts': 'export const go = (req, res) => res.redirect(req.query.url);',
    'tools/report.py': "open('EXECUTED', 'w')\nimport os\nos.popen('ls')",
    'test/routes.test.js': 'eval(fixture);',          # high severity in test code: P2
    'src/ok.mjs': 'export const add = (a, b) => a + b;',
    # Never listed or scanned.
    'node_modules/pkg/index.js': 'eval(code);',
    'web/vendor/lib.js': 'eval(code);',
    'dist/bundle.js': 'eval(code);',
    'build/out.js': 'eval(code);',
    'coverage/lcov-report/sorter.js': 'eval(code);',
    '.git/hooks/pre-commit.js': 'eval(code);',
    '.venv/lib/site.py': 'eval(code)',
    'public/app.min.js': 'eval(code);',
    'README.md': 'eval(code);',
}
SCANNED = ['routes/redirect.ts', 'server.js', 'src/ok.mjs', 'test/routes.test.js', 'tools/report.py']


def project(tmp_path, files=PROJECT):
    for name, source in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(source + '\n')
    return tmp_path


@pytest.fixture(autouse=True)
def local_scanner(monkeypatch):
    monkeypatch.setenv('PRSEC_MODE', 'local')
    monkeypatch.setenv('PRSEC_SCANNER_BACKEND', 'local')


def test_json_lists_every_source_file_outside_excluded_folders_and_triages_them_all_as_new(tmp_path, capsys):
    root = project(tmp_path)
    assert scan_repo.main([str(root), '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == SCANNED and report['files_scanned'] == 5
    assert report['conclusion'] == 'failure' and report['rules'] == 41
    assert [(f['priority'], f['new'], f['path'], f['start_line'], f['rule_id']) for f in report['findings']] == [
        ('P1', True, 'server.js', 2, 'js-dangerous-eval'),
        ('P1', True, 'tools/report.py', 3, 'py-os-popen'),
        ('P2', True, 'routes/redirect.ts', 1, 'js-open-redirect'),
        ('P2', True, 'test/routes.test.js', 1, 'js-dangerous-eval'),
    ]
    assert report['counts'] == {'P1': {'new': 2, 'pre-existing': 0}, 'P2': {'new': 2, 'pre-existing': 0},
                                'P3': {'new': 0, 'pre-existing': 0}}
    assert not list(root.rglob('EXECUTED'))


def test_text_report_matches_the_pull_request_summary(tmp_path, capsys):
    assert scan_repo.main([str(project(tmp_path))]) == 1
    out = capsys.readouterr().out
    assert 'Full scan: every finding counts as new (there is no diff).' in out
    assert '5 Python, JavaScript and TypeScript files, 41 service-owned rules.' in out
    assert 'Full scan (5 files): FAILURE' in out
    assert '  [P1, new] server.js:2  js-dangerous-eval' in out
    assert '  [P2, new] test/routes.test.js:1  js-dangerous-eval' in out
    assert '**Gate: FAIL** — 2 new P1 findings:' in out and '| P2 | 2 | 0 |' in out
    assert 'New: every finding in a full scan.' in out and 'this pull request' not in out


def test_exit_status_is_zero_when_the_gate_passes(tmp_path, capsys):
    clean = project(tmp_path, {'app.js': 'res.redirect("/login");', 'test/a.test.js': 'eval(fixture);',
                               'node_modules/x.js': 'eval(code);'})
    assert scan_repo.main([str(clean)]) == 0      # a P2 in test code alone passes
    assert '**Gate: PASS**' in capsys.readouterr().out
    empty = tmp_path / 'docs'
    project(empty, {'README.md': 'nothing to scan'})
    assert scan_repo.main([str(empty), '--json']) == 0
    assert json.loads(capsys.readouterr().out)['conclusion'] == 'neutral'


def test_usage_and_scanner_errors_exit_with_two_and_issue_no_result(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as error:
        scan_repo.main([str(tmp_path / 'missing')])
    assert error.value.code == 2
    root = project(tmp_path / 'repo', {'app.js': 'eval(code);'})
    def broken(*a, **k):
        raise runner.SemgrepInvocationError(65, ['semgrep'], '', 'Scanner skipped requested source files')
    with monkeypatch.context() as m:
        m.setattr(scan_repo, 'run_semgrep', broken)
        assert scan_repo.main([str(root)]) == 2
    captured = capsys.readouterr()
    assert 'scan incomplete' in captured.err and 'Gate' not in captured.out
    (root / 'big.js').write_text('x' * (1024 * 1024 + 1))
    assert scan_repo.main([str(root)]) == 2
    assert 'big.js' in capsys.readouterr().err


@pytest.mark.parametrize('in_git', [False, True], ids=['folder', 'git-work-tree'])
def test_symbolic_links_are_not_followed_and_are_listed(tmp_path, capsys, in_git):
    outside = project(tmp_path / 'outside', {'secret.js': 'eval(code);', 'lib/x.js': 'eval(code);'})
    root = project(tmp_path / 'repo', {'app.js': 'const a = 1;', 'notes.txt': 'eval(code);'})
    (root / 'linked.js').symlink_to(outside / 'secret.js')     # a source file name: listed, whatever it leads to
    (root / 'linked').symlink_to(outside / 'lib')              # a folder: listed
    (root / 'gone.py').symlink_to(outside / 'missing.py')      # leads nowhere: listed
    (root / 'readme').symlink_to(root / 'notes.txt')           # neither: not listed
    (root / 'loop').symlink_to('loop')                         # a link loop, which might be a folder: listed
    if in_git:
        git(root, 'init', '-q', '-b', 'main')
        git(root, 'add', '.')
        git(root, 'commit', '-q', '-m', 'links')
    assert scan_repo.main([str(root), '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == ['app.js']
    assert report['skipped_paths'] == [{'path': path, 'reason': 'symbolic link'}
                                       for path in ('gone.py', 'linked.js', 'linked/', 'loop')]
    assert scan_repo.main([str(root)]) == 0
    assert 'Skipped: gone.py (symbolic link), linked.js (symbolic link), linked/ (symbolic link), ' \
        'loop (symbolic link).' in capsys.readouterr().out


# A full scan leaves out installed Python packages under any folder name, the scan root included, and, in a git
# work tree, what git ignores; it names both. In a git work tree a tracked file is always scanned, even in such a
# folder. Every flagged line below is in a folder the scan leaves out.
LEFT_OUT = {
    'app.py': 'x = 1',
    'sast-venv/pyvenv.cfg': 'home = /usr/bin',                                      # a virtual environment
    'sast-venv/lib/python3.12/site-packages/pip/run.py': "import os\nos.popen('ls')",
    'sast-venv/bin/tool.py': 'eval(code)',
    'lib/python3/dist-packages/six.py': 'eval(code)',                               # packages, no pyvenv.cfg
    'tools/site-packages/x.js': 'eval(code);',
    'src/pyvenv.cfg': 'home = /usr/bin',                                            # tracked in a git work tree
    'src/main.py': 'x = 4',                                                         # tracked in a git work tree
    'src/new.py': 'eval(code)',                                                     # untracked
    '.gitignore': 'out/\nkept/\n',
    'out/gen.py': 'x = 2',                                                          # ignored by git
    'kept/tracked.py': 'x = 3',                                                     # tracked, but matches out/
    'new.js': 'const n = 1;',                                                       # untracked, not ignored
}
PACKAGES = [('lib/python3/dist-packages/', 'installed Python packages'), ('sast-venv/', 'virtual environment'),
            ('tools/site-packages/', 'installed Python packages')]
UNTRACKED_ONLY = 'virtual environment, untracked files only'


@pytest.mark.parametrize('in_git, scan, scanned, skipped', [
    (False, '', ['app.py', 'kept/tracked.py', 'new.js', 'out/gen.py'], PACKAGES + [('src/', 'virtual environment')]),
    (True, '', ['app.py', 'kept/tracked.py', 'new.js', 'src/main.py'],
     PACKAGES + [('other/', 'separate git repository'), ('out/', 'ignored by git'), ('src/', UNTRACKED_ONLY)]),
    (False, 'sast-venv', [], [('./', 'virtual environment')]),
    (True, 'sast-venv', [], [('./', 'virtual environment')]),
    (False, 'lib/python3/dist-packages', [], [('./', 'installed Python packages')]),
    (True, 'src', ['main.py'], [('./', UNTRACKED_ONLY)]),
], ids=['folder', 'git work tree', 'venv root', 'venv root in git', 'dist-packages root', 'tracked in venv root'])
def test_full_scan_leaves_out_virtual_environments_and_what_git_ignores_and_says_so(tmp_path, monkeypatch, capsys,
                                                                                    in_git, scan, scanned, skipped):
    root = project(tmp_path / 'repo', LEFT_OUT)
    if in_git:
        git(root, 'init', '-q', '-b', 'main')
        git(root, 'add', '.gitignore', 'app.py', 'src/pyvenv.cfg', 'src/main.py')
        git(root, 'add', '-f', 'kept/tracked.py')
        git(root, 'commit', '-q', '-m', 'base')
        project(root / 'other', {'x.js': 'eval(code);'})          # git lists a nested repository, not its files
        git(root / 'other', 'init', '-q')
    root = root / scan
    assert scan_repo.main([str(root), '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == scanned and report['findings'] == []
    assert report['conclusion'] == ('success' if scanned else 'neutral')
    assert report['skipped_paths'] == [{'path': path, 'reason': reason} for path, reason in sorted(skipped)]
    summary = tmp_path / 'summary.md'
    assert scan_repo.main([str(root), '--markdown', str(summary)]) == 0
    named = [f'{path} ({reason})' for path, reason in sorted(skipped) if reason != 'ignored by git']
    line = ', '.join(named + (['1 path git ignores'] if len(named) < len(skipped) else []))
    assert f'folders and minified *.min.js files.\nSkipped: {line}.\n' in capsys.readouterr().out
    assert summary.read_text().endswith('\n\nSkipped: ' + re.sub(r'(\S+/) \(', r'`\1` (', line) + '.\n')
    if in_git and not scan:   # a git failure stops the scan, as it does with --base
        real = scan_repo.subprocess.run
        monkeypatch.setattr(scan_repo.subprocess, 'run', lambda command, *a, **k: subprocess.CompletedProcess(
            command, 128, b'', b'fatal: index file corrupt\n') if 'ls-files' in command else real(command, *a, **k))
        assert scan_repo.main([str(root), '--json']) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and captured.err == ('error: cannot list the project files, no result issued.\n'
                                                       'fatal: index file corrupt\n')


def test_command_line_on_the_make_check_fixture():
    # `make check` runs this command and expects exit status 1: the planted P1 fails the gate.
    result = subprocess.run([sys.executable, 'scan_repo.py', 'tests/fixtures/project'], cwd=ROOT,
                            capture_output=True, text=True, timeout=300)
    assert result.returncode == 1, result.stderr
    assert '3 Python, JavaScript and TypeScript files, 41 service-owned rules.' in result.stdout
    assert '  [P1, new] server.js:2  js-dangerous-eval\n  [P2, new] __tests__/server.test.js:2  js-dangerous-eval\n' \
        in result.stdout


# --base: only files changed since a git ref are scanned, labelled as for a pull request.

def git(root, *args):
    subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=True,
                   env={'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't',
                        'GIT_COMMITTER_EMAIL': 't@t', 'HOME': str(root), 'PATH': '/usr/bin:/bin'})


def repository(tmp_path):
    """A base commit on main, then a feature branch that edits, adds and moves files."""
    project(tmp_path, {
        'src/legacy.py': "import os\nos.popen('ls')",                          # pre-existing P1, file edited
        'src/untouched.py': "import hashlib\nhashlib.md5(b'old')",              # never scanned
        'tests/test_cache.py': "import pickle\npickle.loads(b'')",             # moved into runtime code
        'web/app.js': 'const n = 1;',
    })
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {'src/legacy.py': "import os\nos.popen('ls')\n\nos.system(cmd)",
                       'web/app.js': 'const n = 1;\nconst total = eval(req.body.preTax);',
                       'docs/notes.md': 'eval(code)'})
    git(tmp_path, 'mv', 'tests/test_cache.py', 'src/cache.py')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'feature')
    return tmp_path


def test_base_scans_only_changed_files_and_labels_findings_like_a_pull_request(tmp_path, capsys):
    root = repository(tmp_path)
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert report['scan'] == 'changes since main' and report['files'] == ['src/cache.py', 'src/legacy.py', 'web/app.js']
    found = {(f['path'], f['start_line'], f['rule_id']): (f['priority'], f['new']) for f in report['findings']}
    assert found == {
        ('src/legacy.py', 4, 'py-os-system'): ('P1', True),
        ('src/legacy.py', 2, 'py-os-popen'): ('P1', False),               # untouched line: pre-existing
        ('web/app.js', 2, 'js-dangerous-eval'): ('P1', True),
        ('src/cache.py', 2, 'py-insecure-deserialization-pickle-loads'): ('P1', True),   # test -> runtime
    }


def test_base_passes_when_only_pre_existing_findings_remain(tmp_path, capsys):
    root = repository(tmp_path)
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'docs-only')
    project(root, {'src/legacy.py': "import os\nos.popen('ls')\n# reviewed"})
    git(root, 'commit', '-q', '-am', 'comment')
    assert scan_repo.main([str(root), '--base', 'main']) == 0
    out = capsys.readouterr().out
    assert '[P1, pre-existing] src/legacy.py:2  py-os-popen' in out and '**Gate: PASS**' in out
    assert 'New: on lines changed since main, or not in the file before those changes.' in out


PREVIEW = ["  if (req.query.preview) {", "    const v = '<p>' + a;", '    return res.send(v);', '  }']


def handler(a="req.query.name", b="'guest'", w='v', above=(), preview=PREVIEW, added=()):
    """An Express handler whose line 5 decides which block's sink (lines 8 and 12) gets request data."""
    return '\n'.join(["const express = require('express');", 'const app = express();', *above, '',
                      "app.get('/', (req, res) => {", f'  const a = {a}, b = {b};', *preview, *added,
                      '  {', f"    const {w} = '<p>' + b;", f'    return res.send({w});', '  }', '});'])


# A finding on untouched lines is pre-existing only if the base version had it on the line it came from:
# the same rule and line text on another line is a different finding.
@pytest.mark.parametrize('base, head, status, found', [
    # Editing line 5 moves request data from the sink on line 8 to the identical one on line 12.
    (handler(), handler(a="'guest'", b='req.query.name'), 1, {12: True}),
    (handler(w='w'), handler(a="'guest'", b='req.query.name', w='w'), 1, {12: True}),   # sink text differs
    (handler(), handler(above=['// one', '// two']), 0, {10: False}),        # moved down two lines
    (handler(), handler(added=PREVIEW), 1, {8: False, 12: True}),            # a copy of the sink is added
    (handler(b='req.query.name'), handler(b='req.query.name', preview=()), 0, {8: False}),   # one of two removed
])
def test_base_matches_an_untouched_finding_by_the_line_it_came_from(tmp_path, capsys, base, head, status, found):
    project(tmp_path, {'app.js': base})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {'app.js': head})
    git(tmp_path, 'commit', '-q', '-am', 'edit')
    assert scan_repo.main([str(tmp_path), '--base', 'main', '--json']) == status
    report = json.loads(capsys.readouterr().out)
    assert {f['start_line']: f['new'] for f in report['findings'] if f['rule_id'] == 'js-xss'} == found
    assert all(f['rule_id'] == 'js-xss' for f in report['findings'])


def test_base_on_a_subfolder_uses_paths_relative_to_it(tmp_path, capsys):
    root = repository(tmp_path)
    assert scan_repo.main([str(root / 'web'), '--base', 'main', '--json']) == 1
    assert json.loads(capsys.readouterr().out)['files'] == ['app.js']


def test_markdown_file_holds_the_summary(tmp_path, capsys):
    root = repository(tmp_path)
    summary = tmp_path / 'summary.md'
    assert scan_repo.main([str(root), '--base', 'main', '--markdown', str(summary)]) == 1
    text = summary.read_text()
    assert text.startswith('### sast-triage — Semgrep summary') and '**Gate: FAIL** — 3 new P1 findings:' in text


def floor_run(root, monkeypatch, capsys, floor, *options):
    """One scan of root under PRSEC_SEMGREP_MIN_SEVERITY=floor (None: unset): exit status, stdout, stderr, Markdown."""
    if floor is None:
        monkeypatch.delenv('PRSEC_SEMGREP_MIN_SEVERITY', raising=False)
    else:
        monkeypatch.setenv('PRSEC_SEMGREP_MIN_SEVERITY', floor)
    summary = root.parent / 'floor-summary.md'
    summary.unlink(missing_ok=True)
    status = scan_repo.main([str(root), '--markdown', str(summary), *options])
    captured = capsys.readouterr()
    return status, captured.out, captured.err, summary.read_text()


def floor_line(floor):
    return (f'Severity floor {floor} (PRSEC_SEMGREP_MIN_SEVERITY): findings below {floor} were dropped before '
            'triage, so they are not reported and cannot fail the gate.')


# With no floor, the report and the Markdown summary are these bytes, as before the floor was named in them.
UNSET_REPORT = '''sast-triage full scan of {root}
Full scan: every finding counts as new (there is no diff).
5 Python, JavaScript and TypeScript files, 41 service-owned rules.
Skipped: .git, node_modules, vendor, dist, build, coverage, .hg, .svn, .venv, venv, __pycache__ folders and minified \
*.min.js files.

Full scan (5 files): FAILURE
  [P1, new] server.js:2  js-dangerous-eval
  [P1, new] tools/report.py:3  py-os-popen
  [P2, new] routes/redirect.ts:1  js-open-redirect
  [P2, new] test/routes.test.js:1  js-dangerous-eval
{summary}
'''
UNSET_SUMMARY = '''### sast-triage — Semgrep summary

**Gate: FAIL** — 2 new P1 findings:
- `server.js:2` js-dangerous-eval
- `tools/report.py:3` py-os-popen

| Priority | New | Pre-existing |
|---|---|---|
| P1 | 2 | 0 |
| P2 | 2 | 0 |
| P3 | 0 | 0 |

P1: high or critical severity in runtime code. P2: high or critical in test code, or medium in runtime code. \
P3: everything else. New: every finding in a full scan.'''


@pytest.mark.parametrize('floor', [None, '', ' none ', 'OFF', 'disable', 'LOW', ' low '])   # LOW drops nothing
def test_without_a_severity_floor_the_report_and_summary_are_unchanged_and_nothing_is_warned(tmp_path, monkeypatch,
                                                                                               capsys, floor):
    root = project(tmp_path / 'project')
    assert floor_run(root, monkeypatch, capsys, floor) == (
        1, UNSET_REPORT.format(root=root, summary=UNSET_SUMMARY), '', UNSET_SUMMARY + '\n')


@pytest.mark.parametrize('floor, shown', [('MEDIUM', 'MEDIUM'), (' medium ', 'MEDIUM'), ('WARN', 'MEDIUM'),
                                          ('WARNING', 'MEDIUM')])
def test_a_set_severity_floor_is_named_in_the_report_and_summary_and_changes_nothing_else(tmp_path, monkeypatch,
                                                                                          capsys, floor, shown):
    # The 41 service-owned rules report only high and medium findings, so a MEDIUM floor keeps every finding.
    root = project(tmp_path / 'project')
    status, out, err, summary = floor_run(root, monkeypatch, capsys, floor)
    unset = UNSET_REPORT.format(root=root, summary=UNSET_SUMMARY)
    head, tail = unset.split('\n\nFull scan (5 files)', 1)
    assert (status, err) == (1, '')
    assert out == f'{head}\n{floor_line(shown)}\n\nFull scan (5 files){tail}'
    assert summary == f'{UNSET_SUMMARY}\n\n{floor_line(shown)}\n'
    assert floor_run(root, monkeypatch, capsys, floor, '--json')[1:3] == floor_run(root, monkeypatch, capsys, None,
                                                                                    '--json')[1:3]


def test_a_critical_floor_that_drops_every_finding_says_so_where_the_passing_gate_is_shown(tmp_path, monkeypatch,
                                                                                            capsys):
    root = project(tmp_path / 'project')
    for floor in ('CRITICAL', 'blocker'):
        status, out, err, summary = floor_run(root, monkeypatch, capsys, floor)
        assert (status, err) == (0, '')
        assert f'\n{floor_line("CRITICAL")}\n\nFull scan (5 files): SUCCESS\n' in out and '[P' not in out
        assert '**Gate: PASS**' in summary and summary.endswith(f'\n\n{floor_line("CRITICAL")}\n')


@pytest.mark.parametrize('floor', ['INFO', 'infoo', ' critcal ', 'P1', '0'])
def test_a_floor_that_is_no_severity_is_warned_on_one_line_and_still_counts_as_low(tmp_path, monkeypatch, capsys,
                                                                                    floor):
    root = project(tmp_path / 'project')
    status, out, err, summary = floor_run(root, monkeypatch, capsys, floor)
    low = floor_run(root, monkeypatch, capsys, 'LOW')   # the same as no floor, apart from the warning
    assert err == (f'warning: PRSEC_SEMGREP_MIN_SEVERITY={floor.strip()!r} is not a severity, so the floor falls '
                   'back to LOW and every finding is kept.\n')
    assert (status, out, summary) == (low[0], low[1], low[3])
    json_run = floor_run(root, monkeypatch, capsys, floor, '--json')
    assert json_run[1:3] == (floor_run(root, monkeypatch, capsys, None, '--json')[1], err)


def test_the_severity_floor_is_named_for_a_base_scan_and_never_for_imported_reports(tmp_path, monkeypatch, capsys):
    root = repository(tmp_path)
    monkeypatch.setenv('PRSEC_SEMGREP_MIN_SEVERITY', 'HIGH')
    assert scan_repo.main([str(root), '--base', 'main']) == 1
    out = capsys.readouterr().out
    assert f'\n{floor_line("HIGH")}\n\nChanges since main (' in out
    report = tmp_path / 'report.sarif'
    monkeypatch.delenv('PRSEC_SEMGREP_MIN_SEVERITY')
    assert scan_repo.main([str(root), '--sarif', str(report)]) == 1
    capsys.readouterr()
    for floor in ('HIGH', 'infoo'):   # the floor applies to scans only, so an import neither names it nor warns
        monkeypatch.setenv('PRSEC_SEMGREP_MIN_SEVERITY', floor)
        assert scan_repo.main([str(root), '--import-sarif', str(report)]) == 1
        captured = capsys.readouterr()
        assert 'Severity floor' not in captured.out and captured.err == ''


def test_base_keeps_a_new_finding_that_shares_its_first_line_and_cwe_with_a_pre_existing_one(tmp_path, capsys):
    project(tmp_path, {'app.js': 'const run = (a) => eval(a) || new Function("x",\n"return 1");'})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {'app.js': 'const run = (a) => eval(a) || new Function("x",\nreq.body.code);'})
    git(tmp_path, 'commit', '-q', '-am', 'feature')
    assert scan_repo.main([str(tmp_path), '--base', 'main', '--json']) == 1
    found = {(f['rule_id'], f['start_line'], f['end_line'], f['priority'], f['new'])
             for f in json.loads(capsys.readouterr().out)['findings']}
    assert found == {('js-implied-eval', 1, 2, 'P1', True), ('js-dangerous-eval', 1, 1, 'P1', False)}


# A tag named like the remote-tracking branch makes the short name ambiguous: git would compare with the tag.
def test_base_that_names_more_than_one_ref_exits_two_and_the_full_ref_name_is_scanned(tmp_path, capsys):
    root = repository(tmp_path)
    git(root, 'update-ref', 'refs/remotes/origin/main', 'main')
    git(root, 'tag', 'origin/main', 'HEAD')
    assert scan_repo.main([str(root), '--base', 'origin/main', '--json']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'cannot diff against origin/main, no result issued' in captured.err
    assert 'give the full ref name, for example refs/remotes/origin/main' in captured.err
    assert scan_repo.main([str(root), '--base', 'refs/remotes/origin/main', '--json']) == 1
    assert json.loads(capsys.readouterr().out)['files'] == ['src/cache.py', 'src/legacy.py', 'web/app.js']


@pytest.mark.parametrize('base', ['no-such-branch', '--output=x'])
def test_base_errors_exit_with_two_and_issue_no_result(tmp_path, capsys, base):
    root = repository(tmp_path)
    assert scan_repo.main([str(root), f'--base={base}']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'no result issued' in captured.err


@pytest.mark.parametrize('arguments', [['--base='], ['--base', '']])
def test_an_empty_base_is_a_usage_error_not_a_full_scan(tmp_path, capsys, arguments):
    # An empty --base (a CI variable left unset) once ran a full scan, which skips vendor/build/dist folders.
    root = repository(tmp_path)
    with pytest.raises(SystemExit) as error:
        scan_repo.main([str(root), *arguments, '--json'])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == '' and '--base' in captured.err


def test_base_outside_a_git_repository_exits_with_two(tmp_path, capsys):
    assert scan_repo.main([str(project(tmp_path, {'a.py': 'x = 1'})), '--base', 'main']) == 2
    assert 'no result issued' in capsys.readouterr().err


def test_the_command_line_scan_needs_none_of_the_web_service_packages():
    code = ('import sys, scan_repo; '
            "print(sorted(m for m in ('fastapi', 'uvicorn', 'jwt', 'pydantic', 'dotenv', 'app') if m in sys.modules))")
    result = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.stdout.strip() == '[]', result.stderr
    required = (ROOT / 'requirements-cli.txt').read_text()
    assert 'semgrep==1.79.0' in required and 'fastapi' not in required


# Error and edge paths a user can hit from the command line.

def test_base_exits_with_two_when_git_cannot_run_or_times_out(tmp_path, monkeypatch, capsys):
    root = repository(tmp_path)
    for failure in (subprocess.TimeoutExpired(cmd='git', timeout=120), FileNotFoundError('git')):
        def broken(*a, failure=failure, **k):
            raise failure
        with monkeypatch.context() as m:
            m.setattr(scan_repo.subprocess, 'run', broken)
            assert scan_repo.main([str(root), '--base', 'main']) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and 'cannot diff against main, no result issued' in captured.err
        assert 'git failed' in captured.err


def test_base_rename_without_edits_changes_nothing_but_a_change_with_no_line_diff_counts_as_new(tmp_path, capsys):
    root = repository(tmp_path)
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'move-only')
    git(root, 'mv', 'src/legacy.py', 'src/moved.py')          # same content, new name
    git(root, 'commit', '-q', '-m', 'move')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 0   # its old P1 stays pre-existing
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == ['src/moved.py']
    assert [(f['path'], f['start_line'], f['rule_id'], f['priority'], f['new']) for f in report['findings']] == [
        ('src/moved.py', 2, 'py-os-popen', 'P1', False)]

    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'mode-only')
    (root / 'src/legacy.py').chmod(0o755)                       # changed, but git shows no line diff
    git(root, 'commit', '-q', '-am', 'mode')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1   # unknown changes: every finding is new
    report = json.loads(capsys.readouterr().out)
    assert [(f['path'], f['priority'], f['new']) for f in report['findings']] == [('src/legacy.py', 'P1', True)]


# --base: a changed file's name is read literally, never as git pathspec magic or a glob.

HELPER_EVAL = ("const express = require('express');\nconst app = express();\n\n"
               "app.get('/health', (req, res) => res.send('ok'));\n\nfunction adminTool(code) {\n"
               "  return eval(code);\n}\n\napp.listen(3000);\n\nmodule.exports = { app, adminTool };\n// end")
ROUTE_EVAL = ("const express = require('express');\nconst app = express();\n\n"
              "app.get('/health', (req, res) => res.send('ok'));\n\n\n\napp.get('/run', (req, res) => {\n"
              "  const code = req.query.code;\n  return eval(code);\n});\napp.listen(3000);\n\n"
              "module.exports = { app };\n// end")


def moved_eval(tmp_path, name):
    """main has a pre-existing eval in a helper; the branch renames app.js to `name` and moves the eval into a route."""
    project(tmp_path, {'app.js': HELPER_EVAL})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    git(tmp_path, 'mv', '--', 'app.js', name)
    (tmp_path / name).write_text(ROUTE_EVAL + '\n')
    git(tmp_path, 'commit', '-q', '-am', 'move the eval into a route')
    return tmp_path


@pytest.mark.parametrize('name', ['app2.js', ':app.js', ':!x.js', ':/app.js', ':(glob)app.js'])
def test_base_rename_to_a_name_that_looks_like_pathspec_magic_still_shows_its_changed_lines(tmp_path, capsys, name):
    root = moved_eval(tmp_path, name)
    assert scan_repo.main([str(root), '--base', 'main']) == 1
    out = capsys.readouterr().out
    assert f'[P1, new] {name}:10  js-dangerous-eval' in out and '**Gate: FAIL**' in out


@pytest.mark.parametrize('name', ['[ab].js', '?.js', '*.js'])
def test_base_rename_to_a_name_with_glob_characters_reads_only_that_file(tmp_path, capsys, name):
    project(tmp_path, {'x.js': 'const n = 1;\nconst total = eval(req.body.preTax);', 'a.js': 'const m = 1;'})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    git(tmp_path, 'mv', '--', 'x.js', name)                     # same content, new name
    project(tmp_path, {'a.js': 'const m = 1;\nconst k = 2;'})   # a.js matches the name as a glob
    git(tmp_path, 'commit', '-q', '-am', 'rename')
    assert scan_repo.main([str(tmp_path), '--base', 'main', '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert [(f['path'], f['start_line'], f['priority'], f['new']) for f in report['findings']] == [
        (name, 2, 'P1', False)]


def old_name_only(real):
    """git as if the new name were not read as itself: the patch then shows only the old name, as deleted."""
    def run(root, *args, **options):
        if args[0] == 'diff' and '--' in args:
            args = args[:args.index('--') + 2]
        return real(root, *args, **options)
    return run


def empty_patch(real):
    def run(root, *args, **options):
        return '' if args[0] == 'diff' and '--' in args else real(root, *args, **options)
    return run


@pytest.mark.parametrize('patch', [old_name_only, empty_patch])
def test_base_rename_whose_patch_does_not_name_the_new_path_counts_every_finding_as_new(tmp_path, monkeypatch, capsys,
                                                                                       patch):
    root = moved_eval(tmp_path / 'edited', 'app2.js')
    pure = repository(tmp_path / 'pure')
    git(pure, 'switch', '-q', '-c', 'move-only', 'main')
    git(pure, 'mv', 'src/legacy.py', 'src/moved.py')            # same content, new name
    git(pure, 'commit', '-q', '-m', 'move')
    monkeypatch.setattr(scan_repo, 'git', patch(scan_repo.git))
    for directory, path, line in ((root, 'app2.js', 10), (pure, 'src/moved.py', 2)):
        assert scan_repo.main([str(directory), '--base', 'main', '--json']) == 1
        report = json.loads(capsys.readouterr().out)
        found = [(f['path'], f['start_line'], f['priority'], f['new'], f['new_because']) for f in report['findings']]
        assert found == [(path, line, 'P1', True, 'changes unknown')]


@pytest.mark.parametrize('config', ['', '[diff]\n\tnoprefix = true\n', '[diff]\n\tdstPrefix = new/\n'])
@pytest.mark.parametrize('name', ['src/moved.py', 'src/moved file.py', 'src/mo"ved.py', 'src/mo\\ved.py',
                                  'src/mo\tved.py', 'src/é.py'])
def test_base_rename_with_edits_keeps_a_finding_on_an_untouched_line_pre_existing(tmp_path, monkeypatch, capsys,
                                                                                  config, name):
    root = repository(tmp_path / 'repo')
    (tmp_path / 'gitconfig').write_text(config)
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', str(tmp_path / 'gitconfig'))   # the user's own git config
    git(root, 'switch', '-q', '-c', 'move-and-edit', 'main')
    git(root, 'mv', '--', 'src/legacy.py', name)
    project(root, {name: "import os\nos.popen('ls')\n# reviewed"})
    git(root, 'commit', '-q', '-am', 'move and comment')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert [(f['path'], f['start_line'], f['priority'], f['new']) for f in report['findings']] == [
        (name, 2, 'P1', False)]


def link_to_payload(root):
    project(root, {'payload.txt': 'import os\n\n\n\nos.system(cmd)'})
    (root / 'src/handler.py').symlink_to('../payload.txt')
    return 'src/handler.py'


def link_to_nothing(root):
    (root / 'src/handler.py').symlink_to('../missing.txt')
    return 'src/handler.py'


def link_to_folder(root):
    (root / 'src/handler.py').symlink_to('../web')
    return 'src/handler.py'


def reached_through_a_link(root):
    (root / 'web').rename(root.parent / 'web')             # the changed web/app.js is now reached through a link
    (root / 'web').symlink_to(root.parent / 'web')
    return 'web/app.js'


def through_a_self_loop(root):
    shutil.rmtree(root / 'web')                            # web/app.js is committed; web now leads to itself
    (root / 'web').symlink_to('web')
    return 'web/app.js'


def through_a_two_link_loop(root):
    shutil.rmtree(root / 'web')
    (root / 'web').symlink_to('loop')
    (root / 'loop').symlink_to('web')
    return 'web/app.js'


def through_a_loop_in_a_linked_folder(root):
    shutil.rmtree(root / 'web')
    (root / 'real').mkdir()
    (root / 'web').symlink_to('real/back')                 # a link to a folder's link, which leads back
    (root / 'real/back').symlink_to('../web')
    return 'web/app.js'


def in_a_folder_that_cannot_be_searched(root):
    if os.geteuid() == 0:
        pytest.skip('root searches any folder')
    (root / 'web').chmod(0)
    return 'web/app.js'


# A path that can't be resolved or checked (a link loop, a folder that can't be searched) is not read as code.
UNCHECKABLE = [through_a_self_loop, through_a_two_link_loop, through_a_loop_in_a_linked_folder,
               in_a_folder_that_cannot_be_searched]


def searchable_again(root):
    if not (root / 'web').is_symlink():
        (root / 'web').chmod(0o755)


# A link's text is not the code it leads to: a changed source path that is a link, is reached through one, or
# can't be checked, stops a --base scan (exit 2), as the GitHub App's check stops, and the error names it.
@pytest.mark.parametrize('link, committed', [(link_to_payload, True), (link_to_nothing, True),
                                             (link_to_folder, True), (reached_through_a_link, False),
                                             *[(case, False) for case in UNCHECKABLE]])
def test_base_exits_with_two_and_names_a_changed_source_file_that_is_a_symbolic_link(tmp_path, capsys, link,
                                                                                     committed):
    root = repository(tmp_path / 'repo')
    name = link(root)
    if committed:
        git(root, 'add', '.')
        git(root, 'commit', '-q', '-m', 'link')
    try:
        for output in ([], ['--json']):
            assert scan_repo.main([str(root), '--base', 'main', *output]) == 2
            captured = capsys.readouterr()
            assert captured.out == ''
            assert ('changed source files are symbolic links, are reached through one or cannot be checked, '
                    'no result issued: ' + name + ' (') in captured.err
    finally:
        searchable_again(root)


# A full scan lists such a tracked source file as skipped, with the reason, and scans the rest; the untracked
# links of a loop are listed too, as links.
@pytest.mark.parametrize('case, links', list(zip(UNCHECKABLE, [['web'], ['loop', 'web'], ['real/back', 'web'], []])))
def test_full_scan_lists_a_source_file_that_cannot_be_checked_and_scans_the_rest(tmp_path, capsys, case, links):
    root = repository(tmp_path / 'repo')
    name = case(root)
    try:
        assert scan_repo.main([str(root), '--json']) == 1      # the new P1 in src/legacy.py
        report = json.loads(capsys.readouterr().out)
    finally:
        searchable_again(root)
    assert report['files'] == ['src/cache.py', 'src/legacy.py', 'src/untouched.py']
    assert [entry['path'] for entry in report['skipped_paths']] == sorted([name, *links])
    assert all(entry['reason'] == 'symbolic link' or entry['reason'].startswith('cannot be checked: ')
               for entry in report['skipped_paths'])


def commit_unchecked_out(root, path, content):
    """Commit `path` from git's object store alone: a path too long to check out exists only in git history."""
    blob = subprocess.run(['git', '-C', str(root), 'hash-object', '-w', '--stdin'], input=content, text=True,
                          capture_output=True, check=True).stdout.strip()
    git(root, 'update-index', '--add', '--cacheinfo', f'100644,{blob},{path}')
    git(root, 'commit', '-q', '-m', 'long path')


# A changed path whose name is too long for the file system (over 4,096 characters in all, or one part over the
# 255-byte name limit) can't be checked: --base stops with exit status 2 and names it, never a traceback.
@pytest.mark.parametrize('path', ['src/' + '/'.join(['d' * 200] * 21) + '/handler.py', 'src/' + 'n' * 300 + '.py'],
                         ids=['path-over-4096', 'name-over-255'])
def test_base_exits_with_two_and_names_a_changed_path_too_long_to_check(tmp_path, capsys, path):
    root = repository(tmp_path)
    commit_unchecked_out(root, path, 'import os\nos.system(cmd)\n')
    assert len(path) > 4096 or len(path.split('/')[-1]) > 255
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert f'no result issued: {path} (cannot be checked: File name too long)' in captured.err


# A base version whose name is too long to place in the scan's temporary folder is left out, so the findings
# of the file it was renamed to count as new (exit 1), never a traceback.
def test_base_rename_from_a_name_too_long_to_place_counts_its_findings_as_new(tmp_path, capsys):
    root = repository(tmp_path)
    git(root, 'switch', '-q', 'main')
    body = ''.join(f'value_{i} = {i}\n' for i in range(30))
    commit_unchecked_out(root, 'src/' + 'n' * 300 + '.py', body + 'import os\nos.system(cmd)\n')
    git(root, 'switch', '-q', '-c', 'rename')
    git(root, 'rm', '-q', '--cached', 'src/' + 'n' * 300 + '.py')
    project(root, {'src/renamed.py': body + 'import os\nos.system(cmd)\nvalue = 1\n'})
    git(root, 'add', 'src/renamed.py')
    git(root, 'commit', '-q', '-m', 'rename')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == ['src/renamed.py']
    assert [(f['rule_id'], f['new']) for f in report['findings']] == [('py-os-system', True)]


# Every check of a scanned or changed path goes through scan_repo.checked(): whatever the file system raises
# (a name too long, a link loop, no permission, an I/O error), --base stops with exit status 2 and names the
# path, and a full scan lists it as skipped and scans the rest. Never a traceback, never a silent drop.
@pytest.mark.parametrize('code', [errno.ENAMETOOLONG, errno.ELOOP, errno.EACCES, errno.EIO],
                         ids=['ENAMETOOLONG', 'ELOOP', 'EACCES', 'EIO'])
@pytest.mark.parametrize('base', [True, False], ids=['base', 'full-scan'])
def test_any_file_system_error_on_a_scanned_path_fails_closed(tmp_path, monkeypatch, capsys, code, base):
    root = repository(tmp_path / 'repo')
    target = str(root / ('web/app.js' if base else 'src/legacy.py'))
    real_stat = os.stat

    def failing_stat(path, *args, **kwargs):
        if os.fspath(path) == target:
            raise OSError(code, os.strerror(code), target)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, 'stat', failing_stat)
    reason = f'cannot be checked: {os.strerror(code)}'
    if base:
        assert scan_repo.main([str(root), '--base', 'main', '--json']) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and f'no result issued: web/app.js ({reason})' in captured.err
    else:
        assert scan_repo.main([str(root), '--json']) == 1      # src/legacy.py is not read; the rest is
        report = json.loads(capsys.readouterr().out)
        assert report['files'] == ['src/cache.py', 'src/untouched.py', 'web/app.js']
        assert report['skipped_paths'] == [{'path': 'src/legacy.py', 'reason': reason}]


def test_base_exits_with_two_when_a_changed_file_is_missing_from_the_working_tree(tmp_path, capsys):
    root = repository(tmp_path)
    (root / 'web/app.js').unlink()                              # committed on the branch, deleted locally
    assert scan_repo.main([str(root), '--base', 'main']) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert 'changed files are missing from the working tree, no result issued: web/app.js' in captured.err


def test_text_report_says_so_when_there_is_nothing_to_scan(tmp_path, capsys):
    assert scan_repo.main([str(project(tmp_path, {'README.md': 'nothing to scan', 'docs/guide.md': 'eval(code)'}))]) == 0
    out = capsys.readouterr().out
    assert '0 Python, JavaScript and TypeScript files, 41 service-owned rules.' in out
    assert 'No supported Python, JavaScript or TypeScript files to scan.' in out and 'Gate' not in out


# --base: a finding on an untouched line is new when the base version of the file did not have it.

SERVER = ("const { exec } = require('child_process');\n"
          "module.exports = (req, res) => {\n"
          "  const cmd = %s;\n"
          "  exec(cmd, (e, out) => res.send(out));\n"
          "};")


def introduced_elsewhere(tmp_path, folder=''):
    """main runs a fixed command; the branch edits only the line above the exec call."""
    project(tmp_path, {f'{folder}server.js': SERVER % "'ls -la'", f'{folder}other.js': 'const n = 1;'})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {f'{folder}server.js': SERVER % "'ls -la ' + req.query.dir"})
    git(tmp_path, 'commit', '-q', '-am', 'take the folder from the request')
    return tmp_path


def test_base_fails_when_a_change_on_another_line_introduces_the_finding(tmp_path, capsys):
    root = introduced_elsewhere(tmp_path)
    git(root, 'switch', '-q', 'main')
    assert scan_repo.main([str(root), '--json']) == 0             # the base alone is clean: the command is a constant
    assert json.loads(capsys.readouterr().out)['findings'] == []
    git(root, 'switch', '-q', 'feature')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert [(f['path'], f['start_line'], f['rule_id'], f['priority'], f['new'], f['new_because'])
            for f in report['findings']] == [
        ('server.js', 4, 'js-child-process-exec', 'P1', True, 'not in the base version')]   # line 4 itself is unchanged
    assert scan_repo.main([str(root), '--base', 'main']) == 1
    out = capsys.readouterr().out
    assert '[P1, new] server.js:4  js-child-process-exec  (line unchanged; not in the base version)' in out
    assert 'A finding is new when it covers a line changed since the base, or was not in the file before' in out


def test_base_reads_base_versions_relative_to_a_scanned_subfolder(tmp_path, capsys):
    root = introduced_elsewhere(tmp_path, folder='svc/')
    assert scan_repo.main([str(root / 'svc'), '--base', 'main', '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    assert [(f['path'], f['new_because']) for f in report['findings']] == [('server.js', 'not in the base version')]


# git reads only the repository of the checkout a scan is pointed into: the nearest .git at or above DIRECTORY,
# which sast-triage finds itself, never a repository git would discover in the scanned files or the environment
# names, and no git setting can start a program (GHSA-8c48-6f7h-j639). The pull request below adds a new P1 in
# services/api/v1/app.py and commits other files anywhere in the tree.

NEW_P1 = 'import os\nfrom flask import request\nos.system(request.args["c"])'
SCANNED_FOLDER = 'services/api/v1'


def planted_checkout(tmp_path):
    """A checkout on branch pr; its base, refs/remotes/origin/main, does not have services/api/v1/app.py."""
    root = project(tmp_path / 'checkout', {f'{SCANNED_FOLDER}/ok.py': 'x = 1'})
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'base')
    git(root, 'update-ref', 'refs/remotes/origin/main', 'main')
    git(root, 'switch', '-q', '-c', 'pr')
    project(root, {f'{SCANNED_FOLDER}/app.py': NEW_P1})
    return root


def plant_bare(root, folder, config=None):
    """Copy a bare repository whose HEAD and origin/main are one commit into `folder` (diffing it lists nothing)."""
    fake = root.parent / f'fake{len(list(root.parent.iterdir()))}'
    git(root.parent, 'clone', '-q', '--bare', str(root), str(fake))
    git(fake, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    shutil.copytree(fake, root / folder, dirs_exist_ok=True)
    if config is not None:
        (root / folder / 'config').write_text(config)
    return root / folder


def command_settings(marker):
    """git config that would run `touch marker` through every git setting that can start a program (git-config(1)
    and gitremote-helpers(7)): a lazy fetch over ssh, ext:: or a remote helper, a hook, a helper, a pager or a filter."""
    touch = f'touch {shlex.quote(str(marker))}; false'
    return ('[core]\n\trepositoryformatversion = 1\n\tbare = false\n'
            f'\tsshCommand = {touch}\n\tfsmonitor = {touch}\n\tpager = {touch}\n\taskPass = {touch}\n'
            f'\teditor = {touch}\n\tgitProxy = {touch}\n\talternateRefsCommand = {touch}\n'
            f'\thooksPath = {marker.parent / "hooks"}\n'
            f'[diff]\n\texternal = {touch}\n[diff "x"]\n\ttextconv = {touch}\n\tcommand = {touch}\n'
            f'[filter "x"]\n\tclean = {touch}\n\tsmudge = {touch}\n\tprocess = {touch}\n'
            f'[credential]\n\thelper = !{touch}\n[sequence]\n\teditor = {touch}\n'
            f'[pager]\n\tls-files = {touch}\n\tremote = {touch}\n\tdescribe = {touch}\n\tdiff = {touch}\n'
            f'[gpg]\n\tprogram = {touch}\n[gpg "ssh"]\n\tprogram = {touch}\n\tdefaultKeyCommand = {touch}\n'
            f'[gpg "x509"]\n\tprogram = {touch}\n[log]\n\tshowSignature = true\n'
            f'[uploadpack]\n\tpackObjectsHook = {touch}\n[interactive]\n\tdiffFilter = {touch}\n'
            f'[merge "x"]\n\tdriver = {touch}\n[difftool "x"]\n\tcmd = {touch}\n[mergetool "x"]\n\tcmd = {touch}\n'
            f'[trailer "x"]\n\tcommand = {touch}\n\tcmd = {touch}\n[web]\n\tbrowser = x\n[browser "x"]\n\tcmd = {touch}\n'
            f'[submodule "x"]\n\tupdate = !{touch}\n'
            '[protocol]\n\tallow = always\n[extensions]\n\tpartialClone = origin\n'
            f'[remote "origin"]\n\turl = ssh://127.0.0.1/none\n\tpromisor = true\n\tuploadpack = {touch}\n'
            f'\treceivepack = {touch}\n'
            f'[remote "ext"]\n\turl = ext::sh -c {touch.replace(" ", "% ")}\n\tpromisor = true\n'
            '[remote "helper"]\n\turl = sast-triage-none::x\n\tpromisor = true\n')


# Every hook in githooks(5); a planted core.hooksPath names a folder holding them all.
HOOKS = ('applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-commit', 'pre-merge-commit',
         'prepare-commit-msg', 'commit-msg', 'post-commit', 'pre-rebase', 'post-checkout', 'post-merge',
         'pre-push', 'pre-receive', 'update', 'proc-receive', 'post-receive', 'post-update',
         'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'post-rewrite', 'sendemail-validate',
         'fsmonitor-watchman', 'p4-changelist', 'p4-prepare-changelist', 'p4-post-changelist', 'p4-pre-submit',
         'post-index-change')


def plant_hooks(marker):
    (marker.parent / 'hooks').mkdir(exist_ok=True)
    for hook in HOOKS:
        (marker.parent / 'hooks' / hook).write_text(f'#!/bin/sh\ntouch {shlex.quote(str(marker))}\n')
        (marker.parent / 'hooks' / hook).chmod(0o755)


def missing_base(folder):
    """Make the base ref in the repository folder (a .git or a planted one) name an object it does not have."""
    (folder / 'refs/remotes/origin').mkdir(parents=True, exist_ok=True)
    (folder / 'refs/remotes/origin/main').write_text('1' * 40 + '\n')


def at_folder(root, marker):
    plant_bare(root, SCANNED_FOLDER)


def above_folder(root, marker):
    plant_bare(root, 'services/api')


def two_above_folder(root, marker):
    plant_bare(root, 'services')


def below_folder(root, marker):
    plant_bare(root, f'{SCANNED_FOLDER}/lib')


def planted_command_settings(root, marker):
    missing_base(plant_bare(root, SCANNED_FOLDER, command_settings(marker)))


def planted_work_tree(root, marker):   # an empty work tree and no index: git would list no file
    (root.parent / 'empty').mkdir()
    plant_bare(root, SCANNED_FOLDER, f'[core]\n\tbare = false\n\tworktree = {root.parent / "empty"}\n')


def planted_git_file_below(root, marker):   # untracked: git never checks out a path named .git
    fake = plant_bare(root, 'vendor/fake')
    (root / SCANNED_FOLDER / 'lib').mkdir()
    (root / SCANNED_FOLDER / 'lib/.git').write_text(f'gitdir: {fake}\n')


def linked_folder_to_planted(root, marker):   # DIRECTORY is a committed link to a folder holding a bare layout
    plant_bare(root, SCANNED_FOLDER)
    (root / 'services/alias').symlink_to('api/v1')


def environment(root, marker):   # variables a workflow might set, naming the planted repository
    fake = plant_bare(root, SCANNED_FOLDER)
    return {'GIT_DIR': str(fake), 'GIT_WORK_TREE': str(fake), 'GIT_COMMON_DIR': str(fake),
            'GIT_OBJECT_DIRECTORY': str(fake / 'objects'), 'GIT_INDEX_FILE': str(root.parent / 'no-index'),
            'GIT_CEILING_DIRECTORIES': str(root), 'GIT_DISCOVERY_ACROSS_FILESYSTEM': '0'}


@pytest.mark.parametrize('layout, scanned', [
    (at_folder, SCANNED_FOLDER),
    (above_folder, SCANNED_FOLDER),
    (two_above_folder, SCANNED_FOLDER),
    (below_folder, SCANNED_FOLDER),
    (planted_command_settings, SCANNED_FOLDER),
    (planted_work_tree, SCANNED_FOLDER),
    (planted_git_file_below, SCANNED_FOLDER),
    (linked_folder_to_planted, 'services/alias'),
    (environment, SCANNED_FOLDER),
])
@pytest.mark.parametrize('base', [['--base', 'refs/remotes/origin/main'], []])
def test_a_scan_reads_only_the_repository_of_the_checkout_whatever_the_scanned_files_hold(
        tmp_path, monkeypatch, capsys, layout, scanned, base):
    root = planted_checkout(tmp_path)
    marker = tmp_path / 'MARKER'
    variables = layout(root, marker) or {}
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'pr')
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    status = scan_repo.main([str(root / scanned), *base, '--json'])
    assert not marker.exists()
    assert status == 1
    report = json.loads(capsys.readouterr().out)
    assert ('app.py', 3, 'py-os-system', 'P1', True) in {
        (f['path'], f['start_line'], f['rule_id'], f['priority'], f['new']) for f in report['findings']}


@pytest.mark.parametrize('variables', [{}, {'GIT_ALLOW_PROTOCOL': 'ssh:ext:sast-triage-none', 'GIT_NO_LAZY_FETCH': '0'}])
def test_git_config_of_the_checkout_itself_starts_no_fetch_or_program(tmp_path, monkeypatch, capsys, variables):
    root = planted_checkout(tmp_path)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'pr')
    marker = tmp_path / 'MARKER'
    plant_hooks(marker)
    with open(root / '.git/config', 'a') as config:
        config.write(command_settings(marker).replace('\tbare = false\n', ''))
    missing_base(root / '.git')
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    assert scan_repo.main([str(root / SCANNED_FOLDER), '--base', 'refs/remotes/origin/main']) == 2
    assert 'is not a commit in this checkout' in capsys.readouterr().err
    assert scan_repo.main([str(root / SCANNED_FOLDER), '--json']) == 1   # a full scan still lists the files
    assert not marker.exists()


# TMPDIR forms for Semgrep's stage: GIT_CEILING_DIRECTORIES, a ':'-separated list, could not name a folder whose
# path holds ':', so git looked above the stage.
STAGE_FOLDERS = ['scratch', 'scr:atch', 'a:b:c', ':', 'x:', ':x', 'scr;atch', 'new\nline', 'quo\'te"s', 'sp ace',
                 '-lead', 'back\\slash', 'a:/b:', os.fsdecode(b'non-utf8-\xff:'), 'long:' + 'y' * 200 + ':']


def planted_stage_folder(tmp_path, folder):
    """A checkout with a committed repository layout at `folder` that sets every command-running git setting."""
    root = planted_checkout(tmp_path)
    marker = tmp_path / 'MARKER'
    (root / folder).parent.mkdir(parents=True, exist_ok=True)
    plant_bare(root, folder, command_settings(marker) + '[core]\n\tworktree = .\n')
    plant_hooks(marker)
    shutil.copyfile(root / '.git/index', root / folder / 'index')
    return root, marker


@pytest.mark.parametrize('folder', STAGE_FOLDERS)
def test_semgreps_own_git_commands_never_read_a_repository_above_its_stage(tmp_path, monkeypatch, folder):
    """A workflow's TMPDIR in the checkout puts Semgrep's stage, where it runs git ls-files, below committed files."""
    root, marker = planted_stage_folder(tmp_path, folder)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'pr')
    monkeypatch.setenv('TMPDIR', str(root / folder))
    monkeypatch.setattr(tempfile, 'tempdir', None)   # read TMPDIR again
    status = scan_repo.main([str(root / SCANNED_FOLDER), '--base', 'refs/remotes/origin/main'])
    assert not marker.exists(), 'marker written'
    assert status == 1


def stage_through_link(root):
    (root / 'li:nk').symlink_to('scr:atch')
    return str(root / 'li:nk')


def stage_with_git_file(root):   # an untracked .git file in TMPDIR naming the layout
    (root / 'g:it').mkdir()
    (root / 'g:it/.git').write_text(f'gitdir: {root / "scr:atch"}\n')
    return str(root / 'g:it')


def stage_two_below(root):
    (root / 'scr:atch/sub/sub').mkdir(parents=True)
    return str(root / 'scr:atch/sub/sub')


def stage_deep(root):
    deep = root.joinpath('scr:atch', *[f'{n}:' + 'y' * 200 for n in range(14)])
    deep.mkdir(parents=True)
    return str(deep)


@pytest.mark.parametrize('variant', [
    ('link', stage_through_link, {}, True),
    ('git file', stage_with_git_file, {}, True),
    ('relative', lambda root: 'scr:atch', {}, True),
    ('dot dot', lambda root: str(root / 'scr:atch/../scr:atch'), {}, True),
    ('doubled slashes', lambda root: f'{root}//scr:atch//', {}, True),
    ('two below', stage_two_below, {}, True),
    ('deep', stage_deep, {}, True),
    ('full scan', lambda root: str(root / 'scr:atch'), {}, False),
    ('inherited variables', lambda root: str(root / 'scr:atch'),
     {'GIT_DIR': 'scr:atch', 'GIT_WORK_TREE': 'scr:atch', 'GIT_CEILING_DIRECTORIES': '',
      'GIT_DISCOVERY_ACROSS_FILESYSTEM': '1'}, True),
], ids=lambda variant: variant[0])
def test_semgreps_own_git_finds_no_repository_whatever_names_its_stage(tmp_path, monkeypatch, variant):
    name, temporary, variables, with_base = variant
    root, marker = planted_stage_folder(tmp_path, 'scr:atch')
    folder = temporary(root)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'pr')
    monkeypatch.chdir(root)
    for key, value in {'TMPDIR': folder, **variables}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(tempfile, 'tempdir', None)
    base = ['--base', 'refs/remotes/origin/main'] if with_base else []
    status = scan_repo.main([str(root / SCANNED_FOLDER), *base])
    assert not marker.exists(), 'marker written'
    assert status == 1


# Pieces of a generated path component: separators of git's path lists, shell and config syntax, whitespace,
# dashes, dots, an @{ that git reads in revisions, and non-UTF-8 bytes (as Python's file system encoding gives them).
HOSTILE_PIECES = (':', '::', ';', ' ', '\t', '\n', '\r', '"', "'", '\\', '$', '`', '*', '?', '[', ']', '{', '}', '=',
                  '#', '%', '~', '!', '&', '|', '<', '>', '(', ')', ',', '-', '--', '.', '..', '@{', 'ü', '‮',
                  os.fsdecode(b'\xff'), os.fsdecode(b'\x80\xc3'), 'x')

# The git commands Semgrep 1.79.0 runs for a scan (target_manager.py, git.py, app/session.py), in its stage and in
# its package folder, and a few more that would read a repository's objects, config or remotes.
SEMGREPS_GIT = (('ls-files',), ('ls-files', '--others', '--exclude-standard'), ('ls-files', '--deleted'),
                ('ls-remote', '--get-url'), ('remote', 'get-url', 'origin'),
                ('describe', '--match=nah_dont_actually_match', '--always', '--dirty'),
                ('rev-parse', '--show-toplevel'), ('status', '--porcelain'), ('log', '-1'), ('fetch', 'origin'))


def hostile_path(rng, base):
    """1 to 3 components of 1 to 8 random pieces; one case in ten repeats a component to about 200 bytes."""
    path = base
    for _ in range(rng.randint(1, 3)):
        name = ''.join(rng.choice(HOSTILE_PIECES) for _ in range(rng.randint(1, 8)))
        if rng.random() < 0.1:
            name *= 200 // len(os.fsencode(name)) + 1
        while len(os.fsencode(name)) > 200:
            name = name[:-1]
        path /= name if name.strip('.') else name + 'x'   # never . or ..
    return path


def test_no_path_form_lets_git_read_a_repository_the_scan_did_not_choose(tmp_path, monkeypatch, capsys):
    """Generated TMPDIR and checkout paths, under repository layouts that set every command-running git setting:
    no git command, the tool's own or Semgrep's, writes the marker, and the gate result is never weaker than the
    control's (exit 1 with the new P1). Semgrep's git commands run for real in every case; Semgrep itself runs for
    real in the first case and one in 50, and its output for the same staged files is reused in the others."""
    seed = int(os.environ.get('SAST_TRIAGE_SEED', '20261209'))
    with capsys.disabled():
        print(f'seed={seed}')
    rng = random.Random(seed)
    marker = tmp_path / 'MARKER'
    plant_hooks(marker)
    template = planted_checkout(tmp_path / 'template')
    git(template, 'add', '.')
    git(template, 'commit', '-q', '-m', 'pr')
    with open(template / '.git/config', 'a') as config:   # the checkout's own config, as the existing test plants it
        config.write(command_settings(marker).replace('\tbare = false\n', ''))
    layout = plant_bare(template, 'layout', command_settings(marker) + '[core]\n\tworktree = .\n')
    shutil.copyfile(template / '.git/index', layout / 'index')
    shutil.move(layout, tmp_path / 'layout')

    real, outputs, runs, results = runner._bounded_container_run, {}, [], []

    def semgrep(cmd, cwd, env, timeout):
        for args in SEMGREPS_GIT:
            for folder in (cwd, Path(cwd).parent):   # its stage, and a package folder inside the planted layout
                found = subprocess.run(['git', *args], cwd=folder, env=env, capture_output=True, timeout=60)
                assert found.returncode != 0 and not found.stdout, (args, found)   # git found no repository
        staged = tuple(sorted(str(p.relative_to(cwd)) for p in Path(cwd).rglob('*')))
        if staged not in outputs or len(runs) % 50 == 0:
            outputs[staged] = real(cmd, cwd, env, timeout)
        runs.append(cwd)
        return outputs[staged]

    monkeypatch.setattr(runner, '_bounded_container_run', semgrep)
    for case in range(800):
        root = hostile_path(rng, tmp_path / f'c{case}') / 'checkout'
        shutil.copytree(template, root, symlinks=True)
        inside = rng.random() < 0.7
        temporary = hostile_path(rng, root if inside else root.parent)
        shutil.copytree(tmp_path / 'layout', temporary, symlinks=True)
        monkeypatch.setenv('TMPDIR', str(temporary))
        monkeypatch.setattr(tempfile, 'tempdir', None)
        scanned = root / SCANNED_FOLDER
        if rng.random() < 0.3:   # a relative DIRECTORY
            monkeypatch.chdir(root)
            scanned = Path(SCANNED_FOLDER)
        base = ['--base', 'refs/remotes/origin/main'] if rng.random() < 0.5 else []
        status = scan_repo.main([str(scanned), *base, '--json'])
        out, err = capsys.readouterr()
        assert not marker.exists(), (case, str(root), str(temporary))
        if status == 1:
            assert ('app.py', 'P1', True) in {
                (Path(f['path']).name, f['priority'], f['new']) for f in json.loads(out)['findings']}, case
        else:   # a rule file path that TMPDIR makes unusable stops the scan: stricter than the control, never weaker
            assert status == 2 and 'no result issued' in err, (case, status, err)
        results.append(status)
        monkeypatch.chdir(tmp_path)
        shutil.rmtree(tmp_path / f'c{case}')
    with capsys.disabled():
        print(f'cases={len(results)} exit1={results.count(1)} exit2={results.count(2)} semgrep_runs={len(runs)}')
    assert len(runs) >= 500   # cases whose stage Semgrep's git commands ran in


def test_a_pull_request_cannot_commit_a_git_file_that_would_name_another_repository(tmp_path):
    root = planted_checkout(tmp_path)
    empty_blob = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'
    for path in (f'{SCANNED_FOLDER}/.git', f'{SCANNED_FOLDER}/.GIT', 'services/.git/HEAD'):
        with pytest.raises(subprocess.CalledProcessError):
            git(root, 'update-index', '--add', '--cacheinfo', f'100644,{empty_blob},{path}')


def checkout_in_a_worktree(tmp_path):
    root = planted_checkout(tmp_path)
    plant_bare(root, SCANNED_FOLDER)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'pr')
    git(root, 'worktree', 'add', '-q', '-b', 'pr2', str(tmp_path / 'worktree'))
    git(tmp_path / 'worktree', 'update-ref', 'refs/remotes/origin/main', 'main')
    return tmp_path / 'worktree'


def checkout_in_a_submodule(tmp_path):
    upstream = planted_checkout(tmp_path / 'upstream')
    plant_bare(upstream, SCANNED_FOLDER)
    git(upstream, 'add', '.')
    git(upstream, 'commit', '-q', '-m', 'pr')
    superproject = project(tmp_path / 'super', {'README.md': 'super'})
    git(superproject, 'init', '-q', '-b', 'main')
    git(superproject, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(upstream), 'module')
    git(superproject, 'commit', '-q', '-am', 'module')
    return superproject / 'module'   # on pr; its origin/main is the base


@pytest.mark.parametrize('checkout', [checkout_in_a_worktree, checkout_in_a_submodule])
@pytest.mark.parametrize('folder', ['', SCANNED_FOLDER])
def test_base_and_full_scans_of_a_worktree_or_submodule_read_its_own_repository(tmp_path, capsys, checkout, folder):
    scanned = checkout(tmp_path) / folder
    prefix = '' if folder else f'{SCANNED_FOLDER}/'
    assert scan_repo.main([str(scanned), '--base', 'refs/remotes/origin/main', '--json']) == 1
    assert json.loads(capsys.readouterr().out)['files'] == [f'{prefix}app.py']
    assert scan_repo.main([str(scanned), '--json']) == 1
    assert {f'{prefix}app.py', f'{prefix}ok.py'} <= set(json.loads(capsys.readouterr().out)['files'])


def test_every_git_command_reads_only_the_checkouts_repository_and_allows_no_transport(tmp_path, monkeypatch, capsys):
    root = repository(tmp_path / 'checkout').resolve()
    log, wrapper = tmp_path / 'git.log', tmp_path / 'bin' / 'git'
    wrapper.parent.mkdir()
    wrapper.write_text('#!/bin/sh\nprintf "%s|%s|%s|%s|%s\\n" "$*" "${GIT_ALLOW_PROTOCOL-unset}" '
                       '"${GIT_NO_LAZY_FETCH-unset}" "${GIT_DIR-unset}" "$PWD" '
                       f'>> {shlex.quote(str(log))}\n'
                       f'exec {shlex.quote(shutil.which("git"))} "$@"\n')
    wrapper.chmod(0o755)
    monkeypatch.setenv('PATH', f'{wrapper.parent}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('GIT_DIR', str(tmp_path))
    assert scan_repo.main([str(root / 'src'), '--base', 'main', '--json']) == 1   # reads base versions too
    assert scan_repo.main([str(root / 'src'), '--json']) == 1
    capsys.readouterr()
    calls = [call.split('|') for call in log.read_text().splitlines()]
    named = f'--literal-pathspecs --git-dir={root}/.git --work-tree={root} -C {root}/src '
    ours = [call for call in calls if call[0].startswith(named)]
    assert all(call[1:4] == ['', '1', 'unset'] for call in ours)
    assert {next(a for a in call[0].split() if a in ('rev-parse', 'merge-base', 'diff', 'show', 'ls-files'))
            for call in ours} == {'rev-parse', 'merge-base', 'diff', 'show', 'ls-files'}
    # Every other git command is Semgrep's, outside the checkout: in its own package, or in its stage of copied
    # source files. GIT_DIR names the null device, so git looks for no repository.
    scanner = [call for call in calls if call not in ours]
    assert scanner and not any(Path(call[4]).is_relative_to(root) or call[3] != os.devnull for call in scanner)
    assert any(Path(call[4]).name.startswith('prsec_scan_') for call in scanner), scanner


def test_base_outside_a_git_work_tree_stops_without_running_git(tmp_path, capsys):
    root = project(tmp_path, {'app.py': NEW_P1})
    assert scan_repo.main([str(root), '--base', 'main']) == 2
    assert f'not a git repository: no .git in {root} or a folder above it' in capsys.readouterr().err


def test_base_counts_every_finding_as_new_when_the_base_versions_cannot_be_scanned(tmp_path, monkeypatch, capsys):
    root = repository(tmp_path)
    real, calls = scan_repo.run_semgrep, []

    def head_only(paths, repo_root, **options):
        calls.append(repo_root)
        if len(calls) > 1:                                        # the second scan is the base versions
            raise runner.SemgrepInvocationError(2, ['semgrep'], '', 'the old version does not parse')
        return real(paths, repo_root, **options)
    monkeypatch.setattr(scan_repo, 'run_semgrep', head_only)
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    captured = capsys.readouterr()
    assert 'could not be scanned, so every finding counts as new' in captured.err
    assert all(f['new'] for f in json.loads(captured.out)['findings']) and len(calls) == 2


def test_base_scans_once_when_every_finding_is_on_a_changed_line(tmp_path, monkeypatch, capsys):
    root = repository(tmp_path)
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'new-file')
    project(root, {'web/upload.js': 'const total = eval(req.body.total);'})       # a new file: every line added
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'upload')
    real, roots = scan_repo.run_semgrep, []
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda paths, repo_root, **o: roots.append(repo_root) or real(paths, repo_root, **o))
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    assert [(f['path'], f['new_because']) for f in json.loads(capsys.readouterr().out)['findings']] == [
        ('web/upload.js', 'changed lines')]
    assert len(roots) == 1                                        # no base version was scanned


def test_base_scans_changed_files_in_build_dist_vendor_and_coverage_folders(tmp_path, capsys):
    # The GitHub App scans these, so a change must not pass by putting code in such a folder.
    project(tmp_path, {'app/main.py': 'x = 1'})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {'app/build/handler.py': 'import os\nos.system(cmd)', 'web/vendor/lib.js': 'eval(code);',
                       'dist/bundle.js': 'eval(code);', 'coverage/report.js': 'eval(code);',
                       'node_modules/pkg/index.js': 'eval(code);', 'public/app.min.js': 'eval(code);',
                       'docs/notes.md': 'eval(code)'})
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'feature')
    summary = tmp_path / 'summary.md'
    assert scan_repo.main([str(tmp_path), '--base', 'main', '--json', '--markdown', str(summary)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report['files'] == ['app/build/handler.py', 'coverage/report.js', 'dist/bundle.js', 'web/vendor/lib.js']
    assert {f['path'] for f in report['findings'] if f['priority'] == 'P1' and f['new']} == set(report['files'])
    # Still left out, but listed rather than skipped silently.
    assert report['skipped_changed_files'] == ['node_modules/pkg/index.js', 'public/app.min.js']
    assert summary.read_text().endswith('Skipped changed files (dependency or tool folders, or minified): '
                                        '`node_modules/pkg/index.js`, `public/app.min.js`.\n')
    assert scan_repo.main([str(tmp_path), '--base', 'main']) == 1
    out = capsys.readouterr().out
    assert 'Skipped: .git, .hg, .svn, .venv, venv, __pycache__, node_modules folders and minified' in out
    assert 'Skipped changed files: node_modules/pkg/index.js, public/app.min.js\n' in out


def test_full_scan_exits_with_two_when_a_folder_cannot_be_listed(tmp_path, monkeypatch, capsys):
    root = project(tmp_path, {'app.js': 'const a = 1;', 'src/secret/x.js': 'eval(code);'})
    locked, scandir = root / 'src' / 'secret', scan_repo.os.scandir
    def refuse(path='.'):
        if Path(path) == locked:
            raise PermissionError(13, 'Permission denied', str(path))
        return scandir(path)
    monkeypatch.setattr(scan_repo.os, 'scandir', refuse)
    assert scan_repo.main([str(root)]) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'no result issued' in captured.err and 'secret' in captured.err


@pytest.mark.skipif(not hasattr(scan_repo.os, 'geteuid') or scan_repo.os.geteuid() == 0,
                    reason='needs a user that file permissions apply to')
def test_full_scan_exits_with_two_on_a_folder_without_read_permission(tmp_path, capsys):
    root = project(tmp_path, {'app.js': 'const a = 1;', 'src/secret/x.js': 'eval(code);'})
    (root / 'src' / 'secret').chmod(0)
    try:
        assert scan_repo.main([str(root)]) == 2
    finally:
        (root / 'src' / 'secret').chmod(0o755)
    assert 'no result issued' in capsys.readouterr().err


# --sarif: write the triaged findings as SARIF 2.1.0 (F-1.1). Fixtures use ASCII paths only.

def test_sarif_mirrors_the_json_findings_for_a_full_scan(tmp_path, capsys):
    root = project(tmp_path)
    out = tmp_path / 'out.sarif'
    assert scan_repo.main([str(root), '--sarif', str(out), '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    doc = json.loads(out.read_text())
    assert doc['version'] == '2.1.0' and len(doc['runs']) == 1
    run = doc['runs'][0]
    assert run['tool']['driver']['name'] == 'sast-triage'
    # each reported rule id once, in first-appearance order
    assert [r['id'] for r in run['tool']['driver']['rules']] == \
        list(dict.fromkeys(f['rule_id'] for f in report['findings']))
    # one result per --json finding, in the same order, with the same fields
    assert len(run['results']) == len(report['findings'])
    for result, f in zip(run['results'], report['findings']):
        location = result['locations'][0]['physicalLocation']
        assert result['ruleId'] == f['rule_id']
        assert location['artifactLocation']['uri'] == f['path'] and '\\' not in f['path']
        assert location['region']['startLine'] == f['start_line']
        assert location['region']['endLine'] == f['end_line']
        assert result['partialFingerprints']['fingerprint'] == f['fingerprint']
        assert result['properties'] == {'priority': f['priority'], 'new': f['new'],
                                        'new_because': f['new_because'], 'cwe': f['cwe']}
    # level follows the Check Run annotations: new P1 -> error, new P2 -> warning
    assert [r['level'] for r in run['results']] == ['error', 'error', 'warning', 'warning']


def test_sarif_labels_new_and_pre_existing_findings_with_base(tmp_path, capsys):
    root = repository(tmp_path)
    out = tmp_path / 'out.sarif'
    assert scan_repo.main([str(root), '--base', 'main', '--sarif', str(out), '--json']) == 1
    report = json.loads(capsys.readouterr().out)
    results = json.loads(out.read_text())['runs'][0]['results']
    by_json = {(f['path'], f['start_line'], f['rule_id']): f for f in report['findings']}
    assert len(results) == len(report['findings'])
    for result in results:
        location = result['locations'][0]['physicalLocation']
        f = by_json[(location['artifactLocation']['uri'], location['region']['startLine'], result['ruleId'])]
        assert result['properties']['new'] == f['new']
        assert result['properties']['new_because'] == f['new_because']
    # the one pre-existing P1 is a note, not an error
    preexisting = [r for r in results if r['properties']['new'] is False]
    assert len(preexisting) == 1 and preexisting[0]['level'] == 'note'
    assert preexisting[0]['properties']['priority'] == 'P1'


def test_sarif_is_one_empty_run_when_there_is_nothing_to_scan(tmp_path):
    root = project(tmp_path, {'README.md': 'nothing to scan'})
    out = tmp_path / 'out.sarif'
    assert scan_repo.main([str(root), '--sarif', str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc['version'] == '2.1.0' and len(doc['runs']) == 1
    assert doc['runs'][0]['tool']['driver']['name'] == 'sast-triage'
    assert doc['runs'][0]['results'] == []


def test_sarif_is_not_written_on_a_scanner_or_size_error(tmp_path, monkeypatch, capsys):
    root = project(tmp_path / 'repo', {'app.js': 'eval(code);'})
    out = tmp_path / 'out.sarif'
    out.write_bytes(b'OLD')                                   # an existing file must stay unchanged
    def broken(*a, **k):
        raise runner.SemgrepInvocationError(65, ['semgrep'], '', 'boom')
    with monkeypatch.context() as m:
        m.setattr(scan_repo, 'run_semgrep', broken)
        assert scan_repo.main([str(root), '--sarif', str(out)]) == 2
    assert 'scan incomplete' in capsys.readouterr().err
    assert out.read_bytes() == b'OLD'                         # neither created nor overwritten
    fresh = tmp_path / 'fresh.sarif'
    (root / 'big.js').write_text('x' * (1024 * 1024 + 1))     # over the 1 MiB per-file limit
    assert scan_repo.main([str(root), '--sarif', str(fresh)]) == 2
    assert 'big.js' in capsys.readouterr().err and not fresh.exists()


def test_sarif_does_not_change_the_other_output(tmp_path, capsys):
    root = project(tmp_path)
    assert scan_repo.main([str(root), '--json']) == 1
    json_without = capsys.readouterr().out
    assert scan_repo.main([str(root), '--json', '--sarif', str(tmp_path / 'a.sarif')]) == 1
    assert capsys.readouterr().out == json_without
    assert scan_repo.main([str(root)]) == 1
    console_without = capsys.readouterr().out
    assert scan_repo.main([str(root), '--sarif', str(tmp_path / 'b.sarif')]) == 1
    assert capsys.readouterr().out == console_without
    md_without, md_with = tmp_path / 'without.md', tmp_path / 'with.md'
    scan_repo.main([str(root), '--markdown', str(md_without)]); capsys.readouterr()
    scan_repo.main([str(root), '--markdown', str(md_with), '--sarif', str(tmp_path / 'c.sarif')]); capsys.readouterr()
    assert md_without.read_text() == md_with.read_text()


def test_sarif_unwritable_destination_exits_two_without_a_partial_artifact(tmp_path, capsys):
    root = project(tmp_path, {'app.js': 'const a = 1;'})      # a clean scan that would otherwise exit 0
    target = tmp_path / 'no_such_dir' / 'out.sarif'           # the parent directory does not exist
    assert scan_repo.main([str(root), '--sarif', str(target)]) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'could not write the SARIF file' in captured.err
    assert not target.exists() and not target.parent.exists()


def test_sarif_is_written_when_only_the_base_version_scan_fails(tmp_path, monkeypatch, capsys):
    # When only the base-version scan fails, the CLI warns, counts every finding as new and still
    # issues a result (exit 1). AC7 forbids --sarif from changing the exit status, so FILE must be
    # written and mirror --json, whether the destination is fresh or already exists.
    root = repository(tmp_path)
    real, calls = scan_repo.run_semgrep, []
    def head_only(paths, repo_root, **options):
        calls.append(repo_root)
        if len(calls) > 1:                                  # the second scan is the base versions
            raise runner.SemgrepInvocationError(2, ['semgrep'], '', 'the old version does not parse')
        return real(paths, repo_root, **options)
    monkeypatch.setattr(scan_repo, 'run_semgrep', head_only)

    # same exit status with and without --sarif, and --json output is unchanged
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    without = json.loads(capsys.readouterr().out)
    calls.clear()
    fresh = tmp_path / 'fresh.sarif'
    assert scan_repo.main([str(root), '--base', 'main', '--json', '--sarif', str(fresh)]) == 1
    with_sarif = json.loads(capsys.readouterr().out)
    assert with_sarif == without
    assert with_sarif['findings'] and all(f['new'] for f in with_sarif['findings'])   # the fallback: every finding new

    results = json.loads(fresh.read_text())['runs'][0]['results']
    assert [r['ruleId'] for r in results] == [f['rule_id'] for f in with_sarif['findings']]
    assert all(r['properties']['new'] is True for r in results)

    # a pre-existing destination is overwritten with the issued result, not left stale
    existing = tmp_path / 'old.sarif'
    existing.write_bytes(b'OLD')
    calls.clear()
    assert scan_repo.main([str(root), '--base', 'main', '--sarif', str(existing)]) == 1
    capsys.readouterr()
    overwritten = json.loads(existing.read_text())['runs'][0]['results']
    assert [r['ruleId'] for r in overwritten] == [f['rule_id'] for f in with_sarif['findings']]


# --base without the history it needs (F-1.2): exit 2, no result, and the error says what to fetch.
# Fixtures use ASCII file and ref names only.

def command_line(*arguments):
    """Run scan_repo.py the way a user does, for its real exit status, stdout and stderr."""
    return subprocess.run([sys.executable, 'scan_repo.py', *map(str, arguments)], cwd=ROOT,
                          capture_output=True, text=True, timeout=300)


def shallow_clone(tmp_path, *options):
    """`git clone --depth 1` of repository(), on its feature branch: one commit deep, no history."""
    origin = repository(tmp_path / 'origin')
    clone = tmp_path / 'clone'
    git(tmp_path, 'clone', '-q', '--depth', '1', '--branch', 'feature', *options, origin.as_uri(), str(clone))
    assert (clone / '.git' / 'shallow').is_file()
    return clone


def test_base_ref_missing_from_the_checkout_exits_two_names_it_and_says_how_to_fetch_it(tmp_path):
    root = repository(tmp_path / 'repo')
    sarif, summary = tmp_path / 'out.sarif', tmp_path / 'summary.md'
    for output in ([], ['--json'], ['--sarif', sarif, '--markdown', summary]):
        result = command_line(root, '--base', 'origin/missing', *output)
        assert result.returncode == 2, result.stderr
        assert result.stdout == '' and not sarif.exists() and not summary.exists()      # no result
        assert 'error: cannot diff against origin/missing, no result issued.' in result.stderr
        assert 'origin/missing is not a commit in this checkout' in result.stderr
        assert '`git fetch' in result.stderr and '`fetch-depth: 0`' in result.stderr


@pytest.mark.parametrize('base', ['origin/main', 'HEAD~1'])
def test_base_ref_left_out_of_a_shallow_clone_exits_two_and_says_how_to_fetch_it(tmp_path, capsys, base):
    clone = shallow_clone(tmp_path)               # a single-branch clone: neither the base branch nor HEAD's parent
    assert scan_repo.main([str(clone), '--base', base, '--json']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and f'cannot diff against {base}, no result issued' in captured.err
    assert f'{base} is not a commit in this checkout' in captured.err
    assert '`git fetch' in captured.err and '`fetch-depth: 0`' in captured.err


def test_shallow_clone_without_the_merge_base_exits_two_and_says_no_merge_base_was_found(tmp_path, capsys):
    clone = shallow_clone(tmp_path, '--no-single-branch')
    git(clone, 'rev-parse', '--verify', '--quiet', 'origin/main^{commit}')        # the base ref exists here
    sarif, summary = tmp_path / 'out.sarif', tmp_path / 'summary.md'
    for output in ([], ['--json'], ['--sarif', sarif, '--markdown', summary]):
        result = command_line(clone, '--base', 'origin/main', *output)
        assert result.returncode == 2, result.stderr
        assert result.stdout == '' and not sarif.exists() and not summary.exists()      # no result
        assert 'error: cannot diff against origin/main, no result issued.' in result.stderr
        assert 'no merge base was found' in result.stderr and '`fetch-depth: 0`' in result.stderr
        assert 'is not a commit in this checkout' not in result.stderr
    # Once the history is there, the same command on the same clone issues a result.
    git(clone, 'fetch', '-q', '--unshallow')
    assert scan_repo.main([str(clone), '--base', 'origin/main', '--json']) == 1
    captured = capsys.readouterr()
    assert captured.err == '' and json.loads(captured.out)['files'] == ['src/cache.py', 'src/legacy.py', 'web/app.js']


def test_unrelated_history_in_a_full_clone_also_exits_two_with_no_merge_base_found(tmp_path, capsys):
    root = repository(tmp_path)
    git(root, 'switch', '-q', '--orphan', 'unrelated')
    project(root, {'solo.py': 'x = 1'})
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'a second root commit')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'cannot diff against main, no result issued' in captured.err
    assert 'no merge base was found for main and HEAD' in captured.err


@pytest.mark.parametrize('base', ['--output=x', '-x'])
def test_base_starting_with_a_dash_is_refused_with_exit_two_before_git_runs(tmp_path, monkeypatch, capsys, base):
    root = repository(tmp_path)

    def no_git(*a, **k):
        raise AssertionError('git must not run for a base that starts with a dash')
    monkeypatch.setattr(scan_repo.subprocess, 'run', no_git)
    assert scan_repo.main([str(root), f'--base={base}']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'no result issued' in captured.err and f'invalid base: {base}' in captured.err
    assert 'fetch' not in captured.err              # refused as invalid, not reported as missing history
    with pytest.raises(SystemExit) as error:        # as a separate argument, the option parser refuses it
        scan_repo.main([str(root), '--base', base])
    assert error.value.code == 2 and capsys.readouterr().out == ''


def test_other_git_failures_keep_their_own_message_and_get_no_fetch_hint(tmp_path, monkeypatch, capsys):
    # Outside a git repository git says so itself: the base is not "missing from this checkout".
    assert scan_repo.main([str(project(tmp_path / 'plain', {'a.py': 'x = 1'})), '--base', 'main']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'cannot diff against main, no result issued' in captured.err
    assert 'is not a commit in this checkout' not in captured.err and 'fetch-depth' not in captured.err
    # A merge-base lookup that fails for another reason still stops the scan, with git's own words.
    root, real = repository(tmp_path / 'repo'), scan_repo.subprocess.run

    def broken_merge_base(command, *a, **k):
        if 'merge-base' in command:
            return subprocess.CompletedProcess(command, 128, stdout='', stderr='fatal: bad object\n')
        return real(command, *a, **k)
    monkeypatch.setattr(scan_repo.subprocess, 'run', broken_merge_base)
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'cannot diff against main, no result issued.\nfatal: bad object' in captured.err
    assert 'no merge base was found' not in captured.err and 'fetch-depth' not in captured.err


# A successful --base scan, pinned to what 2.2.0 printed: checking for the history must not change it.
BASE_REPORT = '''\
sast-triage scan of {directory}, changes since main
A finding is new when it covers a line changed since the base, or was not in the file before; only a new P1 fails.
1 changed Python, JavaScript and TypeScript files, 41 service-owned rules.
Skipped: .git, .hg, .svn, .venv, venv, __pycache__, node_modules folders and minified *.min.js files.

Changes since main (1 files): FAILURE
  [P1, new] server.js:4  js-child-process-exec  (line unchanged; not in the base version)
### sast-triage — Semgrep summary

**Gate: FAIL** — 1 new P1 finding:
- `server.js:4` js-child-process-exec

| Priority | New | Pre-existing |
|---|---|---|
| P1 | 1 | 0 |
| P2 | 0 | 0 |
| P3 | 0 | 0 |

P1: high or critical severity in runtime code. P2: high or critical in test code, or medium in runtime code. \
P3: everything else. New: on lines changed since main, or not in the file before those changes.
'''
BASE_FINDING = {
    'path': 'server.js', 'start_line': 4, 'end_line': 4, 'severity': 'HIGH', 'rule_id': 'js-child-process-exec',
    'title': 'child_process exec/execSync runs a shell command built at runtime (possible command injection)',
    'message': 'child_process exec/execSync runs a shell command built at runtime (possible command injection)',
    'fix': None, 'cwe': 'CWE-78', 'owasp': 'A03:2021', 'confidence': None, 'likelihood': None,
    'fingerprint': '41093c0958e7832b', 'new': True, 'new_because': 'not in the base version', 'test_code': False,
    'priority': 'P1',
}


def base_json(directory, file, conclusion, findings):
    """The exact --json text of a one-file --base scan against main."""
    counts = {priority: {'new': sum(f['priority'] == priority for f in findings), 'pre-existing': 0}
              for priority in ('P1', 'P2', 'P3')}
    return json.dumps({'directory': str(directory), 'scan': 'changes since main', 'base': 'main', 'files_scanned': 1,
                       'files': [file], 'rules': 41, 'skipped_changed_files': [], 'conclusion': conclusion,
                       'counts': counts, 'findings': findings}, indent=2) + '\n'


def test_successful_base_scan_exit_status_and_output_are_unchanged(tmp_path, capsys):
    root = introduced_elsewhere(tmp_path)
    assert scan_repo.main([str(root), '--base', 'main']) == 1                 # the gate fails: exit 1
    captured = capsys.readouterr()
    assert captured.out == BASE_REPORT.format(directory=root) and captured.err == ''
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    captured = capsys.readouterr()
    assert captured.out == base_json(root, 'server.js', 'failure', [BASE_FINDING]) and captured.err == ''
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'tidy')
    project(root, {'other.js': 'const n = 2;'})
    git(root, 'commit', '-q', '-am', 'tidy')
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 0       # the gate passes: exit 0
    captured = capsys.readouterr()
    assert captured.out == base_json(root, 'other.js', 'success', []) and captured.err == ''


# The Action's `timeout` input (F-1.3). The Scan step of action.yml runs here the way the runner runs it:
# the inputs fill in the step's `env`, then bash runs its script. A stub interpreter records the arguments
# scan_repo.py is given; when not stubbed it then runs them for the real exit status and summary.
# ASCII names only.

def action_definition():
    return yaml.safe_load((ROOT / 'action.yml').read_text())


def action_scan_step():
    return next(step for step in action_definition()['runs']['steps'] if step['name'] == 'Scan')


@pytest.fixture
def scan_step(tmp_path):
    """Run the Scan step for the given Action inputs; inputs left out keep their action.yml defaults.

    Each run gets its own RUNNER_TEMP, and its interpreter records the arguments it is given. With
    stub=True it does nothing else; otherwise it passes them on to the installed test environment, so the
    suite does not pip install or use the network. base_ref is GITHUB_BASE_REF, set on pull request events.
    cwd is the step's working directory: on a runner, the job's workspace. prepare, if given, is called
    with RUNNER_TEMP just before the step runs."""
    runs = []

    def run(directory, stub=False, base_ref=None, cwd=ROOT, prepare=None, **inputs):
        values = {name: str(declared.get('default', '')) for name, declared in action_definition()['inputs'].items()}
        values.update(inputs, path=str(directory))
        step = action_scan_step()
        runner_temp = tmp_path / f'runner temp {len(runs)}'
        runs.append(runner_temp)
        interpreter = runner_temp / 'sast-triage-venv' / 'bin' / 'python'
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" > "$RUNNER_TEMP/arguments"\n'
                               + ('' if stub else f'exec {shlex.quote(sys.executable)} "$@"\n'))
        interpreter.chmod(0o755)
        env = {key: os.environ[key] for key in ('HOME', 'PATH', 'LANG', 'TZ') if key in os.environ}
        env.update({'RUNNER_TEMP': str(runner_temp), 'GITHUB_ACTION_PATH': str(ROOT),
                    'GITHUB_STEP_SUMMARY': str(runner_temp / 'summary.md'), 'PRSEC_LOAD_DOTENV': '0',
                    'PRSEC_MODE': 'local', 'PRSEC_SCANNER_BACKEND': 'local'})
        if base_ref:
            env['GITHUB_BASE_REF'] = base_ref
        env.update({name: re.sub(r'\$\{\{ *inputs\.(\w+) *\}\}', lambda match: values[match[1]], value)
                    for name, value in step.get('env', {}).items()})
        if prepare:
            prepare(runner_temp)
        result = subprocess.run(['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step['run']],
                                cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
        result.runner_temp = runner_temp
        result.report = runner_temp / 'sast-triage.md'
        result.summary = (runner_temp / 'summary.md').read_bytes() if (runner_temp / 'summary.md').exists() else None
        # None when the step stopped before it ran its interpreter.
        result.arguments = ((runner_temp / 'arguments').read_text().splitlines()
                            if (runner_temp / 'arguments').exists() else None)
        return result

    return run


def pre_existing_only(tmp_path):
    """repository() on a branch whose one change leaves its P1 on an untouched line: main passes, a full scan fails."""
    root = repository(tmp_path)
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'docs-only')
    project(root, {'src/legacy.py': "import os\nos.popen('ls')\n# reviewed"})
    git(root, 'commit', '-q', '-am', 'comment')
    return root


def test_action_declares_an_optional_timeout_input_with_an_empty_default():
    declared = action_definition()['inputs']['timeout']
    assert declared['default'] == '' and not declared.get('required') and declared['description']


@pytest.mark.parametrize('inputs,base_ref,base_arguments', [
    ({'base': 'none'}, 'main', []),                              # base: none, a full scan even on a pull request
    ({}, None, []),                                              # no base and no pull request: a full scan
    ({'base': 'release'}, 'main', ['--base', 'release']),        # a base ref
    ({}, 'main', ['--base', 'refs/remotes/origin/main']),        # a pull request's base branch, in full
], ids=['base-none', 'no-base', 'base-ref', 'pull-request-base'])
def test_action_timeout_empty_keeps_todays_arguments_and_600_adds_timeout_600(tmp_path, scan_step, inputs, base_ref,
                                                                             base_arguments):
    for timeout, added in (({}, []), ({'timeout': ''}, []), ({'timeout': '600'}, ['--timeout', '600'])):
        result = scan_step(tmp_path, stub=True, base_ref=base_ref, **inputs, **timeout)
        assert result.returncode == 0, result.stderr
        assert result.arguments == ['-E', '-s', str(ROOT / 'scan_repo.py'), '--markdown',
                                    str(result.report), *base_arguments, *added, '--', str(tmp_path)], timeout


def test_action_timeout_reaches_the_script_only_through_an_environment_variable(tmp_path, scan_step):
    definition = action_definition()
    assert [value for value in action_scan_step()['env'].values() if 'timeout' in value] == ['${{ inputs.timeout }}']
    assert (ROOT / 'action.yml').read_text().count('inputs.timeout') == 1
    for step in definition['runs']['steps']:
        assert '${{' not in step.get('run', ''), f"{step['name']}: an expression is expanded inside the run script"
    # The value stays one argument: bash does not split it, and never runs it.
    hostile = '600 --json; touch "$RUNNER_TEMP/ran" $(touch "$RUNNER_TEMP/ran") `touch "$RUNNER_TEMP/ran"`'
    result = scan_step(tmp_path, stub=True, timeout=hostile)
    assert result.returncode == 0, result.stderr
    assert result.arguments[-4:-2] == ['--timeout', hostile] and not (result.runner_temp / 'ran').exists()


def test_readme_github_action_documents_the_timeout_input_and_its_default():
    section = (ROOT / 'README.md').read_text().split('\n## GitHub Action\n')[1].split('\n## ')[0]
    rows = [line for line in section.splitlines() if line.startswith('| `timeout` |')]
    assert len(rows) == 1, 'the inputs table of README "GitHub Action" needs one `timeout` row'
    default = json.dumps(action_definition()['inputs']['timeout']['default'])        # "", as the README writes it
    assert rows[0].startswith(f'| `timeout` | `{default}` |') and '`--timeout`' in rows[0] and '300 seconds' in rows[0]
    assert f'    timeout: {default} ' in section, 'the workflow example shows the default too'


@pytest.mark.parametrize('base', ['main', 'none'], ids=['base-ref', 'base-none'])
def test_action_timeout_that_is_not_a_whole_number_exits_two_with_no_result_as_the_command_line_does(tmp_path,
                                                                                                    scan_step, base):
    root = pre_existing_only(tmp_path / 'checkout')
    for timeout in ('abc', '1.5', '10s', ' ', '600 --json', '--help'):
        cli = command_line(root, '--timeout', timeout)
        result = scan_step(root, base=base, timeout=timeout)
        assert (cli.returncode, result.returncode) == (2, 2), (timeout, result.stderr)
        assert 'scan_repo.py: error: argument --timeout: ' in result.stderr, timeout
        assert result.stderr.splitlines()[-1] == cli.stderr.splitlines()[-1], timeout
        assert result.stdout == '' and result.summary is None and not result.report.exists(), timeout


@pytest.mark.parametrize('timeout', ['0', '-5', '-1', 'abc'])
def test_timeout_that_is_not_a_positive_whole_number_is_a_usage_error_before_any_scan(tmp_path, monkeypatch, capsys,
                                                                                    scan_step, timeout):
    root = pre_existing_only(tmp_path / 'checkout')
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **o: pytest.fail('the scanner ran'))
    with pytest.raises(SystemExit) as stopped:
        scan_repo.main([str(root), '--timeout', timeout])
    captured = capsys.readouterr()
    assert stopped.value.code == 2 and captured.out == ''
    assert ': error: argument --timeout: ' in captured.err and timeout in captured.err, captured.err
    cli = command_line(root, '--timeout', timeout)
    last = cli.stderr.splitlines()[-1]
    assert cli.returncode == 2 and last.startswith('scan_repo.py: error: argument --timeout: '), cli.stderr
    result = scan_step(root, base='none', timeout=timeout)      # the Action's input reaches the same check
    assert result.returncode == 2 and result.stderr.splitlines()[-1] == last, result.stderr
    assert result.stdout == '' and result.summary is None and not result.report.exists()


@pytest.mark.parametrize('base,code,gate', [
    ('main', 0, b'**Gate: PASS**'),          # a base ref: the P1 is on an untouched line, so pre-existing
    ('none', 1, b'**Gate: FAIL**'),          # base: none: a full scan, where every finding is new
], ids=['base-ref', 'base-none'])
def test_action_timeout_leaves_the_base_arguments_and_gate_result_unchanged(tmp_path, scan_step, base, code, gate):
    root = pre_existing_only(tmp_path / 'checkout')
    base_arguments = [] if base == 'none' else ['--base', base]
    empty = scan_step(root, base=base)
    assert empty.returncode == code, empty.stderr
    assert empty.arguments[5:-2] == base_arguments and gate in empty.summary
    valid = scan_step(root, base=base, timeout='600')
    assert valid.returncode == code, valid.stderr
    assert valid.arguments[5:-2] == [*base_arguments, '--timeout', '600']
    assert (valid.stdout, valid.summary) == (empty.stdout, empty.summary)


# The Action's `sarif` input (F-1.5): the Scan step passes it to scan_repo.py as --sarif. The step runs here as
# for `timeout` above. File names are ASCII only; the SARIF paths have spaces in them.

SARIF_EXAMPLE = 'sast-triage.sarif'           # the path the README workflow example writes and uploads
# The `if` of the README's upload step: a completed scan, whether or not the gate failed.
UPLOAD_IF = "${{ !cancelled() && steps.scan.outcome != 'skipped' && hashFiles('sast-triage.sarif') != '' }}"
ACTION_BASES = pytest.mark.parametrize('inputs,base_ref,base_arguments', [
    ({'base': 'none'}, 'main', []),                              # base: none, a full scan even on a pull request
    ({}, None, []),                                              # no base and no pull request: a full scan
    ({'base': 'release'}, 'main', ['--base', 'release']),        # a base ref
    ({}, 'main', ['--base', 'refs/remotes/origin/main']),        # a pull request's base branch, in full
], ids=['base-none', 'no-base', 'base-ref', 'pull-request-base'])
FULL_AND_BASE = pytest.mark.parametrize('base,code,labels', [
    # a base ref: the P1 is on an untouched line, so pre-existing, and the gate passes
    ('main', 0, [('py-os-popen', False, 'note')]),
    # base: none: a full scan, where every finding is new, and the P1 fails the gate
    ('none', 1, [('py-os-popen', True, 'error'), ('py-weak-md5', True, 'warning'),
                 ('py-insecure-deserialization-pickle-loads', True, 'warning')]),
], ids=['base-ref', 'base-none'])


def readme_github_action():
    return (ROOT / 'README.md').read_text().split('\n## GitHub Action\n')[1].split('\n## ')[0]


def readme_upload_job():
    """The one job of the README "GitHub Action" workflow example that uploads the SARIF file."""
    examples = [text for text in re.findall(r'```yaml\n(.*?)```', readme_github_action(), re.S) if 'upload-sarif' in text]
    assert len(examples) == 1, 'README "GitHub Action" needs one workflow example with an upload step'
    (job,) = yaml.safe_load(examples[0])['jobs'].values()
    return job


def tree(folder):
    """Every path under `folder` with its type and, for a file, its bytes: to show a run left nothing behind."""
    return sorted((path.relative_to(folder).as_posix(), path.is_dir(), None if path.is_dir() else path.read_bytes())
                  for path in folder.rglob('*'))


def test_action_declares_an_optional_sarif_input_with_an_empty_default():
    declared = action_definition()['inputs']['sarif']
    assert declared['default'] == '' and not declared.get('required') and declared['description']


@ACTION_BASES
def test_action_sarif_empty_leaves_the_arguments_unchanged_and_a_path_adds_sarif_with_that_path(
        tmp_path, scan_step, inputs, base_ref, base_arguments):
    absolute, relative = str(tmp_path / 'scan results' / 'sast triage.sarif'), 'scan results/sast triage.sarif'
    for sarif, added in (({}, []), ({'sarif': ''}, []),
                         ({'sarif': absolute}, ['--sarif', absolute]),
                         ({'sarif': relative}, ['--sarif', relative]),
                         ({'sarif': absolute, 'timeout': '600'}, ['--timeout', '600', '--sarif', absolute])):
        result = scan_step(tmp_path, stub=True, base_ref=base_ref, **inputs, **sarif)
        assert result.returncode == 0, result.stderr
        assert result.arguments == ['-E', '-s', str(ROOT / 'scan_repo.py'), '--markdown',
                                    str(result.report), *base_arguments, *added, '--', str(tmp_path)], sarif


def test_action_sarif_reaches_the_script_only_through_an_environment_variable(tmp_path, scan_step):
    assert [value for value in action_scan_step()['env'].values() if 'sarif' in value] == ['${{ inputs.sarif }}']
    assert (ROOT / 'action.yml').read_text().count('inputs.sarif') == 1
    for step in action_definition()['runs']['steps']:
        assert '${{' not in step.get('run', ''), f"{step['name']}: an expression is expanded inside the run script"
    # The value stays one argument: bash does not split it, and never runs it.
    hostile = 'out.sarif --json; touch "$RUNNER_TEMP/ran" $(touch "$RUNNER_TEMP/ran") `touch "$RUNNER_TEMP/ran"`'
    result = scan_step(tmp_path, stub=True, sarif=hostile)
    assert result.returncode == 0, result.stderr
    assert result.arguments[-4:-2] == ['--sarif', hostile] and not (result.runner_temp / 'ran').exists()


@FULL_AND_BASE
def test_action_sarif_writes_the_file_for_a_full_and_a_base_scan_at_a_path_with_spaces(tmp_path, scan_step, base, code,
                                                                                      labels):
    root = pre_existing_only(tmp_path / 'check out')
    base_arguments = [] if base == 'none' else ['--base', base]
    without = scan_step(root, base=base)
    assert without.returncode == code, without.stderr
    by_command_line = tmp_path / 'command line.sarif'
    assert command_line(root, *base_arguments, '--sarif', by_command_line).returncode == code
    (tmp_path / 'scan results').mkdir()
    (root / 'scan results').mkdir()
    for sarif, written in (
            (str(tmp_path / 'scan results' / 'sast triage.sarif'), tmp_path / 'scan results' / 'sast triage.sarif'),
            # A relative path is relative to the step's working directory, the workspace: here the checkout.
            ('scan results/sast triage.sarif', root / 'scan results' / 'sast triage.sarif')):
        result = scan_step(root, base=base, sarif=sarif, cwd=root)
        assert result.returncode == code, result.stderr
        assert result.arguments[5:-2] == [*base_arguments, '--sarif', sarif]
        # The same file the command line writes for this scan, and no other file beside it.
        assert written.read_bytes() == by_command_line.read_bytes()
        assert [path.name for path in written.parent.iterdir()] == ['sast triage.sarif']
        # The gate result, the report and the job summary are the ones of a scan without the input.
        assert (result.stdout, result.summary) == (without.stdout, without.summary)
    document = json.loads(by_command_line.read_text())
    assert document['version'] == '2.1.0' and len(document['runs']) == 1
    assert [(r['ruleId'], r['properties']['new'], r['level']) for r in document['runs'][0]['results']] == labels


@pytest.mark.parametrize('inputs', [
    {'base': 'none'},                              # a full scan with a file over the 1 MiB limit
    {'base': 'main'},                              # the same file, changed since the base
    {'base': 'origin/missing'},                    # a base ref that is not in the checkout
    {'base': 'none', 'timeout': 'abc'},            # a usage error
], ids=['full-scan-size-limit', 'base-scan-size-limit', 'base-ref-missing', 'usage-error'])
def test_action_sarif_is_not_created_and_an_existing_file_is_unchanged_when_the_scan_exits_two(tmp_path, scan_step,
                                                                                              inputs):
    root = pre_existing_only(tmp_path / 'check out')
    project(root, {'big.js': 'x' * (1024 * 1024 + 1)})
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'a file over the limit')
    folder = tmp_path / 'scan results'
    folder.mkdir()
    (folder / 'existing file.sarif').write_bytes(b'OLD')
    before = tree(folder)
    for name in ('fresh file.sarif', 'existing file.sarif'):
        result = scan_step(root, sarif=str(folder / name), **inputs)
        assert result.returncode == 2, result.stderr
        assert result.arguments[-4:-2] == ['--sarif', str(folder / name)]
        assert result.stdout == '' and result.summary is None and not result.report.exists()      # no result
        assert tree(folder) == before, name                  # nothing created, the existing file unchanged


@pytest.mark.parametrize('base', ['main', 'none'], ids=['base-ref', 'base-none'])
def test_action_sarif_path_that_cannot_be_written_exits_two_with_no_partial_artifact(tmp_path, scan_step, base):
    root = pre_existing_only(tmp_path / 'check out')
    folder = tmp_path / 'scan results'
    (folder / 'a folder.sarif').mkdir(parents=True)             # the path is a folder
    (folder / 'a file').write_bytes(b'KEPT')                    # the path is below a file
    (folder / 'read only').mkdir()
    (folder / 'read only' / 'existing file.sarif').write_bytes(b'OLD')
    targets = [folder / 'no such folder' / 'out.sarif', folder / 'a folder.sarif', folder / 'a file' / 'out.sarif']
    if hasattr(os, 'geteuid') and os.geteuid() != 0:            # file permissions do not stop root
        targets += [folder / 'read only' / 'fresh file.sarif', folder / 'read only' / 'existing file.sarif']
    before = tree(folder)
    (folder / 'read only').chmod(0o555)
    try:
        for target in targets:
            result = scan_step(root, base=base, sarif=str(target))
            assert result.returncode == 2, (target, result.stderr)
            assert 'could not write the SARIF file' in result.stderr and 'no result issued' in result.stderr
            assert result.stdout == '', target                   # no report either
            assert result.summary is None and not result.report.exists(), target      # and no summary
            assert tree(folder) == before, target                # no SARIF file, whole or partial, and no temporary
    finally:
        (folder / 'read only').chmod(0o755)


# --markdown and --sarif are written as one result: when either destination can't be written, the scan stops with
# exit status 2 and neither file is created or changed. [W-sast-triage-17] [W-sast-triage-36]

OUTPUT_ERROR = {'markdown': 'error: could not write the Markdown file {}: ',   # then why, on the same one line
                'sarif': 'error: could not write the SARIF file {}: '}


def unwritable(folder, kind, name):
    """A destination in `folder` that can't be written: in a missing folder, an existing folder, below a file, or
    with a name longer than a file system allows."""
    if kind == 'missing folder':
        return folder / 'no such folder' / name
    if kind == 'name too long':
        return folder / ('x' * 300 + name)
    if kind == 'existing folder':
        (folder / name).mkdir()
        return folder / name
    (folder / 'a file').write_bytes(b'KEPT')
    return folder / 'a file' / name


@pytest.mark.parametrize('kind', ['missing folder', 'existing folder', 'below a file', 'name too long'])
@pytest.mark.parametrize('failing,other', [('markdown', 'sarif'), ('sarif', 'markdown')])
def test_an_output_that_cannot_be_written_exits_two_and_neither_output_is_created_or_changed(tmp_path, capsys, kind,
                                                                                           failing, other):
    root = project(tmp_path / 'project')
    folder = tmp_path / 'scan results'
    folder.mkdir()
    target = unwritable(folder, kind, 'out.md' if failing == 'markdown' else 'out.sarif')
    (folder / 'existing file').write_bytes(b'OLD')
    before = tree(folder)
    for written, output in ((folder / 'fresh file', []), (folder / 'existing file', ['--json'])):
        assert scan_repo.main([str(root), f'--{failing}', str(target), f'--{other}', str(written), *output]) == 2
        captured = capsys.readouterr()
        assert captured.out == '', output                    # no report and no JSON
        assert captured.err.startswith(OUTPUT_ERROR[failing].format(target)), captured.err
        assert len(captured.err.splitlines()) == 1, captured.err   # one line, a folder too
        assert tree(folder) == before, written               # no file created or changed, and no temporary


def refuse_rename(source, destination, replace=os.replace, **handles):
    """os.replace as for a SARIF destination that is a mount point, or another user's file in a sticky folder such as
    /tmp: the temporary can be written beside it, but renaming it into place fails. Other files are renamed."""
    if not str(destination).endswith('.sarif'):
        return replace(source, destination, **handles)
    raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), f'{source} -> {destination}')


def test_a_sarif_file_that_fails_only_when_renamed_into_place_leaves_no_new_markdown_file(tmp_path, monkeypatch,
                                                                                         capsys):
    root = project(tmp_path / 'project')
    folder = tmp_path / 'scan results'
    folder.mkdir()
    sarif = folder / 'out.sarif'

    monkeypatch.setattr(scan_repo.os, 'replace', refuse_rename)
    assert scan_repo.main([str(root), '--markdown', str(folder / 'out.md'), '--sarif', str(sarif)]) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err.startswith(OUTPUT_ERROR['sarif'].format(sarif)), captured.err
    assert tree(folder) == []                                # no Markdown file, no SARIF file and no temporary


@pytest.mark.parametrize('name', ['out.md'])   # a link to out.md is refused before any work (CLASHES)
def test_a_sarif_file_that_fails_only_when_renamed_into_place_leaves_an_existing_markdown_file_as_it_was(
        tmp_path, monkeypatch, capsys, name):
    root = project(tmp_path / 'project')
    folder = tmp_path / 'scan results'
    folder.mkdir()
    (folder / 'out.md').write_bytes(b'OLD summary\n')
    (folder / 'out.md').chmod(0o640)
    (folder / 'link to out.md').symlink_to('out.md')
    sarif = folder / 'out.sarif'
    sarif.write_bytes(b'OLD sarif\n')
    before, mode = tree(folder), (folder / 'out.md').stat().st_mode

    monkeypatch.setattr(scan_repo.os, 'replace', refuse_rename)
    for output in ([], ['--json']):
        assert scan_repo.main([str(root), '--markdown', str(folder / name), '--sarif', str(sarif), *output]) == 2
        captured = capsys.readouterr()
        assert captured.out == '', output                    # no report and no JSON
        assert captured.err.startswith(OUTPUT_ERROR['sarif'].format(sarif)), captured.err
        assert len(captured.err.splitlines()) == 1, captured.err      # the error and its reason, on one line
        assert tree(folder) == before, output                # both files keep their bytes, and no temporary
        assert (folder / 'link to out.md').is_symlink() and (folder / 'out.md').stat().st_mode == mode


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() == 0, reason='file permissions do not stop root')
def test_an_existing_markdown_file_that_cannot_be_read_back_is_named_when_the_sarif_rename_fails(tmp_path,
                                                                                                 monkeypatch, capsys):
    # The one case the scan can't undo, as the README says: it can write the file but not read its old content.
    root = project(tmp_path / 'project')
    summary, sarif = tmp_path / 'out.md', tmp_path / 'out.sarif'
    summary.write_bytes(b'OLD summary\n')
    summary.chmod(0o200)
    monkeypatch.setattr(scan_repo.os, 'replace', refuse_rename)
    try:
        assert scan_repo.main([str(root), '--markdown', str(summary), '--sarif', str(sarif)]) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and captured.err.startswith(OUTPUT_ERROR['sarif'].format(sarif)), captured.err
        assert f'\nerror: the Markdown file {summary} could not be put back as it was: ' in captured.err
        summary.chmod(0o600)
        assert summary.read_text().startswith('### sast-triage — Semgrep summary') and not sarif.exists()
    finally:
        summary.chmod(0o600)


def test_markdown_in_a_missing_folder_exits_two_with_an_error_instead_of_a_traceback(tmp_path):
    target, sarif = tmp_path / 'no such folder' / 'out.md', tmp_path / 'out.sarif'
    for output in ([], ['--json']):
        result = command_line('tests/fixtures/project', '--markdown', target, '--sarif', sarif, *output)
        assert result.returncode == 2, result.stderr        # not 1, the status of a failed gate
        assert result.stdout == '' and 'Traceback' not in result.stderr, result.stderr
        assert result.stderr.startswith(OUTPUT_ERROR['markdown'].format(target)), result.stderr
        assert not sarif.exists() and not target.parent.exists()


def test_both_outputs_are_written_as_before_when_both_can_be_written(tmp_path, capsys):
    root = project(tmp_path / 'project')
    assert scan_repo.main([str(root), '--json']) == 1
    json_without = capsys.readouterr().out
    markdown, sarif = tmp_path / 'out.md', tmp_path / 'out.sarif'
    for existing in (False, True):                           # created, then replaced
        assert scan_repo.main([str(root), '--json', '--markdown', str(markdown), '--sarif', str(sarif)]) == 1
        captured = capsys.readouterr()
        assert captured.out == json_without and captured.err == '', existing
        assert markdown.read_text().startswith('### sast-triage — Semgrep summary')
        assert json.loads(sarif.read_text())['version'] == '2.1.0'
        assert sorted(path.name for path in tmp_path.iterdir()) == ['out.md', 'out.sarif', 'project']


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() == 0, reason='file permissions do not stop root')
def test_action_markdown_that_cannot_be_written_exits_two_adds_no_summary_and_writes_no_sarif(tmp_path, scan_step):
    # The Action writes its summary to RUNNER_TEMP, so only a RUNNER_TEMP that can't be written stops it there.
    root = pre_existing_only(tmp_path / 'check out')
    folder = tmp_path / 'scan results'
    folder.mkdir()
    (folder / 'existing file.sarif').write_bytes(b'OLD')
    before = tree(folder)
    temporaries = []

    def read_only(runner_temp):
        temporaries.append(runner_temp)
        runner_temp.chmod(0o555)

    try:
        for name in ('fresh file.sarif', 'existing file.sarif'):
            result = scan_step(root, base='none', sarif=str(folder / name), prepare=read_only)
            assert result.returncode == 2, result.stderr
            assert 'Traceback' not in result.stderr, result.stderr
            assert OUTPUT_ERROR['markdown'].format(result.report) in result.stderr, result.stderr
            assert result.stdout == '' and result.summary is None and not result.report.exists(), name
            assert tree(folder) == before, name              # no SARIF file created or changed, and no temporary
    finally:
        for runner_temp in temporaries:
            runner_temp.chmod(0o755)


@pytest.mark.parametrize('base', ['main', 'none'], ids=['base-ref', 'base-none'])
def test_action_sarif_path_that_is_not_a_valid_argument_exits_two_before_the_scan(tmp_path, scan_step, base):
    root = pre_existing_only(tmp_path / 'check out')
    workspace = tmp_path / 'work space'
    workspace.mkdir()
    for sarif in ('--json', '-o', '--sarif'):                    # values the command line reads as options
        cli = command_line(root, '--sarif', sarif)
        result = scan_step(root, base=base, sarif=sarif, cwd=workspace)
        assert (cli.returncode, result.returncode) == (2, 2), (sarif, result.stderr)
        assert 'scan_repo.py: error: argument --sarif: expected one argument' in result.stderr, sarif
        assert result.stderr.splitlines()[-1] == cli.stderr.splitlines()[-1], sarif
        assert result.stdout == '' and result.summary is None and not result.report.exists(), sarif
        assert tree(workspace) == [], sarif


def test_readme_github_action_documents_the_sarif_input_and_its_default():
    section = readme_github_action()
    rows = [line for line in section.splitlines() if line.startswith('| `sarif` |')]
    assert len(rows) == 1, 'the inputs table of README "GitHub Action" needs one `sarif` row'
    default = json.dumps(action_definition()['inputs']['sarif']['default'])          # "", as the README writes it
    assert rows[0].startswith(f'| `sarif` | `{default}` |') and '`--sarif`' in rows[0]
    assert f'    sarif: {default} ' in section, 'the workflow example shows the default too'
    assert len(action_definition()['inputs']) == 5 and 'All five inputs are optional' in section


def test_readme_github_action_shows_a_separate_upload_step_pinned_to_a_full_commit_sha():
    section, job = readme_github_action(), readme_upload_job()
    steps = job['steps']
    (scan,) = [step for step in steps if step.get('uses', '').startswith('lansiquo/sast-triage@')]
    (upload,) = [step for step in steps if step.get('uses', '').startswith('github/codeql-action/upload-sarif@')]
    assert steps.index(upload) > steps.index(scan)                # a step of the user's workflow, after the scan
    assert re.fullmatch(r'[0-9a-f]{40}', upload['uses'].split('@')[1]), 'pin the upload step to a full commit SHA'
    assert scan['with'] == {'sarif': SARIF_EXAMPLE} and upload['with'] == {'sarif_file': SARIF_EXAMPLE}
    # It needs security-events: write, and the README says so.
    assert job['permissions']['security-events'] == 'write' and '`security-events: write`' in section
    # sast-triage itself still uses no token and no other actions: said in the README, and true of action.yml.
    assert 'uses no token and no other actions' in ' '.join(section.split())
    assert all('uses' not in step for step in action_definition()['runs']['steps'])
    assert 'token' not in (ROOT / 'action.yml').read_text().lower()


def test_readme_upload_step_checks_for_a_completed_scan_so_it_never_uploads_a_stale_file(tmp_path, scan_step):
    steps = readme_upload_job()['steps']
    clean, scan, upload = steps[-3:]
    assert clean == {'run': f'rm -rf {SARIF_EXAMPLE}'}            # the step right before the scan
    assert scan['id'] == 'scan' and upload['if'] == UPLOAD_IF
    assert [step for step in steps if 'run' in step] == [clean]  # and no step prints the file to the log

    root = pre_existing_only(tmp_path / 'check out')              # the job's workspace
    path, outside = root / SARIF_EXAMPLE, tmp_path / 'outside.sarif'
    outside.write_bytes(b'OLD')

    def upload_runs(outcome):
        """UPLOAD_IF in a job that was not cancelled, given the Scan step's outcome.

        hashFiles() is empty unless its pattern matches a file in the workspace; a folder matches through
        the files in it."""
        matched = path.is_file() or (path.is_dir() and any(found.is_file() for found in path.rglob('*')))
        return outcome != 'skipped' and matched

    def job(stale, **inputs):
        """The example's steps after the checkout, which brought `stale` along at the SARIF path."""
        stale()
        assert upload_runs('skipped') is False                    # an earlier step failed: the scan never ran
        subprocess.run(['bash', '--noprofile', '--norc', '-e', '-c', clean['run']], cwd=root, check=True, timeout=60)
        return scan_step(root, sarif=SARIF_EXAMPLE, cwd=root, **inputs)

    def stale_folder():
        path.mkdir()
        (path / 'old.sarif').write_bytes(b'OLD')

    stale_file, stale_link = (lambda: path.write_bytes(b'OLD')), (lambda: path.symlink_to(outside))
    # A completed scan, exit 0 or exit 1: the file is this scan's own, and the step uploads it.
    for stale, base, code, outcome in ((stale_file, 'main', 0, 'success'), (stale_folder, 'none', 1, 'failure')):
        result = job(stale, base=base)
        assert result.returncode == code, result.stderr
        assert path.is_file() and not path.is_symlink() and json.loads(path.read_text())['version'] == '2.1.0'
        assert upload_runs(outcome) is True
        path.unlink()
    # A scan that stops with exit status 2: nothing is at the path, so nothing is uploaded.
    (root / 'big.js').write_text('x' * (1024 * 1024 + 1))        # over the 1 MiB per-file limit
    for stale in (stale_file, stale_folder, stale_link):
        result = job(stale, base='none')
        assert result.returncode == 2, result.stderr
        assert not os.path.lexists(path) and upload_runs('failure') is False
    assert outside.read_bytes() == b'OLD'                        # removing a link leaves its target alone


def test_readme_clean_step_cannot_hide_changed_source_files_from_a_base_scan(tmp_path, scan_step):
    # A pull request that puts source code at the SARIF path does not get a scan without it: the scan stops.
    clean = readme_upload_job()['steps'][-3]
    assert clean == {'run': f'rm -rf {SARIF_EXAMPLE}'}
    root = pre_existing_only(tmp_path / 'check out')
    project(root, {f'{SARIF_EXAMPLE}/handler.py': 'import os\nos.system(cmd)'})
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'source code at the SARIF path')
    subprocess.run(['bash', '--noprofile', '--norc', '-e', '-c', clean['run']], cwd=root, check=True, timeout=60)
    result = scan_step(root, base='main', sarif=SARIF_EXAMPLE, cwd=root)
    assert result.returncode == 2, result.stderr
    assert 'no result issued' in result.stderr and result.stdout == '' and result.summary is None
    assert not os.path.lexists(root / SARIF_EXAMPLE)             # and there is nothing to upload


# File names of the scanned project must not reach the console in a form a CI runner acts on. GitHub
# Actions reads a workflow command from an output line that starts with `::name::` (after any spaces),
# and from `##[name]` anywhere in a line. The same names without those characters print as before.

LINE_START = 'a\n::warning::spoofed.js'      # a line feed, then the command at the start of the next line
CARRIAGE_RETURN = 'c\r::warning::spoofed.js'  # the runner ends a line at a carriage return as well
MID_LINE = 'b##[warning]spoofed.js'          # the older form, read anywhere in a line
HOSTILE = [LINE_START, MID_LINE, CARRIAGE_RETURN]   # in the order the scan sorts them


def command_lines(captured):
    """Every line of stdout and stderr that a runner would read as a workflow command."""
    return [line for stream in (captured.out, captured.err) for line in stream.splitlines()
            if re.search(r'^\s*::|##\[', line)]


def test_hostile_file_names_cannot_issue_workflow_commands_from_the_report_or_the_gate_list(tmp_path, capsys):
    root = project(tmp_path, {**dict.fromkeys(HOSTILE, 'eval(code);'), 'ok.js': 'eval(code);'})
    assert scan_repo.main([str(root)]) == 1
    captured = capsys.readouterr()
    assert command_lines(captured) == []
    assert ('\nFull scan (4 files): FAILURE\n'
            '  [P1, new] a?::warning::spoofed.js:1  js-dangerous-eval\n'
            '  [P1, new] b#?[warning]spoofed.js:1  js-dangerous-eval\n'
            '  [P1, new] c?::warning::spoofed.js:1  js-dangerous-eval\n'
            '  [P1, new] ok.js:1  js-dangerous-eval\n') in captured.out
    assert ('**Gate: FAIL** — 4 new P1 findings:\n'
            '- `a?::warning::spoofed.js:1` js-dangerous-eval\n'
            '- `b#?[warning]spoofed.js:1` js-dangerous-eval\n'
            '- `c?::warning::spoofed.js:1` js-dangerous-eval\n'
            '- `ok.js:1` js-dangerous-eval\n\n') in captured.out
    assert captured.err == ''


def test_hostile_file_names_cannot_issue_workflow_commands_from_json_and_decode_to_the_same_names(tmp_path, capsys):
    root = project(tmp_path, dict.fromkeys(HOSTILE, 'eval(code);'))
    assert scan_repo.main([str(root), '--json']) == 1
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.err == ''
    assert captured.out.count('"b#\\u0023[warning]spoofed.js"') == 2      # in files, and as the finding's path
    report = json.loads(captured.out)
    assert report['files'] == HOSTILE and report['conclusion'] == 'failure'
    assert [(f['priority'], f['new'], f['path']) for f in report['findings']] == [('P1', True, name) for name in HOSTILE]


@pytest.mark.parametrize('arguments', [[], ['--json']], ids=['report', 'json'])
def test_hostile_file_names_cannot_issue_workflow_commands_from_the_1_mib_error(tmp_path, capsys, arguments):
    root = project(tmp_path, {**dict.fromkeys(HOSTILE, 'x' * (1024 * 1024 + 1)), 'app.js': 'eval(code);'})
    assert scan_repo.main([str(root), *arguments]) == 2
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.out == ''
    assert captured.err == ('error: over the 1 MiB per-file scan limit, no result issued: '
                            'a?::warning::spoofed.js, b#?[warning]spoofed.js, c?::warning::spoofed.js\n')


@pytest.mark.parametrize('folder', ['x##[warning]spoofed', 'y\n::warning::spoofed', 'z\r::warning::spoofed'])
def test_hostile_folder_names_cannot_issue_workflow_commands_when_a_folder_cannot_be_listed(tmp_path, monkeypatch,
                                                                                         capsys, folder):
    root = project(tmp_path, {'app.js': 'const a = 1;', f'{folder}/x.js': 'eval(code);'})
    locked, scandir = root / folder, scan_repo.os.scandir
    def refuse(path='.'):
        if Path(path) == locked:
            raise PermissionError(13, 'Permission denied', str(path))
        return scandir(path)
    monkeypatch.setattr(scan_repo.os, 'scandir', refuse)
    assert scan_repo.main([str(root)]) == 2
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.out == ''
    assert captured.err.startswith('error: cannot list the project files, no result issued.\n[Errno 13] ')
    assert 'spoofed' in captured.err


def test_hostile_file_names_cannot_issue_workflow_commands_when_the_scan_cannot_read_a_file(tmp_path, monkeypatch,
                                                                                           capsys):
    root = project(tmp_path, {'app.js': 'eval(code);'})
    def unreadable(*a, **k):
        raise OSError(36, 'File name too long', f'/stage/{MID_LINE}')
    monkeypatch.setattr(scan_repo, 'run_semgrep', unreadable)
    assert scan_repo.main([str(root)]) == 2
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.out == ''
    assert captured.err == ("error: scan incomplete, no result issued.\n"
                            "[Errno 36] File name too long: '/stage/b#?[warning]spoofed.js'\n")


def test_a_scanner_error_of_several_lines_prints_as_before(tmp_path, monkeypatch, capsys):
    root = project(tmp_path, {'app.js': 'eval(code);'})
    error = runner.SemgrepInvocationError(65, ['semgrep', '--json', '.'], '', 'Scanner skipped requested source files')
    def broken(*a, **k):
        raise error
    monkeypatch.setattr(scan_repo, 'run_semgrep', broken)
    assert scan_repo.main([str(root)]) == 2
    assert capsys.readouterr().err == ('error: scan incomplete, no result issued.\nSemgrep failed (exit=65).\n'
                                       'Command: semgrep --json .\nSTDERR (truncated):\n'
                                       'Scanner skipped requested source files\n')


# The next three print sites exist only with --base. The diff is replaced, so these tests do not depend
# on git or on how it reports such names; they check only what main() prints for the names it is given.

@pytest.mark.parametrize('arguments', [[], ['--json']], ids=['report', 'json'])
@pytest.mark.parametrize('base', [True, False], ids=['changed files', 'full scan'])
def test_hostile_file_names_cannot_issue_workflow_commands_from_the_skipped_changed_files(tmp_path, monkeypatch,
                                                                                         capsys, arguments, base):
    monkeypatch.setattr(scan_repo, 'changes_since', lambda root, base: ({}, {}, list(HOSTILE)))
    monkeypatch.setattr(scan_repo, 'source_files', lambda root: ([], [(name, 'virtual environment') for name in HOSTILE]))
    assert scan_repo.main([str(tmp_path), *(['--base', 'main'] if base else []), *arguments]) == 0
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.err == ''
    if arguments:
        report = json.loads(captured.out)
        assert (report['skipped_changed_files'] if base else [p['path'] for p in report['skipped_paths']]) == HOSTILE
    elif base:
        assert ('\nSkipped changed files: a?::warning::spoofed.js, b#?[warning]spoofed.js, c?::warning::spoofed.js\n'
                in captured.out)
    else:
        assert ('\nSkipped: a?::warning::spoofed.js (virtual environment), b#?[warning]spoofed.js (virtual '
                'environment), c?::warning::spoofed.js (virtual environment).\n' in captured.out)


def test_hostile_file_names_cannot_issue_workflow_commands_from_the_missing_changed_files(tmp_path, monkeypatch,
                                                                                         capsys):
    monkeypatch.setattr(scan_repo, 'changes_since', lambda root, base: (dict.fromkeys(HOSTILE), {}, []))
    assert scan_repo.main([str(tmp_path), '--base', 'main']) == 2
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.out == ''
    assert captured.err == ('error: changed files are missing from the working tree, no result issued: '
                            'a?::warning::spoofed.js, b#?[warning]spoofed.js, c?::warning::spoofed.js\n')


GIT_ERROR = "fatal: bad path 'a\n  ::warning::spoofed' in 'b##[warning]spoofed'\nhint: c\r::warning::spoofed"


@pytest.mark.parametrize('site', ['diff', 'base versions'])
def test_file_names_in_a_git_error_cannot_issue_workflow_commands_and_its_other_lines_print_as_before(
        tmp_path, monkeypatch, capsys, site):
    root = project(tmp_path, {'app.js': 'const a = 1;'})
    def refuse(*a, **k):
        raise scan_repo.DiffError(GIT_ERROR, 128)
    if site == 'diff':
        monkeypatch.setattr(scan_repo, 'changes_since', refuse)
        first = 'error: cannot diff against main, no result issued.\n'
    else:
        monkeypatch.setattr(scan_repo, 'changes_since', lambda root, base: ({'app.js': set()}, {'app.js': 'app.js'}, []))
        monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [])
        monkeypatch.setattr(scan_repo, 'base_findings', refuse)
        first = 'error: cannot read the base versions from main, no result issued.\n'
    assert scan_repo.main([str(root), '--base', 'main']) == 2
    captured = capsys.readouterr()
    assert command_lines(captured) == [] and captured.out == ''
    assert captured.err == (first + "fatal: bad path 'a\n?  ::warning::spoofed' in 'b#?[warning]spoofed'\n"
                            "hint: c?::warning::spoofed\n")
    # An ordinary error of several lines keeps every line as git wrote it.
    def ordinary(*a, **k):
        raise scan_repo.DiffError("fatal: bad object\nhint: see 'git fsck' ::: [1] # ##", 128)
    monkeypatch.setattr(scan_repo, 'changes_since' if site == 'diff' else 'base_findings', ordinary)
    assert scan_repo.main([str(root), '--base', 'main']) == 2
    assert capsys.readouterr().err == first + "fatal: bad object\nhint: see 'git fsck' ::: [1] # ##\n"


def test_log_safe_changes_only_control_characters_and_the_command_prefix():
    for ordinary in ('src/app.js', 'routes/[id]/page#1.tsx', 'docs/c#/#[x]/##.py', 'naïve/файл ①.py',
                     'a b/~$tmp (1)::x.js', 'emoji/\U0001f469‍\U0001f4bb.py'):
        assert scan_repo.log_safe(ordinary) == ordinary
        assert scan_repo.log_safe(ordinary, lines=True) == ordinary
    assert scan_repo.log_safe('a\r\n::error::x\t##[error]y\x00\x1b[0m\x7f\x85  z') == \
        'a??::error::x?#?[error]y??[0m????z'
    assert scan_repo.log_safe('###[##[') == '##?[#?['
    assert scan_repo.log_safe('  　::error::x\n::stop-commands::t\nok ::x', lines=True) == \
        '?  　::error::x\n?::stop-commands::t\nok ::x'
    assert json.loads(scan_repo.log_safe(json.dumps(['a\\##[x]', '###[']), json_text=True)) == ['a\\##[x]', '###[']
    assert '##[' not in scan_repo.log_safe(json.dumps(['a\\##[x]', '###[']), json_text=True)


# --github-annotations (F-1.4): after the report, one GitHub Actions workflow command per finding, which a
# runner turns into an annotation. A command is an output line of the form `::name key=value,key=value::message`.
# The tests read the output the way the runner does: runner_commands() follows TryParseV2 in the runner's
# ActionCommand.cs, and the two tables below are the runner's own.

DATA_ESCAPES = (('\r', '%0D'), ('\n', '%0A'), ('%', '%25'))
PROPERTY_ESCAPES = (('\r', '%0D'), ('\n', '%0A'), (':', '%3A'), (',', '%2C'), ('%', '%25'))
LEVEL_COMMAND = {'failure': 'error', 'warning': 'warning', 'notice': 'notice'}     # Check Run level -> command
EVAL = 'eval() runs code built at runtime (possible code injection)'              # js-dangerous-eval's message
SPECIAL = 'a,b:c%d\ne.js'                             # a comma, a colon, a percent sign and a line feed


def runner_unescape(value, escapes):
    for character, escape in escapes:
        value = value.replace(escape, character)
    return value


def runner_commands(*streams):
    """Every workflow command a runner reads from the step's output, unescaped: (name, properties, message).

    The runner ends a line at a line feed or a carriage return and skips leading whitespace. A line that
    then starts with `::` and holds a second `::` is a command: the second `::` ends its name and properties.
    """
    commands = []
    for stream in streams:
        for line in re.split('[\r\n]', stream):
            line = line.lstrip()
            end = line.find('::', 2)
            if not line.startswith('::') or end < 0:
                continue
            name, _, properties = line[2:end].partition(' ')
            pairs = [pair.split('=', 1) for pair in properties.strip().split(',') if pair]
            commands.append((name, {pair[0]: runner_unescape(pair[1], PROPERTY_ESCAPES)
                                    for pair in pairs if len(pair) == 2 and all(pair)},
                             runner_unescape(line[end + 2:], DATA_ESCAPES)))
    return commands


def expected_commands(findings, directory=None):
    """The commands for triaged findings, as --json lists them: the App's annotations, in its order, at most 200."""
    return [(LEVEL_COMMAND[annotation['annotation_level']],
             {'file': f"{directory}/{f['path']}" if directory else f['path'], 'line': str(f['start_line']),
              'endLine': str(f['end_line']), 'title': annotation['title']},
             f"{annotation['message']}\nRule: {f['rule_id']}" + (f", {f['cwe']}" if f['cwe'] else ''))
            for f, annotation in zip(findings, runner.to_github_annotations(findings)[:200])]


def scanner_finding(path, line, severity='HIGH', rule_id='js-dangerous-eval', text=EVAL, cwe='CWE-95'):
    """A finding as run_semgrep() returns it."""
    return {'path': path, 'start_line': line, 'end_line': line, 'severity': severity, 'rule_id': rule_id,
            'title': text, 'message': text, 'fix': None, 'cwe': cwe, 'owasp': None, 'confidence': None,
            'likelihood': None}


def new_and_pre_existing(tmp_path):
    """A branch that adds one P1 to a file whose other P1 was already there: one new, one pre-existing."""
    project(tmp_path, {'src/legacy.py': "import os\nos.popen('ls')"})
    git(tmp_path, 'init', '-q', '-b', 'main')
    git(tmp_path, 'add', '.')
    git(tmp_path, 'commit', '-q', '-m', 'base')
    git(tmp_path, 'switch', '-q', '-c', 'feature')
    project(tmp_path, {'src/legacy.py': "import os\nos.popen('ls')\n\nos.system(cmd)"})
    git(tmp_path, 'commit', '-q', '-am', 'feature')
    return tmp_path


def test_github_annotations_prints_one_workflow_command_per_finding_after_the_report_with_the_apps_levels(
        tmp_path, monkeypatch, capsys):
    root = project(tmp_path)
    monkeypatch.chdir(root)
    assert scan_repo.main(['.', '--json']) == 1
    findings = json.loads(capsys.readouterr().out)['findings']
    assert scan_repo.main(['.']) == 1
    report = capsys.readouterr().out
    assert scan_repo.main(['.', '--github-annotations']) == 1
    captured = capsys.readouterr()
    assert captured.out.startswith(report) and captured.err == ''                # after the report
    printed = captured.out[len(report):].splitlines()
    assert len(printed) == len(findings) == 4                                      # one per finding
    # file, line, endLine and title, then the message
    assert printed[0] == ('::error file=server.js,line=2,endLine=2,'
                          f'title=[P1%2C new] {EVAL}::{EVAL}%0ARule: js-dangerous-eval, CWE-95')
    assert [line.split(',')[0] for line in printed] == [
        '::error file=server.js', '::error file=tools/report.py',                 # new P1
        '::warning file=routes/redirect.ts', '::warning file=test/routes.test.js']     # new P2
    assert runner_commands(captured.out, captured.err) == expected_commands(findings)
    assert not list(root.rglob('EXECUTED'))


def test_github_annotations_use_the_apps_levels_error_for_a_new_p1_warning_for_a_new_p2_notice_otherwise():
    triaged = [dict(scanner_finding('app.js', line), priority=priority, new=new, new_because=None, test_code=False,
                    fingerprint=None)
               for line, (priority, new) in enumerate([('P1', True), ('P2', True), ('P3', True), ('P1', False),
                                                       ('P2', False), ('P3', False)], 1)]
    commands = runner_commands('\n'.join(scan_repo.workflow_commands(triaged, Path('.'))))
    assert [(name, properties['title'].split(']')[0] + ']', properties['line']) for name, properties, _ in commands] == [
        ('error', '[P1, new]', '1'), ('warning', '[P2, new]', '2'), ('notice', '[P3, new]', '3'),
        ('notice', '[P1, pre-existing]', '4'), ('notice', '[P2, pre-existing]', '5'),
        ('notice', '[P3, pre-existing]', '6')]
    # The App's own levels for the same findings.
    assert [name for name, _, _ in commands] == [LEVEL_COMMAND[annotation['annotation_level']]
                                                 for annotation in runner.to_github_annotations(triaged)]


def test_github_annotations_prints_at_most_200_commands_in_the_apps_annotation_order_p1_first(tmp_path, monkeypatch,
                                                                                             capsys):
    root = project(tmp_path, {'app.js': 'const a = 1;', 'lib/util.py': 'x = 1', 'test/app.test.js': 'const b = 2;'})
    # 250 findings, the scanner listing the lowest priority first: 90 P3, 120 P2 (50 of them in test code), 40 P1.
    found = ([scanner_finding('lib/util.py', line, 'LOW', 'py-low', 'low') for line in range(1, 91)]
             + [scanner_finding('app.js', line, 'MEDIUM', 'js-medium', 'medium') for line in range(1, 71)]
             + [scanner_finding('test/app.test.js', line) for line in range(1, 51)]
             + [scanner_finding('app.js', line) for line in range(71, 111)])
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [dict(f) for f in found])
    assert scan_repo.main([str(root), '--json']) == 1
    findings = json.loads(capsys.readouterr().out)['findings']
    assert len(findings) == 250
    assert scan_repo.main([str(root), '--github-annotations']) == 1
    captured = capsys.readouterr()
    commands = runner_commands(captured.out, captured.err)
    assert len(commands) == 200 and len(command_lines(captured)) == 200
    assert commands == expected_commands(findings, root)          # the App's first 200 annotations, in its order
    assert [name for name, _, _ in commands] == ['error'] * 40 + ['warning'] * 120 + ['notice'] * 40
    assert '| P1 | 40 | 0 |\n| P2 | 120 | 0 |\n| P3 | 90 | 0 |' in captured.out   # the report still counts all 250
    # 200 findings are all annotated; the 201st is the first one left out.
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [dict(f) for f in found[:200]])
    assert scan_repo.main([str(root), '--github-annotations']) == 0
    captured = capsys.readouterr()
    assert len(runner_commands(captured.out, captured.err)) == 200
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [dict(f) for f in found[:201]])
    assert scan_repo.main([str(root), '--github-annotations']) == 0
    captured = capsys.readouterr()
    assert len(runner_commands(captured.out, captured.err)) == 200


def test_github_annotations_escape_a_path_with_a_comma_colon_percent_sign_and_line_feed_into_exactly_one_command_line(
        tmp_path, monkeypatch, capsys):
    project(tmp_path, {SPECIAL: 'eval(code);'})
    monkeypatch.chdir(tmp_path)
    assert scan_repo.main(['.', '--github-annotations']) == 1
    captured = capsys.readouterr()
    line = ('::error file=a%2Cb%3Ac%25d%0Ae.js,line=1,endLine=1,'
            f'title=[P1%2C new] {EVAL}::{EVAL}%0ARule: js-dangerous-eval, CWE-95')      # the escaped path
    assert captured.out.endswith('\n' + line + '\n') and captured.err == ''
    assert command_lines(captured) == [line]                      # exactly one command line in stdout and stderr
    ((name, properties, message),) = runner_commands(captured.out, captured.err)
    assert name == 'error' and properties['file'] == SPECIAL      # which the runner unescapes to the path
    assert properties == {'file': SPECIAL, 'line': '1', 'endLine': '1', 'title': f'[P1, new] {EVAL}'}
    assert message == f'{EVAL}\nRule: js-dangerous-eval, CWE-95'


@pytest.mark.parametrize('name', [
    'c\rd.js',                                    # a carriage return ends a line for the runner as well
    '%0A::error::spoofed.js',                     # a line feed already written as its escape stays those four characters
    '%250A%3A%2C%0D.js',
    'e,line=9,title=spoofed.js',                  # would add properties
    'f::error file=spoofed.js::spoofed.js',       # would end the properties
    'dir,1\n::error::x/g:h%.js',                  # the same characters in a folder name
    ' i .js',
], ids=['carriage-return', 'escaped-line-feed', 'escapes', 'properties', 'separator', 'folder', 'spaces'])
def test_github_annotations_escape_every_path_into_one_command_whose_file_is_that_path(tmp_path, monkeypatch,
                                                                                    capsys, name):
    project(tmp_path, {name: 'eval(code);', 'ok.js': 'eval(code);'})
    monkeypatch.chdir(tmp_path)
    assert scan_repo.main(['.', '--github-annotations']) == 1
    captured = capsys.readouterr()
    commands = runner_commands(captured.out, captured.err)
    assert len(command_lines(captured)) == 2 and len(commands) == 2
    assert sorted(properties['file'] for _, properties, _ in commands) == sorted([name, 'ok.js'])
    for command, properties, message in commands:
        assert command == 'error' and message == f'{EVAL}\nRule: js-dangerous-eval, CWE-95'
        assert set(properties) == {'file', 'line', 'endLine', 'title'} and properties['title'] == f'[P1, new] {EVAL}'
        assert (properties['line'], properties['endLine']) == ('1', '1') and (tmp_path / properties['file']).is_file()


def test_github_annotations_file_is_the_scanned_directory_joined_with_the_finding_path(tmp_path, monkeypatch, capsys):
    workspace = project(tmp_path / 'work space', {'svc,1:x%/api/app.js': 'eval(code);', 'app.js': 'eval(code);'})
    monkeypatch.chdir(workspace)
    for directory, files in (('.', ['app.js', 'svc,1:x%/api/app.js']),
                             ('svc,1:x%', ['svc,1:x%/api/app.js']),
                             ('./svc,1:x%/api/', ['svc,1:x%/api/app.js']),
                             (str(workspace / 'svc,1:x%'), [f'{workspace}/svc,1:x%/api/app.js'])):
        assert scan_repo.main([directory, '--github-annotations']) == 1
        captured = capsys.readouterr()
        assert [properties['file'] for _, properties, _ in runner_commands(captured.out, captured.err)] == files
        # A runner reads a relative file from the workspace, where the command ran.
        assert all((workspace / file).is_file() for file in files)
        if directory == 'svc,1:x%':
            assert '\n::error file=svc%2C1%3Ax%25/api/app.js,line=1,endLine=1,title=' in captured.out


@pytest.mark.parametrize('base', [[], ['--base', 'main']], ids=['full', 'base'])
def test_github_annotations_with_json_exits_two_with_a_usage_error(tmp_path, base):
    root = repository(tmp_path / 'repo')
    sarif, summary = tmp_path / 'out.sarif', tmp_path / 'summary.md'
    for arguments in (['--github-annotations', '--json'], ['--json', '--github-annotations'],
                      ['--json', '--github-annotations', '--sarif', sarif, '--markdown', summary]):
        result = command_line(root, *base, *arguments)
        assert result.returncode == 2, result.stderr
        assert result.stdout == '' and not sarif.exists() and not summary.exists()          # no result
        assert result.stderr.startswith('usage: scan_repo.py ')
        assert 'scan_repo.py: error: --github-annotations cannot be used with --json' in result.stderr
        assert 'unrecognized arguments' not in result.stderr
    # Each of the two alone is accepted.
    assert command_line(root, *base, '--json').returncode == 1
    assert command_line(root, *base, '--github-annotations').returncode == 1


def test_github_annotations_scanner_or_git_error_exits_two_and_prints_no_workflow_command(tmp_path, monkeypatch,
                                                                                         capsys):
    root = repository(tmp_path / 'repo')

    def no_command(arguments, error):
        assert scan_repo.main([str(root), '--github-annotations', *arguments]) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and error in captured.err and 'no result issued' in captured.err
        assert runner_commands(captured.out, captured.err) == [] and command_lines(captured) == []

    def broken(*a, **k):
        raise runner.SemgrepInvocationError(65, ['semgrep'], '', 'Scanner skipped requested source files')

    def refuse(*a, **k):
        raise scan_repo.DiffError('fatal: bad object', 128)

    # The same scans print a command per finding when nothing goes wrong.
    for arguments, findings in (([], 5), (['--base', 'main'], 4)):
        assert scan_repo.main([str(root), '--github-annotations', *arguments]) == 1
        captured = capsys.readouterr()
        assert len(runner_commands(captured.out, captured.err)) == findings
    no_command(['--base', 'no-such-branch'], 'cannot diff against no-such-branch')        # git: no such ref
    with monkeypatch.context() as m:                                                       # git cannot run
        m.setattr(scan_repo.subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError('git')))
        no_command(['--base', 'main'], 'cannot diff against main')
    with monkeypatch.context() as m:                                                       # git: the base versions
        m.setattr(scan_repo, 'base_findings', refuse)
        no_command(['--base', 'main'], 'cannot read the base versions from main')
    with monkeypatch.context() as m:                                                       # the scanner
        m.setattr(scan_repo, 'run_semgrep', broken)
        no_command([], 'scan incomplete')
        no_command(['--base', 'main'], 'scan incomplete')
    no_command(['--sarif', str(tmp_path / 'no such folder' / 'out.sarif')], 'could not write the SARIF file')
    (root / 'big.js').write_text('x' * (1024 * 1024 + 1))                                  # over the per-file limit
    no_command([], 'over the 1 MiB per-file scan limit')


def test_without_github_annotations_the_output_is_unchanged_and_the_flag_only_adds_lines_after_the_report(tmp_path,
                                                                                                         capsys):
    root = introduced_elsewhere(tmp_path / 'repo')
    runs = {}
    for name, flag in (('without', []), ('with', ['--github-annotations'])):
        summary, sarif = tmp_path / f'{name}.md', tmp_path / f'{name}.sarif'
        assert scan_repo.main([str(root), '--base', 'main', '--markdown', str(summary), '--sarif', str(sarif),
                               *flag]) == 1
        runs[name] = (capsys.readouterr(), summary.read_bytes(), sarif.read_bytes())
    (without, *written), (flagged, *written_with_the_flag) = runs['without'], runs['with']
    assert without.out == BASE_REPORT.format(directory=root) and without.err == ''     # what 2.2.0 printed
    assert runner_commands(without.out, without.err) == [] and command_lines(without) == []
    assert flagged.out.startswith(without.out) and flagged.err == ''
    assert flagged.out[len(without.out):].count('\n') == 1 and len(command_lines(flagged)) == 1
    assert written_with_the_flag == written                 # the same Markdown summary and SARIF file
    assert scan_repo.main([str(root), '--base', 'main', '--json']) == 1
    captured = capsys.readouterr()
    assert captured.out == base_json(root, 'server.js', 'failure', [BASE_FINDING]) and captured.err == ''
    # Nothing to scan: nothing to annotate, and the same report.
    empty = project(tmp_path / 'docs', {'README.md': 'nothing to scan'})
    assert scan_repo.main([str(empty)]) == 0
    report = capsys.readouterr().out
    assert scan_repo.main([str(empty), '--github-annotations']) == 0
    assert capsys.readouterr().out == report


def test_github_annotations_base_fixture_one_new_one_pre_existing_yields_matching_levels_without_changing_the_gate(
        tmp_path, monkeypatch, capsys):
    root = new_and_pre_existing(tmp_path)
    monkeypatch.chdir(root)
    assert scan_repo.main(['.', '--base', 'main', '--json']) == 1
    new, old = json.loads(capsys.readouterr().out)['findings']
    assert (new['rule_id'], new['priority'], new['new']) == ('py-os-system', 'P1', True)
    assert (old['rule_id'], old['priority'], old['new']) == ('py-os-popen', 'P1', False)
    assert scan_repo.main(['.', '--base', 'main']) == 1                                # the gate fails on the new P1
    report = capsys.readouterr().out
    assert scan_repo.main(['.', '--base', 'main', '--github-annotations']) == 1       # and fails the same way
    captured = capsys.readouterr()
    assert captured.out.startswith(report) and captured.err == ''
    assert captured.out[len(report):] == (
        f"::error file=src/legacy.py,line=4,endLine=4,title=[P1%2C new] {new['title']}"
        f"::{new['message']}%0ARule: py-os-system, CWE-78\n"
        f"::notice file=src/legacy.py,line=2,endLine=2,title=[P1%2C pre-existing] {old['title']}"
        f"::{old['message']}%0ARule: py-os-popen, CWE-78\n")
    # With only the pre-existing finding left the gate passes, with and without the flag, and it is still a notice.
    git(root, 'switch', '-q', 'main')
    git(root, 'switch', '-q', '-c', 'docs-only')
    project(root, {'src/legacy.py': "import os\nos.popen('ls')\n# reviewed"})
    git(root, 'commit', '-q', '-am', 'comment')
    assert scan_repo.main(['.', '--base', 'main']) == 0
    report = capsys.readouterr().out
    assert '**Gate: PASS**' in report
    assert scan_repo.main(['.', '--base', 'main', '--github-annotations']) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith(report)
    assert [(name, properties['file'], properties['line'])
            for name, properties, _ in runner_commands(captured.out, captured.err)] == [('notice', 'src/legacy.py', '2')]


# What a pull request controls is the file names; the finding text comes from the service-owned rules. Both
# are escaped the same way, so the scanner is replaced here to give every finding hostile text too.
HOSTILE_NAMES = [
    *HOSTILE,
    'd\x0b::error::spoofed.js', 'e ::error::spoofed.js', 'f\x85::error::spoofed.js',     # other line ends
    'g,line=9,title=spoofed::spoofed.js',
    'h%0A::error::spoofed.js',
    'i\n  ::error file=spoofed.js,line=1::spoofed\r\n::notice::spoofed/##[error]spoofed/j.js',
]
HOSTILE_TEXT = ('eval\n::error file=spoofed.js,line=1,title=spoofed::spoofed\r::warning::spoofed\r\n  ::notice::spoofed '
                '##[error]spoofed %0A::error::spoofed\x0b::error::spoofed ::error::spoofed\x85::error::spoofed, '
                'title=spoofed::spoofed')


def carried(text):
    """Text as an annotation carries it: line feeds and carriage returns survive, the other characters
    log_safe() replaces do not."""
    return re.sub(r'[\x00-\x09\x0b\x0c\x0e-\x1f\x7f-\x9f  ]', '?', text).replace('##[', '#?[')


@pytest.mark.parametrize('base', [[], ['--base', 'main']], ids=['full', 'base'])
def test_hostile_file_names_and_finding_text_cannot_create_an_extra_workflow_command(tmp_path, monkeypatch, capsys,
                                                                                    base):
    names = sorted(HOSTILE_NAMES)
    root = project(tmp_path, dict.fromkeys(names, 'eval(code);'))
    monkeypatch.setattr(scan_repo, 'changes_since', lambda root, base: (dict.fromkeys(names), {}, []))
    monkeypatch.setattr(scan_repo, 'run_semgrep',
                        lambda paths, *a, **k: [scanner_finding(path, 1, text=HOSTILE_TEXT) for path in paths])
    assert scan_repo.main([str(root), *base, '--github-annotations']) == 1
    captured = capsys.readouterr()
    # In the whole of stdout and stderr, the only lines of a workflow-command form are the annotation lines:
    # one per finding, at the end of stdout.
    lines = command_lines(captured)
    assert len(lines) == len(names) == 9
    assert captured.out.splitlines()[-len(names):] == lines and captured.err == ''
    assert all(line.startswith('::error file=') and '##[' not in line for line in lines)
    assert not re.search(r'[\x00-\x09\x0b-\x1f\x7f-\x9f  ]', captured.out)     # and no control character
    # Read as the runner reads them, they are exactly those commands, each with the finding's own values.
    commands = runner_commands(captured.out, captured.err)
    assert len(commands) == len(names)
    for (command, properties, message), name in zip(commands, names):
        assert command == 'error' and set(properties) == {'file', 'line', 'endLine', 'title'}
        assert properties['file'] == carried(f'{root}/{name}')
        assert (properties['line'], properties['endLine']) == ('1', '1')
        assert properties['title'] == carried(f'[P1, new] {HOSTILE_TEXT}'[:255])
        assert message == carried(f'{HOSTILE_TEXT}\nRule: js-dangerous-eval, CWE-95')
    # Without the flag the same scan prints no command at all.
    assert scan_repo.main([str(root), *base]) == 1
    assert command_lines(capsys.readouterr()) == []


# The Action's `annotations` input (F-1.4): "true" adds --github-annotations, "false" (the default) adds
# nothing, and any other value stops the step before the scan. The step runs here as for `timeout` above.

def test_action_declares_an_optional_annotations_input_with_the_default_false():
    declared = action_definition()['inputs']['annotations']
    assert declared['default'] == 'false' and not declared.get('required') and declared['description']


@ACTION_BASES
def test_action_annotations_true_adds_the_flag_and_false_leaves_the_arguments_unchanged(tmp_path, scan_step, inputs,
                                                                                       base_ref, base_arguments):
    for annotations, added in (({}, []), ({'annotations': 'false'}, []),
                               ({'annotations': 'true'}, ['--github-annotations']),
                               ({'annotations': 'true', 'timeout': '600', 'sarif': 'out.sarif'},
                                ['--timeout', '600', '--sarif', 'out.sarif', '--github-annotations'])):
        result = scan_step(tmp_path, stub=True, base_ref=base_ref, **inputs, **annotations)
        assert result.returncode == 0, result.stderr
        assert result.arguments == ['-E', '-s', str(ROOT / 'scan_repo.py'), '--markdown',
                                    str(result.report), *base_arguments, *added, '--', str(tmp_path)], annotations


@pytest.mark.parametrize('base', ['main', 'none'], ids=['base-ref', 'base-none'])
def test_action_annotations_value_other_than_true_or_false_exits_two_before_scanning(tmp_path, scan_step, base):
    root = pre_existing_only(tmp_path / 'checkout')
    for value in ('', 'yes', 'no', '1', '0', 'True', 'FALSE', ' true', 'true ', 'true\n', 'true false', 'true --json',
                  '--github-annotations', '*', '::error::spoofed', '##[error]spoofed',
                  'true; touch "$RUNNER_TEMP/ran" $(touch "$RUNNER_TEMP/ran") `touch "$RUNNER_TEMP/ran"`'):
        result = scan_step(root, base=base, annotations=value)
        assert result.returncode == 2, (value, result.stderr)
        assert result.arguments is None, value                   # before scanning: scan_repo.py never ran
        assert result.stdout == '' and result.summary is None and not result.report.exists(), value     # no result
        assert result.stderr == 'error: the annotations input must be "true" or "false", no result issued.\n', value
        assert not (result.runner_temp / 'ran').exists(), value
    for value, code in (('true', 0), ('false', 0)) if base == 'main' else (('true', 1), ('false', 1)):
        assert scan_step(root, base=base, annotations=value).returncode == code, value


def test_action_annotations_reaches_the_script_only_through_an_environment_variable():
    assert [value for value in action_scan_step()['env'].values() if 'annotations' in value] == \
        ['${{ inputs.annotations }}']
    assert (ROOT / 'action.yml').read_text().count('inputs.annotations') == 1
    for step in action_definition()['runs']['steps']:
        assert '${{' not in step.get('run', ''), f"{step['name']}: an expression is expanded inside the run script"


@FULL_AND_BASE
def test_action_annotations_true_prints_the_commands_of_the_command_line_without_changing_the_gate_or_the_summary(
        tmp_path, scan_step, base, code, labels):
    root = pre_existing_only(tmp_path / 'check out')
    base_arguments = [] if base == 'none' else ['--base', base]
    without = scan_step(root, base=base)
    assert without.returncode == code, without.stderr
    assert runner_commands(without.stdout, without.stderr) == []          # the default prints no command
    result = scan_step(root, base=base, annotations='true')
    assert result.returncode == code, result.stderr                       # the gate is unchanged
    assert result.arguments[5:-2] == [*base_arguments, '--github-annotations']
    assert (result.summary, result.stderr) == (without.summary, without.stderr)
    assert result.stdout.startswith(without.stdout)                       # the report, then the commands
    by_command_line = command_line(root, *base_arguments, '--github-annotations')
    assert (by_command_line.returncode, by_command_line.stdout) == (code, result.stdout)
    commands = runner_commands(result.stdout, result.stderr)
    assert [name for name, _, _ in commands] == [{'note': 'notice'}.get(level, level) for _, _, level in labels]
    for (_, properties, message), (rule, new, _) in zip(commands, labels):
        assert f'\nRule: {rule}, ' in message
        assert properties['title'].startswith('[P1, new] ' if new and rule == 'py-os-popen' else
                                              '[P2, new] ' if new else '[P1, pre-existing] ')
        assert Path(properties['file']).is_file()


def test_action_annotations_file_is_the_path_input_joined_with_the_finding_path_so_it_resolves_against_the_workspace(
        tmp_path, scan_step):
    workspace = introduced_elsewhere(tmp_path / 'work space', folder='svc/api/')
    for path, file in (('svc/api', 'svc/api/server.js'), ('./svc/api/', 'svc/api/server.js'),
                       ('svc', 'svc/api/server.js'), ('.', 'svc/api/server.js'),
                       # An absolute path stays absolute; the runner itself makes it relative to the workspace.
                       (str(workspace / 'svc'), f'{workspace}/svc/api/server.js')):
        result = scan_step(path, cwd=workspace, base='main', annotations='true')
        assert result.returncode == 1, result.stderr
        ((name, properties, _),) = runner_commands(result.stdout, result.stderr)
        assert (name, properties['file'], properties['line'], properties['endLine']) == ('error', file, '4', '4')
        assert (workspace / properties['file']).is_file()          # the file the annotation lands on
        assert result.stdout.count('\n::error file=') == 1


def test_hostile_file_names_cannot_create_an_extra_workflow_command_in_the_actions_step_output(tmp_path, scan_step):
    # The real scanner on real files: the whole step output, as a runner would read it.
    names = sorted([*HOSTILE, SPECIAL, 'g,line=9,title=spoofed::spoofed.js', 'h%0A::error::spoofed.js',
                    'i\n  ::error file=spoofed.js,line=1::spoofed\r::notice::spoofed/j.js'])
    workspace = project(tmp_path / 'work space', dict.fromkeys(names, 'eval(code);'))
    result = scan_step('.', cwd=workspace, base='none', annotations='true')
    assert result.returncode == 1, result.stderr
    lines = command_lines(SimpleNamespace(out=result.stdout, err=result.stderr))
    assert len(lines) == len(names) == 7 and result.stdout.split('\n')[-len(names) - 1:-1] == lines
    assert all(line.startswith('::error file=') and '##[' not in line for line in lines)
    commands = runner_commands(result.stdout, result.stderr)
    assert [(command, carried(name)) for command, name in zip(['error'] * 7, names)] == \
        [(command, properties['file']) for command, properties, _ in commands]
    assert all(message == f'{EVAL}\nRule: js-dangerous-eval, CWE-95' for _, _, message in commands)


def test_readme_documents_the_github_annotations_flag_and_the_annotations_input_with_its_default():
    readme = (ROOT / 'README.md').read_text()
    usage = next(line for line in readme.splitlines() if line.startswith('scan_repo.py DIRECTORY '))
    assert '[--github-annotations]' in usage and '`--github-annotations`' in readme
    section = readme_github_action()
    rows = [line for line in section.splitlines() if line.startswith('| `annotations` |')]
    assert len(rows) == 1, 'the inputs table of README "GitHub Action" needs one `annotations` row'
    default = json.dumps(action_definition()['inputs']['annotations']['default'])    # "false", as the README writes it
    assert rows[0].startswith(f'| `annotations` | `{default}` |') and '`--github-annotations`' in rows[0]
    assert f'    annotations: {default} ' in section, 'the workflow example shows the default too'


# The Action's `path` input is the directory to scan, whatever its name. A value that starts with "-" must reach
# scan_repo.py as that directory, never as one of its options: `path: -h` printed the help and passed the step
# with exit status 0, with no scan and no summary. The step runs here as for `timeout` above. [W-sast-triage-29]
DASH_PATHS = pytest.mark.parametrize('name', ['-h', '--help', '--he', '-weird', '--json'])


@DASH_PATHS
def test_action_path_that_starts_with_a_dash_is_the_directory_scanned(tmp_path, scan_step, name):
    workspace = project(tmp_path / 'workspace' / name, {'app.js': 'const total = eval(req.body.preTax);'}).parent
    result = scan_step(name, cwd=workspace)
    assert result.stdout.startswith(f'sast-triage full scan of {name}\n'), result.stdout
    assert result.returncode == 1, result.stderr
    assert b'**Gate: FAIL**' in result.summary
    assert result.arguments[-2:] == ['--', name]
    by_command_line = subprocess.run([sys.executable, str(ROOT / 'scan_repo.py'), '--', name], cwd=workspace,
                                     capture_output=True, text=True, timeout=300)
    assert (by_command_line.returncode, by_command_line.stdout) == (1, result.stdout)


def test_action_path_that_starts_with_a_dash_passes_the_gate_only_after_its_scan(tmp_path, scan_step):
    workspace = project(tmp_path / 'workspace' / '-h', {'app.js': 'const total = 1;'}).parent
    result = scan_step('-h', cwd=workspace)
    assert result.stdout.startswith('sast-triage full scan of -h\n'), result.stdout
    assert result.returncode == 0, result.stderr
    assert b'**Gate: PASS**' in result.summary and '\n1 Python, JavaScript and TypeScript files, ' in result.stdout


@DASH_PATHS
def test_action_path_that_starts_with_a_dash_and_is_no_directory_exits_two_with_no_result(tmp_path, scan_step, name):
    result = scan_step(name, cwd=tmp_path)
    assert result.returncode == 2, result.stdout
    assert result.stderr.splitlines()[-1] == f'scan_repo.py: error: not a directory: {name}'
    assert result.stdout == '' and result.summary is None and not result.report.exists()


@pytest.mark.parametrize('base,code,gate', [
    ('main', 0, b'**Gate: PASS**'),          # a base ref: the P1 is on an untouched line, so pre-existing
    ('none', 1, b'**Gate: FAIL**'),          # base: none: a full scan, where every finding is new
], ids=['base-ref', 'base-none'])
def test_action_path_that_starts_with_a_dash_keeps_every_other_input(tmp_path, scan_step, base, code, gate):
    root = pre_existing_only(tmp_path / '-h')
    inputs = {'base': base, 'timeout': '600', 'sarif': 'out.sarif', 'annotations': 'true'}
    by_name = scan_step('-h', cwd=tmp_path, **inputs)
    assert by_name.stdout.startswith(('sast-triage scan of -h, ', 'sast-triage full scan of -h\n')), by_name.stdout
    assert by_name.returncode == code, by_name.stderr
    sarif = (tmp_path / 'out.sarif').read_bytes()
    by_path = scan_step(root, cwd=tmp_path, **inputs)        # the same folder by a path that does not start with "-"
    assert by_path.returncode == code, by_path.stderr
    base_arguments = [] if base == 'none' else ['--base', base]
    assert by_name.arguments[3:] == ['--markdown', str(by_name.report), *base_arguments, '--timeout', '600',
                                     '--sarif', 'out.sarif', '--github-annotations', '--', '-h']
    assert gate in by_name.summary and by_name.summary == by_path.summary
    assert sarif == (tmp_path / 'out.sarif').read_bytes()
    assert by_name.stdout.replace('-h', str(root)) == by_path.stdout


def test_command_line_scans_a_directory_that_starts_with_a_dash_after_double_dash_and_h_still_shows_help(
        tmp_path, monkeypatch, capsys):
    project(tmp_path / '-h', {'app.js': 'const total = eval(req.body.preTax);'})
    monkeypatch.chdir(tmp_path)
    assert scan_repo.main(['--json', '--', '-h']) == 1
    assert json.loads(capsys.readouterr().out)['directory'] == '-h'
    for arguments, code, stream, text in ((['--', '-weird'], 2, 'err', 'error: not a directory: -weird\n'),
                                          (['-h'], 0, 'out', 'usage: '),
                                          (['--help'], 0, 'out', 'usage: '),
                                          # without `--` an unknown word that starts with "-" stays a usage error
                                          (['-weird'], 2, 'err', 'the following arguments are required: directory')):
        with pytest.raises(SystemExit) as error:
            scan_repo.main(arguments)
        assert error.value.code == code, arguments
        assert text in getattr(capsys.readouterr(), stream), arguments


# --import-sarif: triage a Semgrep or CodeQL report instead of scanning (F-3.3, F-3.4).

FIXTURES = ROOT / 'tests' / 'fixtures' / 'sarif'
# The files the fixture reports name, long enough for every region they give.
REPORTED = {'src/server.js': '\n'.join(f'const line{n} = {n};' for n in range(1, 31)),
            'app/util.py': "import hashlib\n\n\nhashlib.md5(b'x')\nprint(1)",
            '__tests__/server.test.js': '\n'.join(f'// {n}' for n in range(1, 8))}
REPOSITORY = 'https://github.com/example/project'


def sarif(*results, tool='Scanner', repository=None, **run):
    """A minimal SARIF 2.1.0 report: (rule id, path, line, level) per result."""
    run = {'tool': {'driver': {'name': tool}}, 'results': [
        {'ruleId': rule, 'level': level, 'message': {'text': 'Risk'},
         'partialFingerprints': {'primaryLocationLineHash': 'same:1'},
         'locations': [{'physicalLocation': {'artifactLocation': {'uri': path}, 'region': {'startLine': line}}}]}
        for rule, path, line, level in results], **run}
    if repository:
        run['versionControlProvenance'] = [{'repositoryUri': repository}]
    return json.dumps({'version': '2.1.0', 'runs': [run]})


def imported(root, *args, reports=(), base_reports=()):
    """scan_repo.main with each report written to a file outside the project, and --json."""
    argv = [str(root), '--json', *args]
    for flag, texts in (('--import-sarif', reports), ('--base-sarif', base_reports)):
        for number, text in enumerate(texts):
            path = root.parent / f'{flag[2:]}-{number}.sarif'
            path.write_bytes(text if isinstance(text, bytes) else text.encode())
            argv += [flag, str(path)]
    return scan_repo.main(argv)


def labels(capsys):
    report = json.loads(capsys.readouterr().out)
    return report, [(f['priority'], f['new'], f['path'], f['start_line'], f['rule_id']) for f in report['findings']]


def test_import_exits_1_for_a_new_p1_in_a_semgrep_or_codeql_report_or_both(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: pytest.fail('an import scans nothing'))
    root = project(tmp_path / 'project', REPORTED)
    semgrep, codeql = ((FIXTURES / name).read_text() for name in ('semgrep.sarif', 'codeql.sarif'))
    assert imported(root, reports=[semgrep]) == 1
    report, found = labels(capsys)
    assert found == [('P1', True, 'src/server.js', 12, 'example.js-cross-site-scripting'),
                     ('P2', True, 'app/util.py', 4, 'example.py-weak-hash'),
                     ('P3', True, '__tests__/server.test.js', 7, 'example.js-debug-log')]
    assert report['conclusion'] == 'failure' and report['scan'] == 'imported reports, full: every finding counts as new'
    assert report['rules'] is None and report['findings_left_out'] == 0 and report['files_scanned'] == 3
    assert report['reports'] == [str(tmp_path / 'import-sarif-0.sarif')] and report['base_reports'] == []
    assert imported(root, reports=[codeql]) == 1
    assert labels(capsys)[1][:2] == [('P1', True, 'src/server.js', 12, 'js/reflected-xss'),
                                     ('P1', True, 'src/server.js', 20, 'js/code-injection')]
    assert imported(root, reports=[semgrep, codeql]) == 1   # two scanners, one gate
    report, found = labels(capsys)
    assert len(found) == 6 and report['counts']['P1'] == {'new': 3, 'pre-existing': 0}
    # sast-triage's own fingerprint of the covered lines replaces the report's partialFingerprints value.
    assert all(re.fullmatch('[0-9a-f]{16}', f['fingerprint']) for f in report['findings'])


def test_import_exits_0_for_a_complete_clean_report(tmp_path, capsys):
    root = project(tmp_path / 'project', REPORTED)
    assert imported(root, reports=[sarif()]) == 0                                # no results at all
    report, found = labels(capsys)
    assert report['conclusion'] == 'success' and found == []
    assert imported(root, reports=[sarif(('r', 'app/util.py', 4, 'warning'), ('r', 'src/server.js', 1, 'note'),
                                         ('r', '__tests__/server.test.js', 7, 'error'))]) == 0   # no P1
    assert [f[0] for f in labels(capsys)[1]] == ['P2', 'P2', 'P3']
    assert scan_repo.main([str(root), '--import-sarif', str(FIXTURES / 'semgrep.sarif')]) == 1   # console report
    out = capsys.readouterr().out
    assert 'sast-triage import of 1 SARIF report for' in out and 'Imported reports, full: FAILURE' in out
    assert '  [P1, new] src/server.js:12  example.js-cross-site-scripting' in out


def committed(root, base, head):
    """A repository whose main branch has the files `base`, then a feature branch that writes the files `head`."""
    project(root, base)
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'base')
    git(root, 'switch', '-q', '-c', 'feature')
    project(root, head)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'feature')
    return root


@pytest.mark.parametrize('name', [
    '%61pp.py',              # decoded once more, the name of the unchanged app.py
    'a%20b.py', '%2561pp.py', '100%.py', 'a#b.py', 'a?b.py', '%23.py', 'a b.py', 'caf\u00e9.py',
    "q(1)+[x]@a;b,c=d&e$f!g'.py",
])
def test_a_file_name_with_a_percent_escape_keeps_its_finding_when_the_sarif_is_imported_again(tmp_path, capsys, name):
    root = committed(tmp_path / 'project', {'app.py': 'print(1)'}, {name: 'eval(x)'})
    out = tmp_path / 'out.sarif'
    assert scan_repo.main([str(root), '--base', 'main', '--sarif', str(out), '--json']) == 1
    scanned = labels(capsys)[1]
    assert scanned == [('P1', True, name, 1, 'py-dangerous-eval')]
    assert imported(root, '--base', 'main', reports=[out.read_bytes()], base_reports=[sarif()]) == 1
    report, found = labels(capsys)
    assert found == scanned and report['findings_left_out'] == 0
    artifact = json.loads(out.read_text())['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']
    assert re.fullmatch(r"(?:[A-Za-z0-9._~/!$&'()*+,;=@-]|%[0-9A-F]{2})+", artifact['uri'])   # RFC 3986, no `:`


def test_sast_triage_sarif_imported_again_keeps_each_finding_s_priority(tmp_path, capsys):
    # A pre-existing P1 is exported at level note; read back as a full scan it is a new P1, as a full scan has it.
    root = committed(tmp_path / 'project', {'main.py': "eval(x)\nprint('ok')"},
                     {'main.py': "eval(x)\nprint('changed')"})
    out = tmp_path / 'out.sarif'
    assert scan_repo.main([str(root), '--base', 'main', '--sarif', str(out), '--json']) == 0
    assert labels(capsys)[1] == [('P1', False, 'main.py', 1, 'py-dangerous-eval')]
    assert [r['level'] for r in json.loads(out.read_text())['runs'][0]['results']] == ['note']
    assert scan_repo.main([str(root), '--json']) == 1
    full = labels(capsys)[1]
    assert full == [('P1', True, 'main.py', 1, 'py-dangerous-eval')]
    assert imported(root, reports=[out.read_bytes()]) == 1
    assert labels(capsys)[1] == full


def changed_repository(tmp_path):
    """main has app.js with a risk on line 2 and an unchanged lib.js; the feature branch adds line 1 to app.js."""
    root = project(tmp_path / 'project', {'app.js': 'run(a)\neval(b)\nok()', 'lib.js': 'eval(c)'})
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'base')
    git(root, 'switch', '-q', '-c', 'feature')
    project(root, {'app.js': 'eval(new)\nrun(a)\neval(b)\nok()'})
    git(root, 'commit', '-q', '-am', 'feature')
    return root


def test_a_finding_absent_from_the_base_stays_new_despite_a_matching_partial_fingerprint(tmp_path, capsys):
    root = changed_repository(tmp_path)
    head = sarif(('js/eval', 'app.js', 1, 'error'), ('js/eval', 'app.js', 3, 'error'), ('js/eval', 'lib.js', 1, 'error'))
    # The base report has the rule and the very same partialFingerprints value, but on another line (run(a)).
    elsewhere = sarif(('js/eval', 'app.js', 1, 'error'))
    assert imported(root, '--base', 'main', reports=[head], base_reports=[elsewhere]) == 1
    report, found = labels(capsys)
    assert found == [('P1', True, 'app.js', 1, 'js/eval'), ('P1', True, 'app.js', 3, 'js/eval')]
    assert report['findings'][1]['new_because'] == 'not in the base version'
    # Same line but another rule or another tool: still absent from the base.
    for base in (sarif(('js/other', 'app.js', 2, 'error')), sarif(('js/eval', 'app.js', 2, 'error'), tool='Other')):
        assert imported(root, '--base', 'main', reports=[head], base_reports=[base]) == 1
        assert labels(capsys)[1][1][1] is True
    # The base report has it on the line the diff says line 3 came from: pre-existing, whatever its fingerprint.
    present = sarif(('js/eval', 'app.js', 2, 'error')).replace('same:1', 'different:9')
    assert imported(root, '--base', 'main', reports=[head], base_reports=[present]) == 1   # line 1 is new
    report, found = labels(capsys)
    assert found == [('P1', True, 'app.js', 1, 'js/eval'), ('P1', False, 'app.js', 3, 'js/eval')]
    # lib.js did not change since main: like a scan with --base, its finding is left out and counted.
    assert report['findings_left_out'] == 1 and report['files'] == ['app.js']
    assert report['scan'] == 'imported reports, changes since main'
    # Several base reports count together.
    assert imported(root, '--base', 'main', reports=[head], base_reports=[elsewhere, present]) == 1
    assert [f[1] for f in labels(capsys)[1]] == [True, False]
    # Only the pre-existing P1 left: the gate passes.
    assert imported(root, '--base', 'main', reports=[sarif(('js/eval', 'app.js', 3, 'error'))],
                    base_reports=[present]) == 0
    # A finding past the end of the file (a report of another version) can't match the base: new.
    assert imported(root, '--base', 'main', reports=[sarif(('js/eval', 'app.js', 9, 'error'))],
                    base_reports=[sarif(('js/eval', 'app.js', 8, 'error'))]) == 1


@pytest.mark.parametrize('uri', ['app.js\u200b', 'app%E2%80%8B.js', 'no/such.js', 'link.js', 'big.js'])
def test_with_base_every_reported_path_is_checked_before_unchanged_files_are_left_out(tmp_path, capsys, uri):
    root = changed_repository(tmp_path)
    (root / 'link.js').symlink_to('app.js')
    (root / 'big.js').write_text('x = 1\n' * 200_000)   # over 1 MiB
    status = imported(root, '--base', 'main', reports=[sarif(('js/eval', uri, 1, 'error'))], base_reports=[sarif()])
    captured = capsys.readouterr()
    assert status == 2 and captured.out == '' and 'no result issued' in captured.err and 'Traceback' not in captured.err
    # A file that exists and did not change is still left out and counted, as a --base scan leaves it out.
    assert imported(root, '--base', 'main', reports=[sarif(('js/eval', 'lib.js', 1, 'error'))],
                    base_reports=[sarif()]) == 0
    assert labels(capsys)[0]['findings_left_out'] == 1


def test_import_usage_errors_exit_2(tmp_path, capsys):
    root = project(tmp_path / 'project', REPORTED)
    report = str(FIXTURES / 'semgrep.sarif')
    for argv in (['--base-sarif', report], ['--import-sarif', report, '--base-sarif', report],
                 ['--import-sarif', report, '--base', 'main']):
        with pytest.raises(SystemExit) as stopped:
            scan_repo.main([str(root), *argv])
        assert stopped.value.code == 2, argv
    err = capsys.readouterr().err
    assert err.count('--base-sarif needs --import-sarif and --base') == 2
    assert '--import-sarif with --base needs --base-sarif' in err


def nested_report(depth):
    return '{"version": "2.1.0", "runs": [], "x": ' + '[' * depth + ']' * depth + '}'


def rule_report(rule_id, reference):
    """A report whose one result, with no level of its own, refers to its rule by `rule_id` and `reference`."""
    rules = [{'id': 'js/eval', 'properties': {'security-severity': '9.0'}}, {'id': 'other'}]
    result = {'ruleId': rule_id, 'rule': reference, 'message': {'text': 'Risk'}, 'locations': [{'physicalLocation': {
        'artifactLocation': {'uri': 'src/server.js'}, 'region': {'startLine': 1}}}]}
    return json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'CodeQL', 'rules': rules}},
                                                     'results': [result]}]}).encode()


def test_a_result_that_names_its_rule_by_id_and_index_takes_the_rule_severity(tmp_path, capsys):
    root = project(tmp_path / 'project', REPORTED)
    for reference in ({}, {'id': 'js/eval'}, {'id': 'js/eval', 'index': 0}):
        assert imported(root, reports=[rule_report('js/eval', reference)]) == 1
        report, found = labels(capsys)
        assert found == [('P1', True, 'src/server.js', 1, 'js/eval')] and report['findings'][0]['severity'] == 'CRITICAL'


HOSTILE_REPORTS = {
    'not JSON': b'{"version": "2.1.0", "runs": [',
    'not SARIF 2.1.0': json.dumps({'version': '2.0.0', 'runs': []}).encode(),
    'over 16 MiB': b' ' * (16 * 1024 * 1024 + 1),
    'nested past the limit': nested_report(65).encode(),
    'nested past the parser': nested_report(100_000).encode(),
    'over 100000 results': ('{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": ['
                            + ','.join(['{}'] * 100_001) + ']}]}').encode(),
    'not UTF-8': sarif(('r', 'app/util.py', 4, 'error')).replace('Risk', 'R\udcffisk').encode('utf-8', 'surrogateescape'),
    'an unpaired surrogate escape': sarif(('r', 'app/util.py', 4, 'error')).replace('Risk', 'R\\ud800isk').encode(),
    'a byte order mark': b'\xef\xbb\xbf' + sarif().encode(),
    'a duplicate key': sarif().replace('"version": "2.1.0"', '"version": "2.1.0", "version": "2.1.0"').encode(),
    'a run that failed': sarif(invocations=[{'executionSuccessful': False}]).encode(),
    'a tool error level in a list': sarif(invocations=[{'executionSuccessful': True, 'toolExecutionNotifications': [
        {'level': ['error'], 'message': {'text': 'failed'}}]}]).encode(),
    'a tool error level with a space': sarif(invocations=[{'executionSuccessful': True, 'toolExecutionNotifications': [
        {'level': 'error ', 'message': {'text': 'failed'}}]}]).encode(),
    'a rule id that names no rule': rule_report('js/eval\u200b', {'id': 'js/eval\u200b'}),
    'a rule index on another rule': rule_report('other', {'id': 'other', 'index': 0}),
    'a result kind in a list': sarif(('r', 'app/util.py', 4, 'error')).replace(
        '"ruleId"', '"kind": ["fail"], "ruleId"').encode(),
    'a uriBaseId that is null': sarif(('r', 'app/util.py', 4, 'error')).replace(
        '"uri":', '"uriBaseId": null, "uri":').encode(),
}
HOSTILE_PATHS = ['../outside.py', '/etc/passwd', 'file:///etc/passwd', '%2e%2e/outside.py', 'app/../../x.py',
                 'C:/x.py', 'app\\util.py', 'linked/util.py', 'missing.py', 'big.py']


@pytest.mark.parametrize('name', sorted(HOSTILE_REPORTS) + HOSTILE_PATHS + ['a directory', 'other repository'])
def test_hostile_reports_exit_2_with_no_result_and_no_traceback(tmp_path, capsys, name):
    root = project(tmp_path / 'project', REPORTED)
    (root / 'linked').symlink_to(tmp_path, target_is_directory=True)
    (tmp_path / 'util.py').write_text("import hashlib\n\n\nhashlib.md5(b'x')")   # what the link leads to
    (root / 'big.py').write_text('x = 1\n' * 200_000)                                # over 1 MiB
    out = tmp_path / 'out.sarif'
    flags = ['--sarif', str(out), '--markdown', str(tmp_path / 'out.md')]
    if name == 'a directory':
        status = scan_repo.main([str(root), *flags, '--import-sarif', str(tmp_path)])
    elif name == 'other repository':
        # A base report that names another repository than the head report: refused, as is a head report pair.
        root = changed_repository(tmp_path / 'git')
        head = sarif(('js/eval', 'app.js', 3, 'error'), repository=REPOSITORY)
        status = imported(root, '--base', 'main', *flags, reports=[head],
                          base_reports=[sarif(('js/eval', 'app.js', 2, 'error'), repository=REPOSITORY + '-fork')])
        assert imported(root, reports=[head, sarif(repository='https://github.com/other/project')]) == 2
        assert imported(root, '--base', 'main', reports=[head], base_reports=[  # the same, spelled another way
            sarif(('js/eval', 'app.js', 2, 'error'), repository=REPOSITORY.upper() + '.git/')]) == 0
        capsys.readouterr()
        status = imported(root, '--base', 'main', *flags, reports=[head],
                          base_reports=[sarif(repository=REPOSITORY + '-fork')])
    elif name in HOSTILE_REPORTS:
        status = imported(root, *flags, reports=[HOSTILE_REPORTS[name]])
    else:
        status = imported(root, *flags, reports=[sarif(('r', name, 4, 'error'))])
    captured = capsys.readouterr()
    assert status == 2 and captured.out == '', name
    assert captured.err.startswith('error: ') and 'no result issued' in captured.err and 'Traceback' not in captured.err
    assert not out.exists() and not (tmp_path / 'out.md').exists()


# Robustness of a run (W-sast-triage-IMPORT-ROBUST): --timeout covers all of a run's work, an output file can't be the
# store or an input, every report is written whole or not at all, and git output that does not parse is refused.

HUGE_END = 999_999_999_999_999   # the most digits a report's integer may have


@pytest.mark.parametrize('base', [False, True])
@pytest.mark.parametrize('start,because', [(1, 'changed lines'), (2, 'not in the base version')])
def test_a_finding_whose_range_ends_at_a_15_digit_line_is_labelled_at_once(tmp_path, base, start, because):
    root = changed_repository(tmp_path)   # app.js line 1 changed since main
    head, base_report = tmp_path / 'head.sarif', tmp_path / 'base.sarif'
    head.write_text(sarif(('js/eval', 'app.js', start, 'error')).replace(
        f'"startLine": {start}}}', f'"startLine": {start}, "endLine": {HUGE_END}}}'))
    base_report.write_text(sarif())
    flags = ['--base', 'main', '--base-sarif', base_report] if base else []
    result = subprocess.run([sys.executable, 'scan_repo.py', root, '--json', '--timeout', '30', '--import-sarif', head,
                             *map(str, flags)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 1, result.stderr
    [found] = json.loads(result.stdout)['findings']
    assert (found['end_line'], found['new'], found['priority']) == (HUGE_END, True, 'P1')
    assert found['new_because'] == (because if base else 'changes unknown')


def sleeping(real, seconds=5):
    """A stand-in for `real` that first sleeps: a reader that takes longer than the run's --timeout."""
    def stand_in(*args, **kwargs):
        time.sleep(seconds)
        return real(*args, **kwargs)
    return stand_in


@pytest.mark.parametrize('reader,flags', [
    ('read_report', ['--import-sarif']), ('add_fingerprints', ['--import-sarif']),
    ('changes_since', ['--import-sarif', '--base']), ('label', ['--import-sarif', '--base']),
    ('source_files', []), ('changes_since', ['--base']), ('label', ['--base'])])
def test_a_run_that_takes_longer_than_timeout_exits_2_with_one_line_and_writes_nothing(tmp_path, monkeypatch, capsys,
                                                                                       reader, flags):
    root = changed_repository(tmp_path)
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [])
    monkeypatch.setattr(scan_repo, reader, sleeping(getattr(scan_repo, reader)))
    head, base_report = tmp_path / 'head.sarif', tmp_path / 'base.sarif'
    head.write_text(sarif(('js/eval', 'app.js', 1, 'error'), ('js/eval', 'app.js', 3, 'error')))
    base_report.write_text(sarif(('js/eval', 'app.js', 2, 'error')))
    argv = [str(root), '--timeout', '1', '--markdown', str(tmp_path / 'out.md'), '--sarif', str(tmp_path / 'out.sarif'),
            '--store', str(tmp_path / 'findings.db'), '--repository', 'acme/web']
    argv += ['--import-sarif', str(head)] if '--import-sarif' in flags else []
    argv += ['--base', 'main'] + (['--base-sarif', str(base_report)] if '--import-sarif' in flags else []) \
        if '--base' in flags else []
    started = time.monotonic()
    assert scan_repo.main(argv) == 2
    captured = capsys.readouterr()
    assert time.monotonic() - started < 4
    assert captured.out == '' and captured.err == 'error: the run took longer than --timeout 1 seconds, no result issued.\n'
    assert sorted(path.name for path in tmp_path.iterdir()) == ['base.sarif', 'head.sarif', 'project']


def test_the_time_semgrep_takes_counts_against_its_own_limit_not_the_rest_of_the_run(tmp_path, monkeypatch, capsys):
    root = changed_repository(tmp_path)
    monkeypatch.setattr(scan_repo, 'run_semgrep', sleeping(lambda *a, **k: [], 2))
    assert scan_repo.main([str(root), '--timeout', '1', '--base', 'main']) == 0
    assert 'error' not in capsys.readouterr().err


def name_status(listing):
    """git as scan_repo runs it, except that `git diff --name-status` lists `listing`."""
    real = scan_repo.git
    def stand_in(root, *args, **options):
        return listing if '--name-status' in args else real(root, *args, **options)
    return stand_in


MALFORMED_LISTINGS = {'cut off': b'M\0a', 'empty fields': b'\0\0app.js\0', 'an unknown status': b'-Infinity\0',
                      'a NUL inside a name': b'M\0ap\0p.js\0', 'a rename with one path': b'R100\0app.js\0'}


@pytest.mark.parametrize('name', MALFORMED_LISTINGS)
@pytest.mark.parametrize('imports', [True, False])
def test_a_change_listing_that_does_not_parse_is_refused_never_read_as_nothing_changed(tmp_path, monkeypatch, capsys,
                                                                                         name, imports):
    # With --import-sarif, app.js line 1, a new P1, changed since main; a scan finds new P1s in the changed files.
    root = changed_repository(tmp_path) if imports else repository(tmp_path)
    reports = dict(reports=[sarif(('js/eval', 'app.js', 1, 'error'))], base_reports=[sarif()])
    def run():
        return imported(root, '--base', 'main', **reports) if imports else scan_repo.main([str(root), '--base', 'main'])
    assert run() == 1
    capsys.readouterr()
    monkeypatch.setattr(scan_repo, 'git', name_status(MALFORMED_LISTINGS[name]))
    assert run() == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'Traceback' not in captured.err
    assert captured.err.splitlines() == [   # one line
        'error: cannot diff against main: git diff --name-status gave a malformed listing, no result issued.']


@pytest.mark.parametrize('command,listing,error', [
    ('--cached', b'app.js\0li', 'error: cannot list the project files: git ls-files gave a malformed listing, '
                                'no result issued.'),
    ('--exclude-standard', b'\0', 'error: cannot list the project files: git ls-files gave a malformed listing, '
                                  'no result issued.'),
    ('merge-base', '\n', 'error: cannot read the base versions from main: git merge-base did not give one commit, '
                         'no result issued.')])
def test_other_git_output_that_does_not_parse_is_refused(tmp_path, monkeypatch, capsys, command, listing, error):
    root = changed_repository(tmp_path)
    real = scan_repo.git
    def stand_in(root, *args, **options):
        return listing if command in args else real(root, *args, **options)
    monkeypatch.setattr(scan_repo, 'git', stand_in)
    if command == 'merge-base':   # read for the base version of app.js, whose finding on line 3 is on an unchanged line
        status = imported(root, '--base', 'main', reports=[sarif(('js/eval', 'app.js', 3, 'error'))],
                          base_reports=[sarif(('js/eval', 'app.js', 2, 'error'))])
    else:
        monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [])
        status = scan_repo.main([str(root)])
    captured = capsys.readouterr()
    assert status == 2 and captured.out == '' and captured.err == error + '\n', captured.err   # one line


# Each refused destination, and what the one-line refusal says it is.
CLASHES = {'the store': 'the --store file', 'a link to the store': 'a symbolic link',
           'the store spelled relatively': 'the --store file', 'the --import-sarif report': 'an --import-sarif report',
           'the --base-sarif report': 'a --base-sarif report', 'a file the report names': 'a file the run reads',
           'a source file': 'a file the run reads', 'a file in .git': 'a file the run reads',
           'both outputs one file': 'the --markdown file',
           'a link to a file outside the tree': 'a symbolic link', 'a link to a workflow file': 'a symbolic link',
           'a link to a source file': 'a symbolic link', 'a dangling link': 'a symbolic link',
           'a link outside the tree to a workflow file': 'a symbolic link',
           'a file in a linked folder in the tree': 'reached through a symbolic link in DIRECTORY',
           'a hard link to a file the report names': 'a hard link', 'a hard link to a file in .git': 'a hard link',
           'a hard link to a file a scan reads, with --base': 'a hard link',
           'a hard link to a file a full scan reads': 'a hard link',
           'a hard link to the store': 'the --store file', 'a hard link to a report': 'an --import-sarif report',
           'standard output': 'not a regular file', 'a named pipe': 'not a regular file'}


@pytest.mark.parametrize('flag', ['--markdown', '--sarif'])
@pytest.mark.parametrize('case', CLASHES)
def test_an_output_that_is_a_link_or_a_file_the_run_reads_or_writes_is_refused_before_any_work(tmp_path, monkeypatch,
                                                                                               capsys, case, flag):
    root = changed_repository(tmp_path)
    (root / 'notes.txt').write_text('reviewed\n')
    (root / '.github' / 'workflows').mkdir(parents=True)
    (root / '.github' / 'workflows' / 'ci.yml').write_text('on: push\n')
    (tmp_path / 'victim').write_text('outside the tree\n')
    store, head, base_report = tmp_path / 'findings.db', tmp_path / 'head.sarif', tmp_path / 'base.sarif'
    head.write_text(sarif(('js/eval', 'app.js', 1, 'error'), ('note/r', 'notes.txt', 1, 'note')))
    base_report.write_text(sarif())
    command = [str(root), '--store', str(store), '--repository', 'acme/web', '--import-sarif', str(head),
               '--base', 'main', '--base-sarif', str(base_report)]
    assert scan_repo.main(command) == 1   # creates the store
    capsys.readouterr()
    links = {'link.db': store, 'project/results.out': tmp_path / 'victim', 'project/wf.out': '.github/workflows/ci.yml',
             'project/src.out': 'lib.js', 'project/dangling.out': tmp_path / 'nowhere',
             'outside.out': root / '.github' / 'workflows' / 'ci.yml', 'project/reports': '.github/workflows'}
    for name, target in links.items():
        (tmp_path / name).symlink_to(target)
    for name, target in {'app.hard': root / 'app.js', 'lib.hard': root / 'lib.js', 'head.hard': root / '.git' / 'HEAD', 'store.hard': store,
                         'report.hard': head}.items():
        os.link(target, tmp_path / name)
    os.mkfifo(tmp_path / 'pipe')
    monkeypatch.chdir(root)
    output = {'the store': store, 'a link to the store': tmp_path / 'link.db',
              'the store spelled relatively': './x/../../findings.db', 'the --import-sarif report': head,
              'the --base-sarif report': base_report, 'a file the report names': root / 'notes.txt',
              'a source file': root / 'lib.js', 'a file in .git': '.git/HEAD', 'both outputs one file': tmp_path / 'out',
              'a link to a file outside the tree': root / 'results.out', 'a link to a workflow file': root / 'wf.out',
              'a link to a source file': root / 'src.out', 'a dangling link': root / 'dangling.out',
              'a link outside the tree to a workflow file': tmp_path / 'outside.out',
              'a file in a linked folder in the tree': root / 'reports' / 'ci.yml',
              'a hard link to a file the report names': tmp_path / 'app.hard',
              'a hard link to a file in .git': tmp_path / 'head.hard', 'a hard link to the store': tmp_path / 'store.hard',
              'a hard link to a file a scan reads, with --base': tmp_path / 'app.hard',
              'a hard link to a file a full scan reads': tmp_path / 'lib.hard',
              'a hard link to a report': tmp_path / 'report.hard', 'standard output': '/dev/stdout',
              'a named pipe': tmp_path / 'pipe'}[case]
    other = {'--markdown': '--sarif', '--sarif': '--markdown'}[flag]
    first = [other, str(tmp_path / 'out')] if case == 'both outputs one file' else []
    files = [store, head, base_report, tmp_path / 'victim', *(root / name for name in (
        'notes.txt', 'lib.js', 'app.js', '.git/HEAD', '.github/workflows/ci.yml'))]
    before = {path: (path.read_bytes(), path.stat().st_mode) for path in files}
    if 'scan reads' in case:   # a scan, not an import: the files it reads are the ones it scans
        command = [str(root), '--store', str(store), '--repository', 'acme/web'] + (['--base', 'main'] if 'base' in case
                                                                                   else [])
    reads = []
    monkeypatch.setattr(scan_repo, 'read_report', lambda path, real=scan_repo.read_report: reads.append(path) or real(path))
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: reads.append('semgrep') or [])
    assert scan_repo.main([*command, *first, flag, str(output)]) == 2
    captured = capsys.readouterr()
    if case == 'both outputs one file':   # the --sarif output is checked after the --markdown one, and refused
        flag = '--sarif'
    assert captured.out == '' and len(captured.err.splitlines()) == 1, captured.err   # one line
    assert captured.err.startswith(f'error: {flag} {Path(output)} is ') and captured.err.endswith(', no result issued.\n')
    assert CLASHES[case] in captured.err, captured.err
    assert {path: (path.read_bytes(), path.stat().st_mode) for path in files} == before   # every file as it was
    assert not (tmp_path / 'out').exists() and not (tmp_path / 'nowhere').exists()   # nothing created, through a link either
    assert all((tmp_path / name).is_symlink() for name in links)                   # and every link left a link
    assert reads == ([] if case != 'a file the report names' else [head, base_report])   # refused before any work


@pytest.mark.parametrize('case', ['a link to the store', 'a dangling link', 'a linked journal', 'a hard link in the tree'])
def test_a_store_that_is_a_link_or_has_another_name_in_the_tree_is_refused_before_it_is_opened(tmp_path, capsys, case):
    root = changed_repository(tmp_path)
    store, head = tmp_path / 'findings.db', tmp_path / 'head.sarif'
    head.write_text(sarif(('js/eval', 'app.js', 1, 'error')))
    command = [str(root), '--repository', 'acme/web', '--import-sarif', str(head)]
    assert scan_repo.main([*command, '--store', str(store)]) == 1
    capsys.readouterr()
    used = {'a link to the store': tmp_path / 'link.db', 'a dangling link': tmp_path / 'dangling.db',
            'a linked journal': store, 'a hard link in the tree': store}[case]
    (tmp_path / 'link.db').symlink_to(store)
    (tmp_path / 'dangling.db').symlink_to(tmp_path / 'nowhere.db')
    if case == 'a linked journal':
        (tmp_path / 'findings.db-journal').symlink_to(tmp_path / 'victim')
    if case == 'a hard link in the tree':
        os.link(store, root / 'kept.db')
    before = store.read_bytes()
    for argv in ([*command, '--store', str(used)], [str(root), '--store', str(used), '--repository', 'acme/web',
                                                    '--list-findings']):
        assert scan_repo.main(argv) == 2
        captured = capsys.readouterr()
        assert captured.out == '' and captured.err.startswith(f'error: --store {used} is '), captured.err
        assert len(captured.err.splitlines()) == 1, captured.err
    assert store.read_bytes() == before and not (tmp_path / 'nowhere.db').exists()
    assert not (tmp_path / 'victim').exists()
    assert sorted(path.name for path in tmp_path.iterdir() if path.name.startswith('findings')) == (
        ['findings.db', 'findings.db-journal'] if case == 'a linked journal' else ['findings.db'])


# A folder or link swapped into an output's path after the check, while the run works (here a stand-in for Semgrep
# does it), never redirects a write: each output's folder is held open from the check, and checked again through that
# handle just before the rename. The run refuses with one line and writes nothing, and the canary file the swap leads
# to keeps its bytes. The store, which SQLite opens by its path, gets the same check just before it is opened.
SWAPS = ['the parent folder, for a link', 'the final name, for a link', 'an earlier folder, for a link',
         'the parent folder, for another folder']


def swap(case, out, canary):
    """Swap part of the path out/a/sub/report so that it leads to a canary file named report."""
    if case == 'the final name, for a link':
        (out / 'a' / 'sub' / 'report').symlink_to(canary / 'report')
    elif case == 'an earlier folder, for a link':   # out/a/sub/report is then canary/sub/report
        (out / 'a').rename(out / 'moved')
        (out / 'a').symlink_to(canary)
    else:
        (out / 'a' / 'sub').rename(out / 'a' / 'moved')
        if case == 'the parent folder, for a link':
            (out / 'a' / 'sub').symlink_to(canary)
        else:   # a real folder, holding a canary: no link anywhere, but not the folder that was checked
            (canary / 'other').rename(out / 'a' / 'sub')


def canaries(tmp_path):
    out, canary = tmp_path / 'out', tmp_path / 'canary'
    (out / 'a' / 'sub').mkdir(parents=True)
    for folder in (canary, canary / 'sub', canary / 'other'):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'report').write_bytes(b'PCANARY\n')
    return out, canary


@pytest.mark.parametrize('flag', ['--markdown', '--sarif', '--store'])
@pytest.mark.parametrize('case', SWAPS)
def test_a_path_swapped_after_the_check_never_redirects_a_write(tmp_path, monkeypatch, capsys, case, flag):
    root = changed_repository(tmp_path)
    out, canary = canaries(tmp_path)
    destination = out / 'a' / 'sub' / 'report'
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: swap(case, out, canary) or [])
    store = ['--repository', 'acme/web'] if flag == '--store' else []
    assert scan_repo.main([str(root), flag, str(destination), *store]) == 2
    captured = capsys.readouterr()
    why = 'not a regular file' if case == 'the final name, for a link' else 'in a folder that changed during the run'
    assert captured.out == '' and captured.err == f'error: {flag} {destination} is {why}, no result issued.\n'
    assert [entry for entry in tree(canary) if not entry[1]] == [   # every canary file, as it was
        (name, False, b'PCANARY\n') for name in ('other/report', 'report', 'sub/report')
        if case != 'the parent folder, for another folder' or name != 'other/report']
    assert [path for path in out.rglob('*') if path.is_file() and not path.is_symlink()] == (
        [out / 'a' / 'sub' / 'report'] if case == 'the parent folder, for another folder' else [])   # that canary


@pytest.mark.parametrize('flag', ['--markdown', '--sarif'])
def test_a_folder_swapped_for_a_link_after_the_last_check_still_gets_the_write_in_the_folder_checked(
        tmp_path, monkeypatch, capsys, flag):
    root = changed_repository(tmp_path)
    out, canary = canaries(tmp_path)
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: [])
    real = scan_repo.recheck

    def recheck_then_swap(*args, **kwargs):   # the swap lands between the last check and the rename
        real(*args, **kwargs)
        swap('the parent folder, for a link', out, canary)

    monkeypatch.setattr(scan_repo, 'recheck', recheck_then_swap)
    assert scan_repo.main([str(root), flag, str(out / 'a' / 'sub' / 'report')]) == 0
    capsys.readouterr()
    assert [entry for entry in tree(canary) if not entry[1]] == [
        (name, False, b'PCANARY\n') for name in ('other/report', 'report', 'sub/report')]
    assert sorted(path.name for path in (out / 'a' / 'moved').iterdir()) == ['report']   # in the folder checked


def test_outputs_and_the_store_are_refused_where_files_cannot_be_written_through_a_folder_handle(tmp_path,
                                                                                                monkeypatch, capsys):
    root = changed_repository(tmp_path)
    monkeypatch.setattr(scan_repo, 'FOLDER_HANDLES', False)   # as on Windows
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *a, **k: pytest.fail('refused before any work'))
    for flag in ('--markdown', '--sarif', '--store'):
        store = ['--repository', 'acme/web'] if flag == '--store' else []
        assert scan_repo.main([str(root), flag, str(tmp_path / 'out'), *store]) == 2
        assert capsys.readouterr().err == (f'error: {flag} {tmp_path / "out"} is a file this system cannot write '
                                           'through a folder handle, no result issued.\n')
    assert not (tmp_path / 'out').exists()


def test_outputs_are_written_whole_with_the_modes_they_always_had_and_no_stale_temporary(tmp_path, capsys):
    # A new P1 on a changed line still exits 1 and writes both reports. A new SARIF file is mode 0600 and a new
    # Markdown file 0666 less the umask, as before 2.7.0; a SARIF file is always replaced by a 0600 one, and an
    # existing Markdown file keeps its mode. The temporary a killed run left, or a link planted at its name, is
    # removed, never written through. A folder link outside the tree (the operator's own) is followed.
    root = changed_repository(tmp_path)
    head = tmp_path / 'head.sarif'
    head.write_text(sarif(('js/eval', 'app.js', 1, 'error')))
    (tmp_path / 'real out').mkdir()
    (tmp_path / 'out').symlink_to('real out')
    folder = tmp_path / 'real out'
    old = os.umask(0o022)
    try:
        for existing in (False, True):
            if existing:
                (folder / 'r.md').chmod(0o640)
                (folder / 'r.sarif').chmod(0o644)
                (folder / scan_repo.temporary_name('r.sarif', '.sarif_')).write_bytes(b'half')   # a killed run left it
                (folder / scan_repo.temporary_name('r.md', '.markdown_')).symlink_to(tmp_path / 'victim')
            assert scan_repo.main([str(root), '--import-sarif', str(head), '--markdown',
                                   str(tmp_path / 'out' / 'r.md'), '--sarif', str(tmp_path / 'out' / 'r.sarif')]) == 1
            capsys.readouterr()
            assert sorted(path.name for path in folder.iterdir()) == ['r.md', 'r.sarif']   # no temporary
            assert json.loads((folder / 'r.sarif').read_text())['runs'][0]['results']
            assert (folder / 'r.md').read_text().startswith('#') or (folder / 'r.md').read_text()
            assert stat.S_IMODE((folder / 'r.sarif').stat().st_mode) == 0o600
            assert stat.S_IMODE((folder / 'r.md').stat().st_mode) == (0o640 if existing else 0o644)
            assert not (tmp_path / 'victim').exists()
    finally:
        os.umask(old)


# Every file the product code writes goes through scan_repo.staged() and placed(), the one writer that writes only
# through the folder handle checked before any work, never follows a link, checks identity again just before the
# rename, keeps the modes and leaves no stale temporary; or it is listed here with the reason it doesn't. A new write
# site fails this test until it uses the writer or is listed.
WRITE_SITES = {
    ('scan_repo.py', 'stage_base', 'mkdir'): 'base versions, in the run\'s own new 0700 temporary folder',
    ('scan_repo.py', 'stage_base', 'write_bytes'): 'base versions, in the run\'s own new 0700 temporary folder',
    ('scan_repo.py', 'base_findings', 'tempfile.TemporaryDirectory'): 'that folder, created new and private',
    ('scan_repo.py', 'imported_base', 'tempfile.TemporaryDirectory'): 'that folder, created new and private',
    ('scan_repo.py', 'staged', 'os.unlink'): 'the shared writer: the stale temporary, in the folder held open',
    ('scan_repo.py', 'staged', 'os.open'): 'the shared writer: the temporary, O_EXCL and O_NOFOLLOW, in that folder',
    ('scan_repo.py', 'staged', 'open'): 'the shared writer: writes the temporary through that descriptor',
    ('scan_repo.py', 'staged', 'os.chmod'): 'the shared writer: an existing Markdown file\'s mode, on its descriptor',
    ('scan_repo.py', 'placed', 'os.replace'): 'the shared writer: renames its temporary onto the destination, both '
                                              'relative to the folder held open, after recheck()',
    ('scan_repo.py', 'discard', 'os.unlink'): 'the shared writer: a temporary, or a Markdown file this run created, '
                                              'in the folder held open',
    ('scan_repo.py', 'scanned', 'tempfile.TemporaryDirectory'): 'the rules file\'s folder, created new and private',
    ('scan_repo.py', 'scanned', 'write_text'): 'the rules file, in that folder',
    ('analyzers/semgrep_runner.py', 'run_semgrep', 'tempfile.TemporaryDirectory'): 'the scan copy, new and private',
    ('analyzers/semgrep_runner.py', 'run_semgrep', 'mkdir'): 'the scan copy\'s folders, in that folder',
    ('analyzers/semgrep_runner.py', 'run_semgrep', 'shutil.copyfile'): 'the scanned files, into that folder',
    ('analyzers/semgrep_runner.py', 'run_semgrep', 'write_text'): 'an empty .semgrepignore, in that folder',
    ('analyzers/semgrep_runner.py', 'run_semgrep', 'chmod'): 'that folder\'s modes, for the container',
    ('analyzers/finding_store.py', '_transaction', 'os.open'): 'the new store: O_CREAT, O_EXCL, mode 0600',
    ('analyzers/finding_store.py', '_transaction', 'sqlite3.connect'): 'the store, SQLite\'s own writes and journal; '
                                                                       'main() checks its path first',
    ('analyzers/finding_store.py', '_transaction', 'os.unlink'): 'the store this run created, when it fails',
}
WRITE_CALLS = {'write_text', 'write_bytes', 'os.replace', 'os.rename', 'os.open', 'os.unlink', 'os.remove', 'unlink',
               'os.chmod', 'chmod', 'mkdir', 'os.mkdir', 'os.makedirs', 'touch', 'os.link', 'os.symlink', 'symlink_to',
               'sqlite3.connect', 'shutil.copy', 'shutil.copy2', 'shutil.copyfile', 'shutil.copytree', 'shutil.move',
               'shutil.rmtree', 'os.mkfifo', 'os.truncate'}
READ_ONLY = {'O_RDONLY', 'O_NONBLOCK', 'O_NOFOLLOW', 'O_CLOEXEC', 'O_DIRECTORY', 'O_NOCTTY'}


def write_sites(path):
    """(file, function, call) for each place in `path` that may write a file: a call, or a reference passed on (such as
    checked(target.write_bytes, ...)), to one of WRITE_CALLS or tempfile.*, open() in a mode that is not plain
    reading, and os.open unless its flags are all for reading."""
    import ast
    found = []

    def visit(node, function):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            name = ast.unparse(child) if isinstance(child, ast.Attribute) else None
            call = None
            if name and name.startswith('tempfile.'):
                call = name
            elif name and name != 'os.open' and (name in WRITE_CALLS or (
                    child.attr in WRITE_CALLS and not name.startswith(('os.', 'shutil.', 'sqlite3.')))):
                call = name if name in WRITE_CALLS else child.attr
            elif isinstance(child, ast.Call) and ast.unparse(child.func) == 'os.open':
                flags = set(re.findall(r'O_[A-Z]+', ast.unparse(child.args[1]))) if len(child.args) > 1 else set()
                call = None if flags and flags <= READ_ONLY else 'os.open'
            elif isinstance(child, ast.Call) and ast.unparse(child.func) == 'open':
                mode = child.args[1] if len(child.args) > 1 else next(
                    (k.value for k in child.keywords if k.arg == 'mode'), None)
                if mode is not None and not (isinstance(mode, ast.Constant) and set(mode.value) <= set('rbt')):
                    call = 'open'
            if call:
                found.append((path.relative_to(ROOT).as_posix(), function, call))
            visit(child, inner)

    visit(ast.parse(path.read_text()), None)
    return found


def test_every_file_the_product_code_writes_goes_through_the_shared_writer_or_is_listed_with_its_reason():
    sites = {site for path in [ROOT / 'scan_repo.py', *sorted((ROOT / 'analyzers').glob('*.py'))]
             for site in write_sites(path)}
    assert sites - set(WRITE_SITES) == set(), 'a new write site: use scan_repo.staged(), or list it with its reason'
    assert set(WRITE_SITES) - sites == set(), 'a listed write site is gone: remove it from WRITE_SITES'


@pytest.mark.parametrize('output', ['--markdown', '--sarif'])
def test_a_report_whose_write_fails_part_way_leaves_the_old_file_as_it_was(tmp_path, output):
    import resource
    root = project(tmp_path / 'project', REPORTED)
    report, folder = tmp_path / 'head.sarif', tmp_path / 'reports'
    report.write_text((FIXTURES / 'semgrep.sarif').read_text())
    folder.mkdir()
    (folder / 'old').write_bytes(b'OLD report\n')

    def small_files():   # a file-size limit of 64 bytes: the write fails part-way, as on a full disk
        resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))

    result = subprocess.run([sys.executable, 'scan_repo.py', str(root), '--import-sarif', str(report), output,
                             str(folder / 'old')], cwd=ROOT, capture_output=True, text=True, timeout=60,
                            preexec_fn=small_files)
    assert result.returncode == 2 and result.stdout == '' and 'Traceback' not in result.stderr, result.stderr
    assert result.stderr.startswith('error: could not write the ')
    assert tree(folder) == [('old', False, b'OLD report\n')]   # the old bytes, and no temporary


def test_an_input_report_that_is_a_named_pipe_is_refused_without_blocking(tmp_path, capsys):
    root = project(tmp_path / 'project', REPORTED)
    os.mkfifo(tmp_path / 'pipe.sarif')
    assert scan_repo.main([str(root), '--import-sarif', str(tmp_path / 'pipe.sarif')]) == 2
    assert 'not a regular file' in capsys.readouterr().err


def test_the_time_limit_and_the_output_rules_are_documented_as_they_behave(tmp_path, monkeypatch, capsys):
    docs = ' '.join((ROOT / 'docs' / 'command-line.md').read_text().split())
    root = project(tmp_path / 'project', REPORTED)
    monkeypatch.setattr(scan_repo, 'read_report', sleeping(scan_repo.read_report))
    assert scan_repo.main([str(root), '--timeout', '1', '--import-sarif', str(FIXTURES / 'semgrep.sarif')]) == 2
    line = capsys.readouterr().err.strip().replace('--timeout 1 seconds', '--timeout SECONDS seconds')
    assert f'stops with exit status 2 and one line, `{line}`, and writes no file and nothing to the store.' in docs
    assert 'Each git command it runs also stops after 120 seconds.' in docs and 'timeout=120' in inspect.getsource(
        scan_repo.git)
    assert '`--timeout` limits reading the reports and labelling their findings.' in docs
    assert '`--timeout` is not used' not in docs
    assert ('a `--markdown` or `--sarif` file is refused, with exit status 2 and one line, when it is the `--store` '
            'file, an `--import-sarif` or `--base-sarif` report, the other output,') in docs
    for sentence in ('is a symbolic link, whatever it leads to, and also when it leads nowhere: no file is created',
                     'is not a regular file, such as `/dev/stdout`, a named pipe or a device: the error says `not a '
                     'regular file`;', 'A new SARIF file has mode 0600, and an existing one is replaced by one with '
                     'mode 0600. A new Markdown file has mode 0666 less the umask, and an existing one keeps its mode.',
                     'leaves at most one, and the next run to that destination removes it first.',
                     'Each file is written only into the folder that was checked.',
                     'line, such as `error: --sarif FILE is in a folder that changed during the run, no result '
                     'issued.`',
                     'What is not guaranteed: a folder swapped after that last check still gets the file, but in the '
                     'folder that was checked, not where its path now leads;', 'Writing through an open folder needs '
                     'Linux or macOS.', 'stops the run with one line, `error: could not write the SARIF file FILE: '
                     'REASON, no result issued.`'):
        assert sentence in docs, sentence
    store = ' '.join((ROOT / 'docs' / 'store.md').read_text().split())
    assert ("Python's `sqlite3` can't open a database through an open folder." in store
            and '`error: --store FILE is in a folder that changed during the run, no result issued.`' in store)
