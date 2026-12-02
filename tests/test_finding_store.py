"""The finding store (F-4.1 to F-4.5): runs, finding lifecycles, accepted risks, baselines and deadlines in SQLite,
keyed on decision 0004's identity."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import scan_repo
from analyzers import finding_store
from analyzers.finding_store import (DEADLINE_DAYS, SCHEMA_VERSION, StoreError, accept_risk, adopt_baseline,
                                     decisions, open_findings, record_run, stamp)

SCOPE = 'scan, rules test'
DAY = [datetime(2026, 12, day, tzinfo=timezone.utc) for day in range(1, 10)]


def finding(path='app.py', rule_id='py-eval', fingerprint='a' * 16, start_line=3, end_line=None, **fields):
    return {'path': path, 'rule_id': rule_id, 'fingerprint': fingerprint, 'start_line': start_line,
            'end_line': end_line or start_line, 'severity': 'HIGH', 'priority': 'P1', 'cwe': 'CWE-95', **fields}


def rows(store, sql, *args):
    with closing(sqlite3.connect(store)) as db:
        return db.execute(sql, args).fetchall()


def lifecycle(store):
    """Each stored finding: (path, tool, rule_id, occurrence, status, first-seen run, last-seen run)."""
    return rows(store, 'SELECT path, tool, rule_id, occurrence, status, first_seen_run, last_seen_run FROM findings '
                       'ORDER BY path, tool, rule_id, occurrence')


def events(store):
    return rows(store, 'SELECT f.path, e.run_id, e.event FROM finding_events e JOIN findings f ON f.id = e.finding_id '
                       'ORDER BY e.run_id, f.path, e.event')


# F-4.1: replaying a completed run duplicates no finding and keeps first-seen.

def test_replaying_a_completed_run_duplicates_no_finding_and_keeps_first_seen(tmp_path):
    store = str(tmp_path / 'findings.db')
    run = [finding(), finding('lib.py')]
    first = record_run(store, 'acme/web', SCOPE, True, run, now=DAY[1])
    assert first == {'run': 1, 'new': 2, 'seen': 2, 'fixed': 0, 'reintroduced': 0, 'unidentified': 0}
    before = Path(store).read_bytes()
    replay = record_run(store, 'acme/web', SCOPE, True, list(reversed(run)), now=DAY[2])
    assert replay == {'run': None, 'new': 0, 'seen': 2, 'fixed': 0, 'reintroduced': 0, 'unidentified': 0}
    assert Path(store).read_bytes() == before                       # idempotent: nothing written
    assert rows(store, 'SELECT count(*) FROM runs') == [(1,)]
    # A later run that sees them again adds no finding and keeps the first-seen run and time.
    record_run(store, 'acme/web', SCOPE, True, run + [finding('new.py')], now=DAY[3])
    assert lifecycle(store) == [('app.py', '', 'py-eval', 1, 'open', 1, 2), ('lib.py', '', 'py-eval', 1, 'open', 1, 2),
                                ('new.py', '', 'py-eval', 1, 'open', 2, 2)]
    assert rows(store, 'SELECT r.recorded_at FROM findings f JOIN runs r ON r.id = f.first_seen_run '
                       "WHERE f.path = 'app.py'") == [('2026-12-02T00:00:00Z',)]


def test_identity_is_repository_path_tool_rule_fingerprint_and_occurrence(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, False, [
        finding(start_line=9), finding(start_line=3),               # the same text twice in one file: occurrences 1, 2
        finding(tool='Semgrep OSS'), finding(tool='CodeQL'),        # another tool: another finding
        finding(fingerprint='b' * 16),                              # other covered text: another finding
    ], now=DAY[1])
    record_run(store, 'acme/api', SCOPE, False, [finding()], now=DAY[1])   # another repository
    assert rows(store, 'SELECT repository, tool, fingerprint, occurrence, start_line FROM findings ORDER BY id') == [
        ('acme/web', '', 'a' * 16, 1, 3), ('acme/web', '', 'a' * 16, 2, 9), ('acme/web', '', 'b' * 16, 1, 3),
        ('acme/web', 'CodeQL', 'a' * 16, 1, 3), ('acme/web', 'Semgrep OSS', 'a' * 16, 1, 3),
        ('acme/api', '', 'a' * 16, 1, 3)]


def test_a_moved_line_or_changed_message_keeps_the_finding_and_stores_the_latest_values(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding(start_line=3, severity='HIGH', priority='P1')], now=DAY[1])
    record_run(store, 'acme/web', SCOPE, True, [finding(start_line=40, end_line=41, severity='MEDIUM',
                                                        priority='P2', message='reworded')], now=DAY[2])
    assert rows(store, 'SELECT first_seen_run, last_seen_run, status, start_line, end_line, severity, priority '
                       'FROM findings') == [(1, 2, 'open', 40, 41, 'MEDIUM', 'P2')]


# F-4.2: only a complete same-scope run can mark an absent finding fixed.

@pytest.mark.parametrize('scope, complete, status', [
    (SCOPE, True, 'fixed'),                    # complete, same scope
    (SCOPE, False, 'open'),                    # incomplete: a --base scan
    ('scan, rules other', True, 'open'),       # complete, but other rules
    ('imported reports', False, 'open'),       # an imported report is never complete
])
def test_only_a_complete_same_scope_run_can_mark_an_absent_finding_fixed(tmp_path, scope, complete, status):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding(), finding('kept.py')], now=DAY[1])
    summary = record_run(store, 'acme/web', scope, complete, [finding('kept.py')], now=DAY[2])
    assert summary['fixed'] == (status == 'fixed')
    assert rows(store, "SELECT status FROM findings WHERE path = 'app.py'") == [(status,)]
    assert rows(store, 'SELECT count(*) FROM findings') == [(2,)]          # nothing is ever removed
    assert rows(store, "SELECT status FROM findings WHERE path = 'kept.py'") == [('open',)]


def test_a_failed_or_timed_out_run_is_never_recorded(tmp_path, monkeypatch, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    before = store.read_bytes()
    capsys.readouterr()

    def timed_out(*args, **kwargs):
        raise scan_repo.SemgrepInvocationError(2, ['semgrep'], '', 'Timeout when running javascript')

    monkeypatch.setattr(scan_repo, 'run_semgrep', timed_out)
    assert main(root, store) == 2
    assert store.read_bytes() == before
    assert 'store:' not in capsys.readouterr().err


def test_another_repository_or_other_tool_is_never_marked_fixed(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', 'imported reports', False, [finding(tool='CodeQL')], now=DAY[1])
    record_run(store, 'acme/api', SCOPE, True, [finding()], now=DAY[1])
    assert record_run(store, 'acme/web', SCOPE, True, [], now=DAY[2])['fixed'] == 0
    assert rows(store, 'SELECT status FROM findings') == [('open',), ('open',)]


def test_a_finding_in_a_left_out_or_unidentified_file_keeps_its_state(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding('venv/x.py'), finding('link.py'), finding('odd.py'),
                                                finding('gone.py')], now=DAY[1])
    summary = record_run(store, 'acme/web', SCOPE, True, [finding('odd.py', fingerprint=None)],
                         ['venv/', 'link.py'], now=DAY[2])
    assert summary['unidentified'] == 1 and summary['seen'] == 0
    assert rows(store, 'SELECT path, status FROM findings ORDER BY path') == [
        ('gone.py', 'fixed'), ('link.py', 'open'), ('odd.py', 'open'), ('venv/x.py', 'open')]
    assert rows(store, 'SELECT findings, unidentified FROM runs WHERE id = 2') == [(0, 1)]
    # The scan root left out (./) keeps every finding.
    assert record_run(store, 'acme/web', SCOPE, True, [], ['./'], now=DAY[3])['fixed'] == 0


def test_a_fixed_finding_seen_again_is_reintroduced_and_keeps_first_seen(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[1])
    record_run(store, 'acme/web', SCOPE, True, [], now=DAY[2])
    assert lifecycle(store) == [('app.py', '', 'py-eval', 1, 'fixed', 1, 1)]
    # Any run that sees it reopens it, even one that could not have marked it fixed.
    assert record_run(store, 'acme/web', SCOPE, False, [finding()], now=DAY[3])['reintroduced'] == 1
    record_run(store, 'acme/web', SCOPE, True, [], now=DAY[4])
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[5])
    assert lifecycle(store) == [('app.py', '', 'py-eval', 1, 'open', 1, 5)]
    assert events(store) == [('app.py', 1, 'first_seen'), ('app.py', 2, 'fixed'), ('app.py', 3, 'reintroduced'),
                             ('app.py', 4, 'fixed'), ('app.py', 5, 'reintroduced')]


# Schema version and forward migration.

def test_a_new_store_records_its_schema_version_and_migration(tmp_path):
    store = tmp_path / 'findings.db'
    record_run(str(store), 'acme/web', SCOPE, True, [], now=DAY[1])
    assert rows(str(store), 'PRAGMA user_version') == [(SCHEMA_VERSION,)] == [(3,)]
    assert rows(str(store), 'SELECT version, applied_at FROM schema_migrations') == [(1, '2026-12-02T00:00:00Z'),
                                                                                      (2, '2026-12-02T00:00:00Z'),
                                                                                      (3, '2026-12-02T00:00:00Z')]
    columns = {table: [row[1] for row in rows(str(store), f'PRAGMA table_info({table})')]
               for table in ('schema_migrations', 'runs', 'findings', 'finding_events', 'run_findings',
                             'accepted_risks', 'baselines')}
    assert columns == {
        'schema_migrations': ['version', 'applied_at'],
        'runs': ['id', 'repository', 'scope', 'complete', 'run_key', 'recorded_at', 'findings', 'unidentified',
                 'recorded_schema'],
        'findings': ['id', 'repository', 'path', 'tool', 'rule_id', 'fingerprint', 'occurrence', 'status', 'scope',
                     'first_seen_run', 'last_seen_run', 'severity', 'priority', 'cwe', 'start_line', 'end_line'],
        'finding_events': ['finding_id', 'run_id', 'event'],
        'run_findings': ['run_id', 'finding_id'],
        'accepted_risks': ['id', 'finding_id', 'scope', 'actor', 'reason', 'accepted_at', 'expires_at'],
        'baselines': ['id', 'repository', 'scope', 'run_id', 'actor', 'adopted_at']}
    assert store.stat().st_mode & 0o777 == 0o600


def test_migrations_run_forward_from_the_stores_version(tmp_path, monkeypatch):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[1])
    later = SCHEMA_VERSION + 1
    monkeypatch.setattr(finding_store, 'SCHEMA_VERSION', later)
    monkeypatch.setitem(finding_store.MIGRATIONS, later, ('ALTER TABLE findings ADD COLUMN note TEXT',))
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[2])
    assert rows(store, 'SELECT version FROM schema_migrations ORDER BY version') == [(v,) for v in range(1, later + 1)]
    assert rows(store, 'PRAGMA user_version') == [(later,)]
    assert rows(store, 'SELECT path, first_seen_run, note FROM findings') == [('app.py', 1, None)]


# Hostile stores and values: each fails closed, with nothing written.

def valid_store(path):
    record_run(str(path), 'acme/web', SCOPE, True, [finding(path=f'f{n}.py') for n in range(200)], now=DAY[1])
    return path


def corrupt(path):
    path.write_bytes(os.urandom(8192))


def truncated(path):
    data = valid_store(path).read_bytes()
    path.write_bytes(data[:len(data) // 2])


def versioned(path, version=SCHEMA_VERSION + 1):
    valid_store(path)
    with closing(sqlite3.connect(path)) as db:
        db.execute(f'PRAGMA user_version = {version}')


def foreign(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute('CREATE TABLE notes (text TEXT)')


def empty_sqlite(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute('VACUUM')


def empty_text(path):
    path.write_text('')
    path.unlink()
    path.mkdir()                     # a folder where the file should be


INVALID_STORES = [
    pytest.param(lambda path: path.write_bytes(b''), 'not a sast-triage store', id='zero-length'),
    pytest.param(lambda path: path.write_bytes(b'x'), 'not a sast-triage store', id='one-byte'),
    pytest.param(lambda path: path.write_bytes(b'xx'), 'file is not a database', id='two-byte'),
    pytest.param(lambda path: path.write_bytes(b' '), 'not a sast-triage store', id='whitespace'),
    pytest.param(lambda path: path.write_bytes(b'\x00'), 'not a sast-triage store', id='null-byte'),
    (corrupt, 'file is not a database'),
    (truncated, 'malformed'),
    (versioned, f'schema version {SCHEMA_VERSION + 1} is newer'),
    *(pytest.param(lambda path, version=version: versioned(path, version), 'not a sast-triage store',
                   id=f'version-{version}') for version in (-1, -2147483648, 0)),
    pytest.param(lambda path: versioned(path, 2147483647), 'schema version 2147483647 is newer',
                 id='maximum-version'),
    (foreign, 'not a sast-triage store'),
    (empty_sqlite, 'not a sast-triage store'),
]


@pytest.mark.parametrize('make, reason', INVALID_STORES + [(empty_text, 'cannot use this store')])
def test_a_corrupt_truncated_newer_foreign_or_unopenable_store_fails_closed(tmp_path, make, reason):
    store = tmp_path / 'findings.db'
    make(store)
    before = store.read_bytes() if store.is_file() else None
    with pytest.raises(StoreError, match=reason):
        record_run(str(store), 'acme/web', SCOPE, True, [finding()], now=DAY[2])
    assert (store.read_bytes() if store.is_file() else None) == before


def test_a_locked_store_fails_closed_after_the_wait(tmp_path, monkeypatch):
    store = valid_store(tmp_path / 'findings.db')
    assert finding_store.LOCK_TIMEOUT == 5.0
    monkeypatch.setattr(finding_store, 'LOCK_TIMEOUT', 0.1)
    other = sqlite3.connect(store, isolation_level=None)
    other.execute('BEGIN IMMEDIATE')
    try:
        with pytest.raises(StoreError, match='database is locked'):
            record_run(str(store), 'acme/web', SCOPE, True, [], now=DAY[2])
    finally:
        other.execute('ROLLBACK')
        other.close()
    assert rows(str(store), "SELECT count(*) FROM findings WHERE status = 'open'") == [(200,)]


def test_a_store_that_cannot_be_created_leaves_no_file(tmp_path):
    with pytest.raises(StoreError, match='No such file or directory'):
        record_run(str(tmp_path / 'missing' / 'findings.db'), 'acme/web', SCOPE, True, [])
    assert not (tmp_path / 'missing').exists()


def test_very_long_paths_and_rule_ids_are_stored_in_full(tmp_path):
    store = str(tmp_path / 'findings.db')
    path, rule_id = '/'.join(['d' * 200] * 20) + '.py', 'r' * 65_536
    record_run(store, 'acme/web', SCOPE, True, [finding(path, rule_id)], now=DAY[1])
    assert record_run(store, 'acme/web', SCOPE, True, [finding(path, rule_id)], now=DAY[2])['run'] is None
    assert rows(store, 'SELECT path, rule_id FROM findings') == [(path, rule_id)]


# The command line: --store FILE --repository NAME switches the store on.

def work_tree(root, files):
    root.mkdir(parents=True, exist_ok=True)
    for name, source in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(source + '\n')
    subprocess.run(['git', 'init', '-q', '-b', 'main', str(root)], check=True, timeout=60)
    git(root, 'add', '.')
    git(root, 'commit', '-q', '-m', 'base')
    return root


def git(root, *args):
    subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, timeout=60,
                   env={'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t', 'GIT_COMMITTER_NAME': 't',
                        'GIT_COMMITTER_EMAIL': 't@t', 'HOME': str(root), 'PATH': '/usr/bin:/bin'})


def main(root, store, *arguments):
    return scan_repo.main([str(root), '--store', str(store), '--repository', 'acme/web', *arguments])


@pytest.fixture(autouse=True)
def local_scanner(monkeypatch):
    monkeypatch.setenv('PRSEC_MODE', 'local')
    monkeypatch.setenv('PRSEC_SCANNER_BACKEND', 'local')
    monkeypatch.delenv('PRSEC_SEMGREP_MIN_SEVERITY', raising=False)


def test_command_line_tracks_first_seen_fixed_and_reintroduced_across_full_scans(tmp_path, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)', 'web/server.js': 'eval(req.body.code);'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    assert 'store: run 1 recorded, 2 findings: 2 first seen, 0 reintroduced, 0 fixed.' in capsys.readouterr().err
    (root / 'app.py').write_text('print(data)\n')
    git(root, 'commit', '-qam', 'fix')
    assert main(root, store, '--base', 'HEAD~1') == 0                  # --base reads only the changed file
    assert rows(str(store), "SELECT status FROM findings WHERE path = 'app.py'") == [('open',)]
    assert main(root, store) == 1
    assert 'store: run 3 recorded, 1 findings: 0 first seen, 0 reintroduced, 1 fixed.' in capsys.readouterr().err
    assert main(root, store) == 1                                       # replay
    assert 'store: the same findings as the latest run of this scope, nothing recorded.' in capsys.readouterr().err
    git(root, 'revert', '--no-edit', 'HEAD')
    assert main(root, store) == 1
    assert '1 reintroduced' in capsys.readouterr().err
    assert lifecycle(str(store)) == [('app.py', '', 'py-dangerous-eval', 1, 'open', 1, 4),
                                     ('web/server.js', '', 'js-dangerous-eval', 1, 'open', 1, 4)]
    assert rows(str(store), 'SELECT id, complete FROM runs') == [(1, 1), (2, 0), (3, 1), (4, 1)]


FIXTURE_PROJECT = Path(__file__).parent / 'fixtures' / 'project'


@pytest.mark.parametrize('tree', ['small', 'fixture project'])
def test_store_off_and_store_on_print_the_same_report_and_exit_status(tmp_path, capsys, tree):
    """With the store on and no accepted risk or baseline, every output equals the store-off output (P5)."""
    if tree == 'small':
        root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)', 'test_app.py': 'eval(data)'})
    else:
        shutil.copytree(FIXTURE_PROJECT, tmp_path / 'repo')
        root = work_tree(tmp_path / 'repo', {})
    for n, arguments in enumerate(([], ['--json'], ['--github-annotations'])):
        files = {}
        for side in ('off', 'on'):
            outputs = ['--markdown', str(tmp_path / f'{side}{n}.md'), '--sarif', str(tmp_path / f'{side}{n}.sarif')]
            status = (main(root, tmp_path / f'store{n}.db', *arguments, *outputs) if side == 'on'
                      else scan_repo.main([str(root), *arguments, *outputs]))
            files[side] = (status, capsys.readouterr(), *(Path(name).read_text() for name in outputs[1::2]))
        (status_off, off, *written_off), (status_on, on, *written_on) = files['off'], files['on']
        assert status_on == status_off == 1 and on.out == off.out and written_on == written_off
        assert off.err == '' and len(on.err.splitlines()) == 1 and on.err.startswith('store: run 1 recorded')


@pytest.mark.parametrize('make, reason', INVALID_STORES)
def test_command_line_fails_closed_on_a_hostile_store_with_no_output_written(tmp_path, capsys, make, reason):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    make(store)
    before = store.read_bytes()
    summary, sarif = tmp_path / 'summary.md', tmp_path / 'out.sarif'
    assert main(root, store, '--markdown', str(summary), '--sarif', str(sarif)) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'Traceback' not in captured.err
    assert captured.err.startswith(f'error: cannot record the run in the store {store}, no result issued. ')
    assert len(captured.err.splitlines()) == 1 and reason in captured.err
    assert store.read_bytes() == before and not summary.exists() and not sarif.exists()


def accepting(finding='1', until='2026-12-05', reason='Admin-only path; fix planned', actor='alice'):
    """--accept-risk arguments; a value of None leaves its option out."""
    values = {'--accept-risk': finding, '--until': until, '--reason': reason, '--actor': actor}
    return ['--store', 'x.db', '--repository', 'acme/web',
            *(part for option, value in values.items() if value is not None for part in (option, value))]


@pytest.mark.parametrize('arguments, message', [
    (['--store', 'x.db'], '--store and --repository are used together'),
    (['--repository', 'acme/web'], '--store and --repository are used together'),
    (['--store', '', '--repository', 'acme/web'], '--store needs a file name'),
    (['--store', 'x.db', '--repository', ' '], '--repository needs a name without control characters'),
    (['--store', 'x.db', '--repository', 'acme\n::error::x'], '--repository needs a name without control characters'),
    # The store actions (F-4.3 to F-4.5): hostile and malformed values are usage errors.
    *((accepting(until=date), 'not a date as YYYY-MM-DD') for date in (
        '2026-13-01', '2026-02-30', '26-12-05', '2026-12-05T00:00:00Z', '', ' 2026-12-05', '\uff12026-12-05',
        '2026-12-05\n::error::x', '\x1b[2J')),
    *((accepting(reason=reason), '--reason needs a text of at most 500 characters, without control characters')
      for reason in ('x' * 501, '', '   ', '\x1b[31mred', 'line\n::error::x', 'a\u2028b', '\u202eevil', 'nul\x00')),
    *((accepting(actor=actor), '--actor needs a name of at most 100 characters, without control characters')
      for actor in ('x' * 101, '', '\x1b]0;title\x07', 'bob\r')),
    *((accepting(finding=number), 'not a finding or run number')
      for number in ('0', '-1', '01', '\u0663', '1e3', '9' * 19, ' 1')),
    (['--store', 'x.db', '--repository', 'w', '--adopt-baseline', '0', '--actor', 'bob'], 'not a finding or run number'),
    (accepting(until=None), '--accept-risk needs --until'),
    (accepting(reason=None), '--accept-risk needs --reason'),
    (accepting(actor=None), '--accept-risk needs --actor'),
    (['--store', 'x.db', '--repository', 'w', '--adopt-baseline', '1'], '--adopt-baseline needs --actor'),
    (['--store', 'x.db', '--repository', 'w', '--until', '2027-01-01'], '--until is used only with --accept-risk'),
    (['--store', 'x.db', '--repository', 'w', '--actor', 'bob'], '--actor is used only with --accept-risk or'),
    (['--store', 'x.db', '--repository', 'w', '--list-findings', '--reason', 'r'], '--reason is used only with'),
    (accepting() + ['--adopt-baseline', '1'], 'not allowed with argument'),
    (accepting()[2:], '--accept-risk needs --store and --repository'),
    (['--list-findings'], '--list-findings needs --store and --repository'),
    *((accepting() + extra, '--accept-risk does not scan') for extra in (
        ['--base', 'HEAD'], ['--json'], ['--markdown', 's.md'], ['--sarif', 's.sarif'], ['--github-annotations'],
        ['--import-sarif', 'r.sarif'])),
    (['--store', 'x.db', '--repository', 'w', '--list-findings', '--sarif', 's.sarif'], '--list-findings does not scan'),
])
def test_store_usage_errors_exit_2(tmp_path, capsys, arguments, message):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    with pytest.raises(SystemExit) as stop:
        scan_repo.main([str(root), *arguments])
    err = capsys.readouterr().err
    assert stop.value.code == 2 and message in err.splitlines()[-1] and 'Traceback' not in err
    assert not (Path.cwd() / 'x.db').exists()


def test_store_needs_the_top_folder_of_a_git_work_tree(tmp_path, capsys):
    root = work_tree(tmp_path / 'repo', {'web/app.py': 'eval(data)'})
    for directory in (root / 'web', tmp_path):
        with pytest.raises(SystemExit) as stop:
            main(directory, tmp_path / 'findings.db')
        assert stop.value.code == 2 and 'top folder of a git work tree' in capsys.readouterr().err
    assert not (tmp_path / 'findings.db').exists()


def test_imported_sarif_findings_are_stored_with_their_tool_and_never_marked_fixed(tmp_path, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1\neval(data)'})
    report = tmp_path / 'codeql.sarif'

    def write(results):
        report.write_text(json.dumps({'version': '2.1.0', 'runs': [{
            'tool': {'driver': {'name': 'CodeQL', 'rules': [{'id': 'py/code-injection'}]}},
            'results': [{'ruleId': 'py/code-injection', 'level': 'error', 'message': {'text': 'eval'},
                         'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'app.py'},
                                                             'region': {'startLine': 2}}}]}] * results}]}))

    write(1)
    assert main(root, tmp_path / 'findings.db', '--import-sarif', str(report)) == 1
    write(0)
    assert main(root, tmp_path / 'findings.db', '--import-sarif', str(report)) == 0
    assert 'store: run 2 recorded, 0 findings: 0 first seen, 0 reintroduced, 0 fixed.' in capsys.readouterr().err
    assert lifecycle(str(tmp_path / 'findings.db')) == [('app.py', 'CodeQL', 'py/code-injection', 1, 'open', 1, 1)]
    assert rows(str(tmp_path / 'findings.db'), 'SELECT scope, complete FROM runs') == [('imported reports', 0)] * 2


def test_another_severity_floor_is_another_scope_and_marks_nothing_fixed(tmp_path, monkeypatch, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    monkeypatch.setenv('PRSEC_SEMGREP_MIN_SEVERITY', 'CRITICAL')        # drops the HIGH finding before triage
    assert main(root, store) == 0
    assert 'store: run 2 recorded, 0 findings: 0 first seen, 0 reintroduced, 0 fixed.' in capsys.readouterr().err
    assert rows(str(store), 'SELECT status FROM findings') == [('open',)]


def test_an_output_file_that_cannot_be_written_exits_2_and_the_run_stays_recorded(tmp_path, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    assert main(root, store, '--markdown', str(tmp_path / 'missing' / 'summary.md')) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'could not write the Markdown file' in captured.err
    assert rows(str(store), 'SELECT id, complete FROM runs') == [(1, 1)]


# F-4.3: expiring accepted-risk decisions. All time comes from finding_store.utc_now(), a fake clock here.

class Clock:
    now = DAY[1]


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(finding_store, 'utc_now', lambda: fake.now)
    return fake


def scan_json(root, store, capsys, *arguments):
    status = main(root, store, '--json', *arguments)
    return status, json.loads(capsys.readouterr().out)


def test_a_fake_clock_shows_expiry_restores_unsuppressed_behavior(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    capsys.readouterr()
    assert main(root, store, *accepting()[4:]) == 0
    assert capsys.readouterr().out == ('store: record 1: the risk of finding 1 is accepted until 2026-12-05T00:00:00Z, '
                                       'in runs of its scope.\n')
    expiry = datetime(2026, 12, 5, tzinfo=timezone.utc)
    clock.now = expiry - timedelta(seconds=1)                           # just before: suppressed
    status, report = scan_json(root, store, capsys)
    assert status == 0 and report['conclusion'] == 'success'
    assert [(f['new'], f['accepted_risk']) for f in report['findings']] == [(False, {
        'actor': 'alice', 'reason': 'Admin-only path; fix planned', 'accepted_at': '2026-12-02T00:00:00Z',
        'expires_at': '2026-12-05T00:00:00Z'})]
    assert main(root, store, '--github-annotations') == 0
    captured = capsys.readouterr()
    assert '(accepted risk until 2026-12-05T00:00:00Z)' in captured.out and '**Gate: PASS**' in captured.out
    assert '::notice ' in captured.out and '::error ' not in captured.out
    assert captured.err.endswith('store: counted as pre-existing: 1 with an active accepted risk.\n')
    for arguments in ([], ['--json'], ['--github-annotations']):
        assert scan_repo.main([str(root), *arguments]) == 1
        unsuppressed = capsys.readouterr().out
        for moment in (expiry, expiry + timedelta(days=30)):            # at and after: unsuppressed, as without it
            clock.now = moment
            assert main(root, store, *arguments) == 1
            captured = capsys.readouterr()
            assert captured.out == unsuppressed and 'pre-existing' not in captured.err
    # The expired record is kept for audit.
    assert rows(str(store), 'SELECT finding_id, actor, reason, accepted_at, expires_at FROM accepted_risks') == [
        (1, 'alice', 'Admin-only path; fix planned', '2026-12-02T00:00:00Z', '2026-12-05T00:00:00Z')]


def test_nosemgrep_creates_no_accepted_risk_record(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)  # nosemgrep',
                                         'web/server.js': 'eval(req.body.code); // nosemgrep: js-dangerous-eval'})
    store = tmp_path / 'findings.db'
    status, report = scan_json(root, store, capsys)
    assert status == 1 and [(f['path'], f['new']) for f in report['findings']] == [('app.py', True),
                                                                                  ('web/server.js', True)]
    assert all('accepted_risk' not in f for f in report['findings'])
    assert rows(str(store), 'SELECT count(*) FROM accepted_risks') == [(0,)]


def test_an_accepted_risk_never_applies_across_tools_scopes_or_repositories(tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[1])
    record_run(store, 'acme/web', 'imported reports', False, [finding(tool='CodeQL')], now=DAY[1])
    record_run(store, 'acme/api', SCOPE, True, [finding()], now=DAY[1])
    record = accept_risk(store, 'acme/web', 1, 'alice', 'reason', DAY[8], now=DAY[2])
    assert (record['record'], record['scope'], record['expires_at']) == (1, SCOPE, '2026-12-09T00:00:00Z')
    for repository, scope, seen, applies in [
        ('acme/web', SCOPE, finding(), True),
        ('acme/web', SCOPE, finding(tool='CodeQL'), False),                # another tool, same rule and lines
        ('acme/web', 'imported reports', finding(tool='CodeQL'), False),   # another tool's finding and scope
        ('acme/web', 'scan, rules other', finding(), False),               # same identity, another scope
        ('acme/api', SCOPE, finding(), False),                             # another repository
    ]:
        baseline, decided = decisions(store, repository, scope, True, [seen], now=DAY[3])
        assert baseline is None and [d for _, d in decided] == ([{'accepted_risk': {
            'actor': 'alice', 'reason': 'reason', 'accepted_at': '2026-12-03T00:00:00Z',
            'expires_at': '2026-12-09T00:00:00Z'}}] if applies else [])
    # A later record extends it: the active record that expires last decides.
    accept_risk(store, 'acme/web', 1, 'bob', 'extended', DAY[8] + timedelta(days=30), now=DAY[3])
    assert decisions(store, 'acme/web', SCOPE, True, [finding()], now=DAY[3])[1][0][1]['accepted_risk']['actor'] == 'bob'


def test_an_added_copy_of_an_accepted_finding_is_never_suppressed(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1\neval(data)'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    assert main(root, store, *accepting()[4:]) == 0
    (root / 'app.py').write_text('eval(data)\nx = 1\neval(data)\n')     # the same line added above it
    git(root, 'commit', '-qam', 'copy')
    for arguments in (['--base', 'HEAD~1'], []):
        capsys.readouterr()
        status, report = scan_json(root, store, capsys, *arguments)
        assert status == 1 and [(f['start_line'], 'accepted_risk' in f) for f in report['findings']][0] == (1, False)
        assert all('accepted_risk' not in f for f in report['findings'])


@pytest.mark.parametrize('arguments, reason', [
    (accepting(until='2026-12-02'), 'the expiry 2026-12-02T00:00:00Z is not after now (2026-12-02T00:00:00Z)'),
    (accepting(until='2020-01-01'), 'the expiry 2020-01-01T00:00:00Z is not after now'),
    (accepting(finding='9'), 'finding 9 is not an open finding of this repository'),
    (accepting(finding='2'), 'finding 2 is not an open finding of this repository'),     # fixed
    (accepting(finding='3'), 'finding 3 is not an open finding of this repository'),     # another repository's
    (['--adopt-baseline', '9', '--actor', 'bob'], 'run 9 is not a run of this repository'),
    (['--adopt-baseline', '2', '--actor', 'bob'], 'run 2 is not a run of this repository'),
])
def test_a_refused_decision_exits_2_with_one_line_and_the_store_unchanged(tmp_path, clock, capsys, arguments,
                                                                           reason):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    store = tmp_path / 'findings.db'
    record_run(str(store), 'acme/web', SCOPE, True, [finding(), finding('gone.py')], now=DAY[0])
    record_run(str(store), 'acme/api', SCOPE, True, [finding()], now=DAY[0])
    record_run(str(store), 'acme/web', SCOPE, True, [finding()], now=DAY[0])
    before = store.read_bytes()
    assert main(root, store, *[a for a in arguments if a not in ('--store', 'x.db', '--repository', 'acme/web')]) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err.startswith(f'error: the store {store} is unchanged: {reason}')
    assert len(captured.err.splitlines()) == 1 and store.read_bytes() == before


def test_a_reason_and_actor_at_their_limits_are_kept_in_full(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    main(root, store)
    reason, actor = 'Ré ' * 166 + 'ok', 'Zoë ' * 24 + 'Ng.'   # 500 and 99 characters, non-ASCII
    assert (len(reason), len(actor)) == (500, 99)
    assert main(root, store, *accepting(reason=reason, actor=actor)[4:]) == 0
    assert rows(str(store), 'SELECT actor, reason FROM accepted_risks') == [(actor, reason)]


STORE_ACTIONS = [accepting()[4:], ['--adopt-baseline', '1', '--actor', 'bob'], ['--list-findings'],
                 ['--list-findings', '--json']]

# The persisted input contract, independent of SQLite's affinity and optional constraints.
STORED_COLUMNS = {
    'schema_migrations': {'version': 'positive', 'applied_at': 'time'},
    'runs': dict(id='positive', repository='text', scope='text', complete='boolean', run_key='digest',
                 recorded_at='time', findings='count', unidentified='count', recorded_schema='schema'),
    'findings': dict(id='positive', repository='text', path='text', tool='empty-text', rule_id='text',
                     fingerprint='text', occurrence='positive', status='status', scope='text',
                     first_seen_run='positive', last_seen_run='positive', severity='severity?', priority='priority?',
                     cwe='text?', start_line='positive?', end_line='positive?'),
    'finding_events': dict(finding_id='positive', run_id='positive', event='event'),
    'run_findings': dict(run_id='positive', finding_id='positive'),
    'accepted_risks': dict(id='positive', finding_id='positive', scope='text', actor='text', reason='text',
                           accepted_at='time', expires_at='time'),
    'baselines': dict(id='positive', repository='text', scope='text', run_id='positive', actor='text', adopted_at='time'),
}


def stored_corruptions():
    for table, columns in STORED_COLUMNS.items():
        for column, kind in columns.items():
            cases = [('missing', None), ('blob', b'bad')]
            if not kind.endswith('?'):
                cases.append(('null', None))
            if kind != 'empty-text':
                cases += [('empty', ''), ('blank', ' ')]
            else:
                cases.append(('blank', ' '))
            if kind.rstrip('?') in ('positive', 'count', 'boolean'):
                cases += [('negative', -1), ('fraction', 1.5), ('overflow', 1e100), ('unknown', 'unknown')]
            if kind.startswith('positive'):
                cases.append(('zero', 0))
            if kind in ('status', 'event', 'severity?', 'priority?', 'digest', 'time', 'schema'):
                cases.append(('unknown', 'unknown'))
            if kind == 'boolean':
                cases.append(('two', 2))
            if kind == 'time':
                cases += [('not-padded', '2026-1-1T00:00:00Z'), ('not-a-date', '2026-02-30T00:00:00Z')]
                if table == 'runs':
                    cases.append(('overflow-date', '9999-12-31T23:59:59Z'))
            if kind == 'schema':
                cases += [('zero', 0), ('future', 99)]
            for name, value in cases:
                yield pytest.param(table, column, name, value, id=f'{table}.{column}-{name}')
    for name, sql in [
        ('missing-migration', 'DELETE FROM schema_migrations WHERE version = 2'),
        ('missing-first-run', 'UPDATE findings SET first_seen_run = 999'),
        ('reversed-lines', 'UPDATE findings SET start_line = 4, end_line = 3'),
        ('wrong-count', 'UPDATE runs SET findings = 0'),
        ('reversed-expiry', "UPDATE accepted_risks SET expires_at = '2026-12-01T00:00:00Z'"),
        ('equal-expiry', "UPDATE accepted_risks SET expires_at = accepted_at"),
        ('combined-unknown', "UPDATE findings SET priority = 'P9', severity = NULL, start_line = 0; "
                              "UPDATE runs SET recorded_at = 'unknown', unidentified = -1"),
        ('combined-blank', "UPDATE findings SET priority = '', status = ' '; UPDATE runs SET recorded_at = ''"),
        ('undecodable-text', "UPDATE runs SET recorded_at = CAST(X'80' AS TEXT)"),
    ]:
        yield pytest.param(None, None, 'sql', sql, id=name)


def damage_column(store, table, column, damage, value):
    with closing(sqlite3.connect(store)) as db:
        if damage == 'sql':
            db.execute('PRAGMA ignore_check_constraints = ON')
            db.executescript(value)
            return
        # A readable SQLite file need not have the original NOT NULL/CHECK constraints.
        db.execute(f'CREATE TABLE damaged AS SELECT * FROM {table}')
        db.execute(f'DROP TABLE {table}')
        db.execute(f'ALTER TABLE damaged RENAME TO {table}')
        if damage == 'missing':
            db.execute(f'ALTER TABLE {table} DROP COLUMN {column}')
        else:
            db.execute(f'UPDATE {table} SET {column} = ?', (value,))
        db.commit()


@pytest.mark.parametrize('action', STORE_ACTIONS + [[]], ids=lambda action: ' '.join(action[:2]) or 'scan')
@pytest.mark.parametrize('table,column,damage,value', list(stored_corruptions()))
def test_malformed_stored_values_refuse_every_command(tmp_path, clock, capsys, monkeypatch,
                                                      action, table, column, damage, value):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    store = tmp_path / 'findings.db'
    scope = f'{scan_repo.SCAN_SCOPE}, severity floor none'
    record_run(str(store), 'acme/web', scope, True, [finding()], now=DAY[0])
    accept_risk(str(store), 'acme/web', 1, 'alice', 'reason', DAY[8], now=DAY[1])
    adopt_baseline(str(store), 'acme/web', 1, scope, 'bob', now=DAY[1])
    damage_column(store, table, column, damage, value)
    before = store.read_bytes()
    # Store refusal is independent of scanning; other tests use the real local scanner.
    monkeypatch.setattr(scan_repo, 'run_semgrep', lambda *args, **kwargs: [])
    summary, sarif = tmp_path / 'summary.md', tmp_path / 'out.sarif'
    arguments = action or ['--markdown', str(summary), '--sarif', str(sarif)]
    assert main(root, store, *arguments) == 2
    output = capsys.readouterr()
    assert output.out == '' and 'Traceback' not in output.err
    assert len(output.err.splitlines()) == 1
    assert output.err.endswith('cannot use this store: unreadable stored data\n')
    assert store.read_bytes() == before
    assert not summary.exists() and not sarif.exists()


@pytest.mark.parametrize('action', STORE_ACTIONS, ids=lambda action: ' '.join(action[:2]))
@pytest.mark.parametrize('make, reason', INVALID_STORES + [
    pytest.param(lambda path: None, 'No such file or directory', id='missing')])
def test_store_actions_fail_closed_on_a_hostile_or_missing_store(tmp_path, clock, capsys, action, make, reason):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    store = tmp_path / 'findings.db'
    make(store)
    before = store.read_bytes() if store.exists() else None
    assert main(root, store, *action) == 2
    captured = capsys.readouterr()
    assert captured.out == '' and 'Traceback' not in captured.err and len(captured.err.splitlines()) == 1
    assert captured.err.startswith(f'error: the store {store} is unchanged: ') and reason in captured.err
    assert (store.read_bytes() if store.exists() else None) == before


# F-4.4: an explicit branch baseline.

def test_after_adopting_a_complete_run_only_an_additional_finding_is_new(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)', 'web/server.js': 'eval(req.body.code);'})
    store = tmp_path / 'findings.db'
    assert main(root, store) == 1
    stored_findings = rows(str(store), 'SELECT * FROM findings')
    capsys.readouterr()
    clock.now = DAY[2]
    assert main(root, store, '--adopt-baseline', '1', '--actor', 'bob') == 0
    assert capsys.readouterr().out == ('store: run 1 (2 findings) is the baseline of full scans of this scope; '
                                       'only a finding it does not have is new.\n')
    assert rows(str(store), 'SELECT * FROM findings') == stored_findings            # adoption changes no finding
    assert rows(str(store), 'SELECT repository, scope, run_id, actor, adopted_at FROM baselines') == [
        ('acme/web', f'{scan_repo.SCAN_SCOPE}, severity floor none', 1, 'bob', '2026-12-03T00:00:00Z')]
    status, report = scan_json(root, store, capsys)
    assert status == 0 and report['scan'] == 'full: a finding is new unless the baseline adopted from run 1 has it'
    assert [(f['path'], f['new'], f['baseline_run']) for f in report['findings']] == [
        ('app.py', False, 1), ('web/server.js', False, 1)]
    (root / 'lib.py').write_text('x = 1\neval(other)\n')
    git(root, 'add', 'lib.py')
    git(root, 'commit', '-qm', 'add')
    assert main(root, store, '--markdown', str(tmp_path / 'summary.md')) == 1
    captured = capsys.readouterr()
    assert 'Full scan: a finding is new unless the baseline adopted from run 1 has it.' in captured.out
    assert '[P1, new] lib.py:2  py-dangerous-eval\n' in captured.out
    assert '[P1, pre-existing] app.py:1  py-dangerous-eval  (in the baseline, run 1)' in captured.out
    assert 'New: not in the baseline adopted from run 1.' in (tmp_path / 'summary.md').read_text()
    assert captured.err.endswith('store: counted as pre-existing: 0 with an active accepted risk, 2 in the baseline '
                                 'adopted from run 1.\n')
    status, report = scan_json(root, store, capsys)
    assert status == 1 and [(f['path'], f['new']) for f in report['findings']] == [
        ('lib.py', True), ('app.py', False), ('web/server.js', False)]
    # A --base scan labels by its diff, as before: the baseline is for full scans.
    status, report = scan_json(root, store, capsys, '--base', 'HEAD~1')
    assert status == 1 and [(f['path'], f['new'], 'baseline_run' in f) for f in report['findings']] == [
        ('lib.py', True, False)]


@pytest.mark.parametrize('run, scope, reason', [
    (1, SCOPE, None),
    (2, SCOPE, 'run 2 is not a complete run: only a full scan can be a baseline'),        # a --base scan
    (3, 'imported reports', 'run 3 is not a complete run'),                                  # an imported report
    (4, SCOPE, 'run 4 has another scope (other rules or severity floor) than this scan'),
    (1, 'scan, rules other', 'run 1 has another scope'),
    (5, SCOPE, 'run 5 is not a run of this repository'),
    (99, SCOPE, 'run 99 is not a run of this repository'),
])
def test_baseline_adoption_only_accepts_a_complete_run_of_the_same_scope(tmp_path, run, scope, reason):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[1])
    record_run(store, 'acme/web', SCOPE, False, [finding('b.py')], now=DAY[1])
    record_run(store, 'acme/web', 'imported reports', False, [finding(tool='CodeQL')], now=DAY[1])
    record_run(store, 'acme/web', 'scan, rules other', True, [finding()], now=DAY[1])
    record_run(store, 'acme/api', SCOPE, True, [finding()], now=DAY[1])
    before = Path(store).read_bytes()
    if reason:
        with pytest.raises(StoreError, match=re.escape(reason)):
            adopt_baseline(store, 'acme/web', run, scope, 'bob', now=DAY[2])
        assert Path(store).read_bytes() == before
    else:
        assert adopt_baseline(store, 'acme/web', run, scope, 'bob', now=DAY[2]) == {
            'run': 1, 'findings': 1, 'actor': 'bob', 'adopted_at': '2026-12-03T00:00:00Z'}


# F-4.5: finding age and overdue status, from the documented deadline table.

@pytest.mark.parametrize('priority', sorted(DEADLINE_DAYS))
def test_fake_clock_covers_just_before_at_and_after_each_deadline(tmp_path, priority):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding(priority=priority)], now=DAY[0])
    due = DAY[0] + timedelta(days=DEADLINE_DAYS[priority])
    for moment, overdue, age in ((due - timedelta(seconds=1), False, DEADLINE_DAYS[priority] - 1),
                                 (due, False, DEADLINE_DAYS[priority]),
                                 (due + timedelta(seconds=1), True, DEADLINE_DAYS[priority])):
        [listed] = open_findings(store, 'acme/web', now=moment)
        assert (listed['first_seen_at'], listed['due_at'], listed['overdue'], listed['age_days']) == (
            '2026-12-01T00:00:00Z', stamp(due), overdue, age)


def test_an_accepted_risk_is_not_overdue_a_missing_priority_gets_the_shortest_deadline_and_fixed_is_not_listed(
        tmp_path):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding(), finding('odd.py', priority=None), finding('gone.py')],
               now=DAY[0])
    record_run(store, 'acme/web', SCOPE, True, [finding(), finding('odd.py', priority=None)], now=DAY[1])
    accept_risk(store, 'acme/web', 1, 'alice', 'reason', DAY[0] + timedelta(days=30), now=DAY[1])
    listed = open_findings(store, 'acme/web', now=DAY[0] + timedelta(days=8))
    assert [(f['path'], f['due_at'], f['overdue'], f['accepted_risk_until']) for f in listed] == [
        ('app.py', '2026-12-08T00:00:00Z', False, '2026-12-31T00:00:00Z'),
        ('odd.py', '2026-12-08T00:00:00Z', True, None)]
    # A reintroduced finding keeps its first-seen time, so its age counts from then.
    record_run(store, 'acme/web', SCOPE, True, [finding(), finding('odd.py', priority=None), finding('gone.py')],
               now=DAY[2])
    assert [(f['path'], f['first_seen_at'], f['age_days'], f['overdue'])
            for f in open_findings(store, 'acme/web', now=DAY[0] + timedelta(days=8)) if f['path'] == 'gone.py'] == [
        ('gone.py', '2026-12-01T00:00:00Z', 8, True)]


def test_the_deadline_table_in_docs_is_the_one_the_code_uses():
    table = re.findall(r'^\| (P\d) \| (\d+) \|$', (Path(__file__).parent.parent / 'docs' / 'store.md').read_text(),
                       re.M)
    assert {priority: int(days) for priority, days in table} == DEADLINE_DAYS == {'P1': 7, 'P2': 30, 'P3': 90}


def test_list_findings_prints_age_due_time_and_overdue_with_no_terminal_escape(tmp_path, clock, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)'})
    store = tmp_path / 'findings.db'
    clock.now = DAY[0]
    assert main(root, store) == 1
    hostile = 'evil\x1b[2J\n::error file=x::owned ##[group].py'
    record_run(str(store), 'acme/web', 'imported reports', False, [finding(hostile, tool='CodeQL', priority='P3')],
               now=DAY[0])
    clock.now = DAY[0] + timedelta(days=8)
    capsys.readouterr()
    assert main(root, store, '--list-findings') == 0
    out = capsys.readouterr().out
    assert out.splitlines() == [
        'store: 2 open findings of acme/web.',
        '  #1 [P1] app.py:1  py-dangerous-eval  age 8 days, due 2026-12-08T00:00:00Z, OVERDUE',
        '  #2 [P3] evil?[2J?::error file=x::owned?#?[group].py:3  py-eval  age 8 days, due 2027-03-01T00:00:00Z']
    assert main(root, store, '--list-findings', '--json') == 0
    out = capsys.readouterr().out
    assert '\x1b' not in out and '##[' not in out
    listed = json.loads(out)
    assert listed['repository'] == 'acme/web' and [(f['id'], f['path'], f['overdue']) for f in listed['findings']] == [
        (1, 'app.py', True), (2, hostile, False)]


# Schema version 2 runs forward on a store PR A's code wrote.

def test_a_store_written_by_schema_version_1_code_migrates_forward(tmp_path):
    """tests/fixtures/store-v1.db was written by finding_store.py at 706a100 (schema version 1): run 1 saw app.py and
    lib.py on 2026-12-01, run 2 saw only lib.py on 2026-12-02, so app.py is fixed."""
    store = tmp_path / 'findings.db'
    shutil.copyfile(Path(__file__).parent / 'fixtures' / 'store-v1.db', store)
    history = {table: rows(str(store), f'SELECT * FROM {table}') for table in ('runs', 'findings', 'finding_events')}
    assert rows(str(store), 'PRAGMA user_version') == [(1,)]
    # Its runs kept no list of findings, so none can be a baseline; the refusal writes nothing, not even the migration.
    with pytest.raises(StoreError, match='recorded before the store kept'):
        adopt_baseline(str(store), 'acme/web', 2, SCOPE, 'bob', now=DAY[2])
    assert rows(str(store), 'PRAGMA user_version') == [(1,)]
    accept_risk(str(store), 'acme/web', 2, 'alice', 'reason', DAY[8], now=DAY[2])
    assert rows(str(store), 'PRAGMA user_version') == [(3,)]
    assert rows(str(store), 'SELECT version, applied_at FROM schema_migrations') == [
        (1, '2026-12-01T00:00:00Z'), (2, '2026-12-03T00:00:00Z'), (3, '2026-12-03T00:00:00Z')]
    assert {table: [row[:len(history[table][0])] for row in rows(str(store), f'SELECT * FROM {table}')]
            for table in history} == history
    lib = finding('lib.py', 'py-dangerous-eval', priority='P2')
    assert record_run(str(store), 'acme/web', SCOPE, True, [lib], now=DAY[3])['run'] is None   # a replay
    assert record_run(str(store), 'acme/web', SCOPE, True, [lib, finding('new.py')], now=DAY[3])['run'] == 3
    adopt_baseline(str(store), 'acme/web', 3, SCOPE, 'bob', now=DAY[3])
    assert [d for _, d in decisions(str(store), 'acme/web', SCOPE, True, [lib], now=DAY[4])[1]] == [
        {'accepted_risk': {'actor': 'alice', 'reason': 'reason', 'accepted_at': '2026-12-03T00:00:00Z',
                           'expires_at': '2026-12-09T00:00:00Z'}, 'baseline_run': 3}]
    # An incomplete run (a --base scan or an imported report) gets no baseline.
    assert decisions(str(store), 'acme/web', SCOPE, False, [lib], now=DAY[4])[0] is None


@pytest.mark.parametrize('count', [0, 1])
@pytest.mark.parametrize('migrated', [False, True])
@pytest.mark.parametrize('when', [DAY[0], DAY[2]])
def test_old_runs_cannot_be_baselines_even_when_empty(tmp_path, clock, capsys, count, migrated, when):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    store = tmp_path / 'findings.db'
    scope = f'{scan_repo.SCAN_SCOPE}, severity floor none'
    with closing(sqlite3.connect(store)) as db:
        for statement in finding_store.MIGRATIONS[1]:
            db.execute(statement)
        db.execute('INSERT INTO schema_migrations VALUES (1, ?)', (stamp(DAY[0]),))
        db.execute('INSERT INTO runs VALUES (1, ?, ?, 1, ?, ?, ?, 0)',
                   ('acme/web', scope, 'a' * 64, stamp(DAY[0]), count))
        db.execute('PRAGMA user_version = 1')
        db.commit()
    clock.now = when
    if migrated:
        assert main(root, store, '--list-findings') == 0
        capsys.readouterr()
    before = store.read_bytes()
    assert main(root, store, '--adopt-baseline', '1', '--actor', 'bob') == 2
    output = capsys.readouterr()
    assert output.out == '' and len(output.err.splitlines()) == 1
    assert "recorded before the store kept each run's findings; record a new full scan and adopt it" in output.err
    assert store.read_bytes() == before


@pytest.mark.parametrize('count', [0, 1])
@pytest.mark.parametrize('when', [DAY[0] - timedelta(seconds=1), DAY[0], DAY[2]])
def test_version_2_provenance_and_new_empty_baselines(tmp_path, count, when):
    store = str(tmp_path / 'findings.db')
    # A store made by the original schema-2 code, without the later provenance column.
    with closing(sqlite3.connect(store)) as db:
        for version in (1, 2):
            for statement in finding_store.MIGRATIONS[version]:
                db.execute(statement)
            db.execute('INSERT INTO schema_migrations VALUES (?, ?)', (version, stamp(DAY[0])))
        db.execute('PRAGMA user_version = 2')
        db.commit()
    record_run(store, 'acme/web', SCOPE, True, [finding()] if count else [], now=DAY[0])
    with closing(sqlite3.connect(store)) as db:
        db.execute('ALTER TABLE runs DROP COLUMN recorded_schema')
        db.execute('DELETE FROM schema_migrations WHERE version = 3')
        db.execute('PRAGMA user_version = 2')
        db.commit()
    before = Path(store).read_bytes()
    if count:
        assert adopt_baseline(store, 'acme/web', 1, SCOPE, 'bob', now=when)['run'] == 1
    else:
        with pytest.raises(StoreError, match='recorded before the store kept'):
            adopt_baseline(store, 'acme/web', 1, SCOPE, 'bob', now=when)
        assert Path(store).read_bytes() == before
        # A fresh scan of the same empty tree must make an adoptable run, not replay the ambiguous one.
        assert record_run(store, 'acme/web', SCOPE, True, [], now=when)['run'] == 2
        assert adopt_baseline(store, 'acme/web', 2, SCOPE, 'bob', now=when)['findings'] == 0
        assert record_run(store, 'acme/web', SCOPE, True, [], now=when)['run'] is None


@pytest.mark.parametrize('values', [
    {'priority': None, 'severity': None, 'cwe': None, 'start_line': None, 'end_line': None},
    {'priority': 'P3', 'severity': 'LOW', 'cwe': 'CWE-1', 'start_line': 1, 'end_line': 1},
])
def test_optional_stored_metadata_remains_supported(tmp_path, values):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[0])
    with closing(sqlite3.connect(store)) as db:
        db.execute('UPDATE findings SET ' + ', '.join(f'{key} = ?' for key in values), tuple(values.values()))
        db.commit()
    assert open_findings(store, 'acme/web', now=DAY[1])[0]['priority'] == values['priority']


@pytest.mark.parametrize('failure', ['scan', 'record'])
def test_programming_errors_are_not_disguised_as_store_errors(tmp_path, monkeypatch, failure):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    store = tmp_path / 'findings.db'
    record_run(str(store), 'acme/web', SCOPE, True, [], now=DAY[0])
    before = store.read_bytes()
    monkeypatch.setattr(scan_repo, 'scanned', lambda args: {'findings': [], 'left_out': []})

    def broken(*args):
        raise ValueError('programming error')

    monkeypatch.setattr(scan_repo if failure == 'scan' else finding_store,
                        'scanned' if failure == 'scan' else '_record', broken)
    with pytest.raises(ValueError, match='programming error'):
        main(root, store)
    assert store.read_bytes() == before
