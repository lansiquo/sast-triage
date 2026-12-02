"""The finding store (F-4.1, F-4.2): runs and finding lifecycles in SQLite, keyed on decision 0004's identity."""
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pytest

import scan_repo
from analyzers import finding_store
from analyzers.finding_store import SCHEMA_VERSION, StoreError, record_run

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
    assert rows(str(store), 'PRAGMA user_version') == [(SCHEMA_VERSION,)] == [(1,)]
    assert rows(str(store), 'SELECT version, applied_at FROM schema_migrations') == [(1, '2026-12-02T00:00:00Z')]
    columns = {table: [row[1] for row in rows(str(store), f'PRAGMA table_info({table})')]
               for table in ('schema_migrations', 'runs', 'findings', 'finding_events')}
    assert columns == {
        'schema_migrations': ['version', 'applied_at'],
        'runs': ['id', 'repository', 'scope', 'complete', 'run_key', 'recorded_at', 'findings', 'unidentified'],
        'findings': ['id', 'repository', 'path', 'tool', 'rule_id', 'fingerprint', 'occurrence', 'status', 'scope',
                     'first_seen_run', 'last_seen_run', 'severity', 'priority', 'cwe', 'start_line', 'end_line'],
        'finding_events': ['finding_id', 'run_id', 'event']}
    assert store.stat().st_mode & 0o777 == 0o600


def test_migrations_run_forward_from_the_stores_version(tmp_path, monkeypatch):
    store = str(tmp_path / 'findings.db')
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[1])
    monkeypatch.setattr(finding_store, 'SCHEMA_VERSION', 2)
    monkeypatch.setitem(finding_store.MIGRATIONS, 2, ('ALTER TABLE findings ADD COLUMN note TEXT',))
    record_run(store, 'acme/web', SCOPE, True, [finding()], now=DAY[2])
    assert rows(store, 'SELECT version FROM schema_migrations ORDER BY version') == [(1,), (2,)]
    assert rows(store, 'PRAGMA user_version') == [(2,)]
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


def newer(path):
    valid_store(path)
    with closing(sqlite3.connect(path)) as db:
        db.execute(f'PRAGMA user_version = {SCHEMA_VERSION + 1}')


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
    (newer, f'schema version {SCHEMA_VERSION + 1} is newer'),
    (foreign, 'not a sast-triage store'),
    (empty_sqlite, 'not a sast-triage store'),
]


@pytest.mark.parametrize('make, reason', INVALID_STORES + [(empty_text, 'cannot use the store')])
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


def test_store_off_and_store_on_print_the_same_report_and_exit_status(tmp_path, capsys):
    root = work_tree(tmp_path / 'repo', {'app.py': 'eval(data)', 'test_app.py': 'eval(data)'})
    for arguments in ([], ['--json']):
        status = scan_repo.main([str(root), *arguments])
        off = capsys.readouterr()
        assert main(root, tmp_path / f'store{len(arguments)}.db', *arguments) == status == 1
        on = capsys.readouterr()
        assert on.out == off.out and off.err == '' and on.err.startswith('store: run 1 recorded')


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


@pytest.mark.parametrize('arguments, message', [
    (['--store', 'x.db'], '--store and --repository are used together'),
    (['--repository', 'acme/web'], '--store and --repository are used together'),
    (['--store', '', '--repository', 'acme/web'], '--store needs a file name'),
    (['--store', 'x.db', '--repository', ' '], '--repository needs a name without control characters'),
    (['--store', 'x.db', '--repository', 'acme\n::error::x'], '--repository needs a name without control characters'),
])
def test_store_usage_errors_exit_2(tmp_path, capsys, arguments, message):
    root = work_tree(tmp_path / 'repo', {'app.py': 'x = 1'})
    with pytest.raises(SystemExit) as stop:
        scan_repo.main([str(root), *arguments])
    assert stop.value.code == 2 and message in capsys.readouterr().err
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
