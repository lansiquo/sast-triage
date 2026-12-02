"""The finding store: completed runs and each finding's lifecycle, in SQLite on the one host.

Decision 0004 (docs/decisions/0004-finding-datastore.md) sets the store and the identity: two findings
are the same finding when their repository, path, tool, rule id, fingerprint and occurrence are equal.
A finding is first seen by one run, stays open while runs see it, is marked fixed only by a complete run
of the same scope that does not see it, and is reintroduced when a later run sees it again.
Only Python's built-in sqlite3 is used. Every change a run makes is one transaction: on any error
nothing is written.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = 1
LOCK_TIMEOUT = 5.0   # seconds to wait for another process that is writing the store
NO_TOOL = ''         # sast-triage's own scan sets no tool; SQLite never matches NULL in a unique key

# Each schema version's forward migration, applied in order from the store's PRAGMA user_version.
MIGRATIONS = {
    1: (
        '''CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL)''',
        '''CREATE TABLE runs (
            id INTEGER PRIMARY KEY,
            repository TEXT NOT NULL,
            scope TEXT NOT NULL,
            complete INTEGER NOT NULL CHECK (complete IN (0, 1)),
            run_key TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            findings INTEGER NOT NULL,
            unidentified INTEGER NOT NULL)''',
        'CREATE INDEX runs_by_scope ON runs (repository, scope, id)',
        '''CREATE TABLE findings (
            id INTEGER PRIMARY KEY,
            repository TEXT NOT NULL,
            path TEXT NOT NULL,
            tool TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            occurrence INTEGER NOT NULL CHECK (occurrence >= 1),
            status TEXT NOT NULL CHECK (status IN ('open', 'fixed')),
            scope TEXT NOT NULL,
            first_seen_run INTEGER NOT NULL REFERENCES runs (id),
            last_seen_run INTEGER NOT NULL REFERENCES runs (id),
            severity TEXT,
            priority TEXT,
            cwe TEXT,
            start_line INTEGER,
            end_line INTEGER,
            UNIQUE (repository, path, tool, rule_id, fingerprint, occurrence))''',
        '''CREATE TABLE finding_events (
            finding_id INTEGER NOT NULL REFERENCES findings (id),
            run_id INTEGER NOT NULL REFERENCES runs (id),
            event TEXT NOT NULL CHECK (event IN ('first_seen', 'fixed', 'reintroduced')),
            PRIMARY KEY (finding_id, run_id))''',
    ),
}


class StoreError(Exception):
    """The store can't be read, migrated or written. Nothing was written."""


def identify(findings: Iterable[Dict[str, Any]]) -> Tuple[List[Tuple[tuple, Dict[str, Any]]], List[str]]:
    """Each finding's identity (path, tool, rule id, fingerprint, occurrence), and the paths of findings without one.

    The occurrence numbers the findings of one file that share tool, rule id and fingerprint, in line order,
    from 1. A finding without a fingerprint has no stable identity (decision 0004): it gets no key.
    """
    groups: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    unidentified = []
    for f in findings:
        if f.get('fingerprint'):
            groups[(f['path'], f.get('tool') or NO_TOOL, f['rule_id'], f['fingerprint'])].append(f)
        else:
            unidentified.append(f['path'])
    keyed = []
    for key, same in sorted(groups.items()):
        same.sort(key=lambda f: (f['start_line'], f['end_line']))
        keyed += [((*key, occurrence), f) for occurrence, f in enumerate(same, 1)]
    return keyed, sorted(set(unidentified))


def latest_values(f: Dict[str, Any]) -> tuple:
    """The fields that are not identity, which the stored finding keeps from the latest run that saw it."""
    return f.get('severity'), f.get('priority'), f.get('cwe'), f['start_line'], f['end_line']


def shielded(path: str, kept: Iterable[str]) -> bool:
    """True when `path` is one of `kept` (files, folders ending in '/', and './' for everything) or is in one."""
    return any(k == './' or k == path or (k.endswith('/') and path.startswith(k)) for k in kept)


def record_run(store: str, repository: str, scope: str, complete: bool, findings: List[Dict[str, Any]],
               left_out: Iterable[str] = (), now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record one run's findings in the SQLite file `store`, creating and migrating it as needed.

    `scope` names what the run covers; `complete` is True only for a run that covered the whole scope
    (a full scan that issued a result). `left_out` lists the files and folders the run did not read.
    A run with the same findings and values as the scope's latest run is a replay and changes nothing.
    Returns counts: run (its id, or None for a replay), new, seen, fixed, reintroduced, unidentified.
    Raises StoreError, having written nothing, when the store can't be used.
    """
    keyed, unidentified = identify(findings)
    kept = sorted(set(left_out) | set(unidentified))
    seen = [[*key, *latest_values(f)] for key, f in keyed]
    run_key = hashlib.sha256(json.dumps([repository, scope, complete, seen, kept]).encode()).hexdigest()
    run = {'repository': repository, 'scope': scope, 'complete': complete, 'keyed': keyed, 'kept': kept,
           'key': run_key, 'unidentified': sum(1 for f in findings if not f.get('fingerprint')),
           'stamp': (now or datetime.now(timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')}
    created = not os.path.lexists(store)
    db = None
    try:
        if created:
            os.close(os.open(store, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(store, timeout=LOCK_TIMEOUT, isolation_level=None)
        db.execute('BEGIN IMMEDIATE')
        try:
            _check(db, created)
            _migrate(db, run['stamp'])
            summary = _record(db, run)
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
    except (OSError, sqlite3.Error) as error:
        if db is not None:
            db.close()
        if created:
            try:
                os.unlink(store)
            except OSError:
                pass
        raise StoreError(f'cannot use the store: {getattr(error, "strerror", None) or error}') from None
    db.close()
    return summary


def _check(db: sqlite3.Connection, created: bool) -> None:
    """A store SQLite reads as intact, at this schema version or an older one, and a sast-triage store."""
    problems = [row[0] for row in db.execute('PRAGMA quick_check')]
    if problems != ['ok']:
        raise sqlite3.DatabaseError('database disk image is malformed')
    version = db.execute('PRAGMA user_version').fetchone()[0]
    if version > SCHEMA_VERSION:
        raise sqlite3.DatabaseError(f'schema version {version} is newer than this sast-triage supports '
                                    f'({SCHEMA_VERSION}); use the newer sast-triage that wrote it')
    # SQLite accepts empty and even one-byte files as new databases. Only a file we created is new.
    if version == 0 and not created:
        raise sqlite3.DatabaseError('the file is a SQLite database but not a sast-triage store')


def _migrate(db: sqlite3.Connection, stamp: str) -> None:
    """Apply each forward migration after the store's schema version, and record it."""
    version = db.execute('PRAGMA user_version').fetchone()[0]
    for target in range(version + 1, SCHEMA_VERSION + 1):
        for statement in MIGRATIONS[target]:
            db.execute(statement)
        db.execute('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', (target, stamp))
        db.execute(f'PRAGMA user_version = {target}')


def _record(db: sqlite3.Connection, run: Dict[str, Any]) -> Dict[str, Any]:
    """Insert the run, then open, update or reintroduce each finding it saw, then mark fixed what it no longer sees."""
    repository, scope, keyed = run['repository'], run['scope'], run['keyed']
    summary = {'run': None, 'new': 0, 'seen': len(keyed), 'fixed': 0, 'reintroduced': 0,
               'unidentified': run['unidentified']}
    latest = db.execute('SELECT run_key FROM runs WHERE repository = ? AND scope = ? ORDER BY id DESC LIMIT 1',
                        (repository, scope)).fetchone()
    if latest and latest[0] == run['key']:
        return summary   # a replay of the latest run
    run_id = db.execute('INSERT INTO runs (repository, scope, complete, run_key, recorded_at, findings, unidentified) '
                        'VALUES (?, ?, ?, ?, ?, ?, ?)', (repository, scope, int(run['complete']), run['key'],
                                                         run['stamp'], len(keyed), run['unidentified'])).lastrowid
    summary['run'] = run_id
    for key, f in keyed:
        row = db.execute('SELECT id, status FROM findings WHERE repository = ? AND path = ? AND tool = ? '
                         'AND rule_id = ? AND fingerprint = ? AND occurrence = ?', (repository, *key)).fetchone()
        if row is None:
            finding = db.execute(
                'INSERT INTO findings (repository, path, tool, rule_id, fingerprint, occurrence, status, scope, '
                'first_seen_run, last_seen_run, severity, priority, cwe, start_line, end_line) '
                "VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)",
                (repository, *key, scope, run_id, run_id, *latest_values(f))).lastrowid
            _event(db, finding, run_id, 'first_seen')
            summary['new'] += 1
            continue
        db.execute("UPDATE findings SET status = 'open', scope = ?, last_seen_run = ?, severity = ?, priority = ?, "
                   'cwe = ?, start_line = ?, end_line = ? WHERE id = ?', (scope, run_id, *latest_values(f), row[0]))
        if row[1] == 'fixed':
            _event(db, row[0], run_id, 'reintroduced')
            summary['reintroduced'] += 1
    if run['complete']:
        summary['fixed'] = _mark_fixed(db, repository, scope, run_id, run['kept'])
    return summary


def _mark_fixed(db, repository, scope, run, kept) -> int:
    """Mark fixed each open finding last seen in this scope that the complete run `run` did not see.

    A finding in a file or folder the run left out, or in a file with a finding it could not identify, keeps its state.
    """
    fixed = 0
    rows = db.execute("SELECT id, path FROM findings WHERE repository = ? AND scope = ? AND status = 'open' "
                      'AND last_seen_run != ?', (repository, scope, run)).fetchall()
    for finding, path in rows:
        if not shielded(path, kept):
            db.execute("UPDATE findings SET status = 'fixed' WHERE id = ?", (finding,))
            _event(db, finding, run, 'fixed')
            fixed += 1
    return fixed


def _event(db, finding, run, event) -> None:
    db.execute('INSERT INTO finding_events (finding_id, run_id, event) VALUES (?, ?, ?)', (finding, run, event))
