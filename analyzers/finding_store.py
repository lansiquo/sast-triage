"""The finding store: completed runs and each finding's lifecycle, in SQLite on the one host.

Decision 0004 (docs/decisions/0004-finding-datastore.md) sets the store and the identity: two findings
are the same finding when their repository, path, tool, rule id, fingerprint and occurrence are equal.
A finding is first seen by one run, stays open while runs see it, is marked fixed only by a complete run
of the same scope that does not see it, and is reintroduced when a later run sees it again.
A team can accept a finding's risk until an expiry at most 365 days away (F-4.3, F-4.6), revoke it early (F-4.6),
adopt a complete run as the baseline of its scope (F-4.4), and list each open finding's age and due time (F-4.5).
Every time comes from utc_now().
Only Python's built-in sqlite3 is used. Every change is one transaction: on any error nothing is written.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = 4
LOCK_TIMEOUT = 5.0   # seconds to wait for another process that is writing the store
NO_TOOL = ''         # sast-triage's own scan sets no tool; SQLite never matches NULL in a unique key
STAMP = '%Y-%m-%dT%H:%M:%SZ'   # every stored time: UTC, to the second, so text order is time order
# Days from a finding's first-seen time to its due time, by priority (F-4.5). docs/store.md shows this table.
# A finding with no priority gets the shortest deadline; unknown stored priorities are refused.
DEADLINE_DAYS = {'P1': 7, 'P2': 30, 'P3': 90}
MAX_ACCEPT_DAYS = 365   # an accepted risk expires at most this many days after it is accepted (F-4.6)
# An accepted-risk record decides while it has neither expired nor been revoked; the parameter is now.
ACTIVE_RISK = 'expires_at > ? AND revoked_at IS NULL'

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
    2: (
        # Which findings each run saw, so a run can be adopted as a baseline. Runs recorded before have none.
        '''CREATE TABLE run_findings (
            run_id INTEGER NOT NULL REFERENCES runs (id),
            finding_id INTEGER NOT NULL REFERENCES findings (id),
            PRIMARY KEY (run_id, finding_id))''',
        '''CREATE TABLE accepted_risks (
            id INTEGER PRIMARY KEY,
            finding_id INTEGER NOT NULL REFERENCES findings (id),
            scope TEXT NOT NULL,
            actor TEXT NOT NULL,
            reason TEXT NOT NULL,
            accepted_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            CHECK (expires_at > accepted_at))''',
        'CREATE INDEX accepted_risks_by_finding ON accepted_risks (finding_id, scope, expires_at)',
        '''CREATE TABLE baselines (
            id INTEGER PRIMARY KEY,
            repository TEXT NOT NULL,
            scope TEXT NOT NULL,
            run_id INTEGER NOT NULL REFERENCES runs (id),
            actor TEXT NOT NULL,
            adopted_at TEXT NOT NULL)''',
    ),
    3: (
        # A count of zero cannot prove that a run kept its finding list.
        'ALTER TABLE runs ADD COLUMN recorded_schema INTEGER NOT NULL DEFAULT 1',
    ),
    4: (
        # Who revoked an accepted risk, when and why (F-4.6). Records accepted before are not revoked.
        'ALTER TABLE accepted_risks ADD COLUMN revoked_at TEXT',
        'ALTER TABLE accepted_risks ADD COLUMN revoked_by TEXT',
        'ALTER TABLE accepted_risks ADD COLUMN revoked_reason TEXT',
    ),
}

# Supported persisted values. SQLite affinity and constraints alone do not validate this contract.
STORED_COLUMNS = {
    'schema_migrations': dict(version='positive', applied_at='time'),
    'runs': dict(id='positive', repository='text', scope='text', complete='boolean', run_key='digest',
                 recorded_at='time', findings='count', unidentified='count'),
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
# The columns a later schema version added to a table, which a store at an older version does not have yet.
ADDED_COLUMNS = {3: ('runs', dict(recorded_schema='schema')),
                 4: ('accepted_risks', dict(revoked_at='time?', revoked_by='text?', revoked_reason='text?'))}
STORED_CHOICES = {'boolean': (0, 1), 'status': ('open', 'fixed'), 'event': ('first_seen', 'fixed', 'reintroduced'),
                  'severity': ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'), 'priority': tuple(DEADLINE_DAYS),
                  'schema': tuple(MIGRATIONS)}


class StoreError(Exception):
    """The store can't be read, migrated or written, or refused the change. Nothing was written."""


def utc_now() -> datetime:
    """The one clock every stored and compared time comes from, in UTC. Tests replace it with a fake clock."""
    return datetime.now(timezone.utc)


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(STAMP)


def parsed(text: str) -> datetime:
    return datetime.strptime(text, STAMP).replace(tzinfo=timezone.utc)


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
               left_out: Iterable[str] = (), now: Optional[datetime] = None, decide: bool = False) -> Dict[str, Any]:
    """Record one run's findings in the SQLite file `store`, creating and migrating it as needed.

    `scope` names what the run covers; `complete` is True only for a run that covered the whole scope
    (a full scan that issued a result). `left_out` lists the files and folders the run did not read.
    A run with the same findings and values as the scope's latest run is a replay and changes nothing.
    Returns counts: run (its id, or None for a replay), new, seen, fixed, reintroduced, unidentified.
    decide=True also returns `decisions`, what decisions() returns, read in the same transaction.
    Raises StoreError, having written nothing, when the store can't be used.
    """
    keyed, unidentified = identify(findings)
    kept = sorted(set(left_out) | set(unidentified))
    seen = [[*key, *latest_values(f)] for key, f in keyed]
    run_key = hashlib.sha256(json.dumps([repository, scope, complete, seen, kept]).encode()).hexdigest()
    run = {'repository': repository, 'scope': scope, 'complete': complete, 'keyed': keyed, 'kept': kept,
           'key': run_key, 'unidentified': sum(1 for f in findings if not f.get('fingerprint')),
           'stamp': stamp(now or utc_now())}
    with _transaction(store, run['stamp'], create=True) as db:
        summary = _record(db, run)
        if decide:
            summary['decisions'] = _decide(db, repository, scope, complete, findings, run['stamp'])
        return summary


@contextmanager
def _transaction(store: str, when: str, create: bool = False):
    """The store, checked and migrated, in one write transaction that commits only when the block ends cleanly.

    create=True creates a missing store. Raises StoreError, having written nothing (and left no new file),
    when the store can't be used; a StoreError the block raises also writes nothing.
    """
    created = create and not os.path.lexists(store)
    db = None
    try:
        if created:
            os.close(os.open(store, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        elif not os.path.lexists(store):   # sqlite3 would create it
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))
        db = sqlite3.connect(store, timeout=LOCK_TIMEOUT, isolation_level=None)
        db.execute('BEGIN IMMEDIATE')
        try:
            _check(db, created)
            _migrate(db, when)
            yield db
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
    except (OSError, sqlite3.Error, UnicodeDecodeError) as error:
        if db is not None:
            db.close()
            db = None
        if created:
            try:
                os.unlink(store)
            except OSError:
                pass
        # A UnicodeDecodeError: SQLite quoted stored text, such as the schema's, that is not UTF-8.
        reason = 'unreadable stored data' if isinstance(error, UnicodeDecodeError) else (
            getattr(error, 'strerror', None) or error)
        raise StoreError(f'cannot use this store: {reason}') from None
    finally:
        if db is not None:
            db.close()


def _check(db: sqlite3.Connection, created: bool) -> None:
    """A store SQLite reads as intact, at a known schema version, and a sast-triage store."""
    problems = [row[0] for row in db.execute('PRAGMA quick_check')]
    version = db.execute('PRAGMA user_version').fetchone()[0]
    if version > SCHEMA_VERSION:
        raise sqlite3.DatabaseError(f'schema version {version} is newer than this sast-triage supports '
                                    f'({SCHEMA_VERSION}); use the newer sast-triage that wrote it')
    # SQLite accepts empty and even one-byte files as new databases. Only a file we created is new.
    if version not in MIGRATIONS and not (version == 0 and created):
        raise sqlite3.DatabaseError('the file is a SQLite database but not a sast-triage store')
    if not created:
        _read_store(db)  # value errors have the same diagnostic with or without SQLite CHECK constraints
    if problems != ['ok']:
        raise sqlite3.DatabaseError('database disk image is malformed')


def _migrate(db: sqlite3.Connection, stamp: str) -> None:
    """Apply each forward migration after the store's schema version, and record it."""
    version = db.execute('PRAGMA user_version').fetchone()[0]
    for target in range(version + 1, SCHEMA_VERSION + 1):
        for statement in MIGRATIONS[target]:
            db.execute(statement)
        if target == 3 and version == 2:
            # Old draft stores have no per-run provenance. Membership proves the run used v2;
            # an empty run is ambiguous, regardless of clock order, and needs a fresh full scan.
            db.execute('UPDATE runs SET recorded_schema = 2 WHERE id IN (SELECT run_id FROM run_findings)')
        db.execute('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', (target, stamp))
        db.execute(f'PRAGMA user_version = {target}')


def _stored_value(value, kind) -> bool:
    if kind.endswith('?'):
        if value is None:
            return True
        kind = kind[:-1]
    if kind in ('positive', 'count', 'boolean', 'schema'):
        return (type(value) is int and (value in STORED_CHOICES[kind] if kind in STORED_CHOICES
                                       else (1 if kind == 'positive' else 0) <= value < 2**63 - 1))
    if not isinstance(value, str):
        return False
    if kind in STORED_CHOICES:
        return value in STORED_CHOICES[kind]
    if kind == 'time':
        moment = parsed(value)
        return stamp(moment) == value
    if kind == 'digest':
        return len(value) == 64 and all(c in '0123456789abcdef' for c in value)
    return kind in ('text', 'empty-text') and ((kind == 'empty-text' and value == '') or bool(value.strip()))


def _read_store(db: sqlite3.Connection) -> None:
    """Validate persisted data before any interpretation or write; only stored-input errors are translated here."""
    try:
        version = db.execute('PRAGMA user_version').fetchone()[0]
        for table, fields in STORED_COLUMNS.items():
            if version == 1 and table in ('run_findings', 'accepted_risks', 'baselines'):
                continue
            fields = dict(fields)
            for since, (added_to, added) in ADDED_COLUMNS.items():
                if added_to == table and version >= since:
                    fields.update(added)
            for row in db.execute(f'SELECT {", ".join(fields)} FROM {table}'):
                if not all(_stored_value(value, kind) for value, kind in zip(row, fields.values())):
                    raise ValueError('invalid stored value')
        migrations = db.execute('SELECT version FROM schema_migrations ORDER BY version').fetchall()
        if migrations != [(v,) for v in range(1, version + 1)]:
            raise ValueError('missing migration history')
        references = [('findings', 'first_seen_run', 'runs'), ('findings', 'last_seen_run', 'runs'),
                      ('finding_events', 'finding_id', 'findings'), ('finding_events', 'run_id', 'runs')]
        if version >= 2:
            references += [('run_findings', 'run_id', 'runs'), ('run_findings', 'finding_id', 'findings'),
                           ('accepted_risks', 'finding_id', 'findings'), ('baselines', 'run_id', 'runs')]
        for table, column, target in references:
            if db.execute(f'SELECT 1 FROM {table} a LEFT JOIN {target} b ON a.{column} = b.id '
                          'WHERE b.id IS NULL').fetchone():
                raise ValueError('missing referenced row')
        if db.execute('SELECT 1 FROM findings WHERE end_line < start_line').fetchone():
            raise ValueError('invalid line range')
        for first_seen, priority in db.execute('SELECT r.recorded_at, f.priority FROM findings f '
                                               'JOIN runs r ON r.id = f.first_seen_run'):
            parsed(first_seen) + timedelta(days=DEADLINE_DAYS.get(priority, min(DEADLINE_DAYS.values())))
        if version >= 2 and db.execute('SELECT 1 FROM accepted_risks WHERE expires_at <= accepted_at').fetchone():
            raise ValueError('invalid expiry')
        if version >= 3 and db.execute('SELECT 1 FROM runs r WHERE recorded_schema >= 2 AND findings != '
                                       '(SELECT count(*) FROM run_findings WHERE run_id = r.id)').fetchone():
            raise ValueError('inconsistent finding count')
        if version >= 4 and db.execute('SELECT 1 FROM accepted_risks WHERE (revoked_at IS NULL) + (revoked_by IS NULL) '
                                       '+ (revoked_reason IS NULL) NOT IN (0, 3) OR revoked_at >= expires_at').fetchone():
            raise ValueError('invalid revocation')
    except (sqlite3.Error, ValueError, TypeError, OverflowError):
        raise sqlite3.DatabaseError('unreadable stored data') from None


def _record(db: sqlite3.Connection, run: Dict[str, Any]) -> Dict[str, Any]:
    """Insert the run, then open, update or reintroduce each finding it saw, then mark fixed what it no longer sees."""
    repository, scope, keyed = run['repository'], run['scope'], run['keyed']
    summary = {'run': None, 'new': 0, 'seen': len(keyed), 'fixed': 0, 'reintroduced': 0,
               'unidentified': run['unidentified']}
    latest = db.execute('SELECT run_key, recorded_schema, findings FROM runs WHERE repository = ? AND scope = ? '
                        'ORDER BY id DESC LIMIT 1',
                        (repository, scope)).fetchone()
    if latest and latest[0] == run['key'] and (latest[1] >= 2 or latest[2] != 0):
        return summary   # a replay of the latest run
    run_id = db.execute('INSERT INTO runs (repository, scope, complete, run_key, recorded_at, findings, unidentified, '
                        'recorded_schema) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', (repository, scope, int(run['complete']), run['key'],
                                                         run['stamp'], len(keyed), run['unidentified'], SCHEMA_VERSION)).lastrowid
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
            _saw(db, run_id, finding)
            summary['new'] += 1
            continue
        _saw(db, run_id, row[0])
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


def _saw(db, run, finding) -> None:
    db.execute('INSERT INTO run_findings (run_id, finding_id) VALUES (?, ?)', (run, finding))


def accept_risk(store: str, repository: str, finding: int, actor: str, reason: str, expires: datetime,
                now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record that `actor` accepts the risk of open finding `finding` of `repository`, for `reason`, until `expires`.

    The record is kept for the finding's identity and the scope of the run that saw it last: it suppresses the
    finding only in runs of that scope, and only before `expires` or its revocation. Returns the record. Raises
    StoreError, having written nothing, when the finding is not an open finding of `repository` or `expires` is not
    after now or is more than MAX_ACCEPT_DAYS after now.
    """
    accepted_at, expires_at = stamp(now or utc_now()), stamp(expires)
    if expires_at <= accepted_at:
        raise StoreError(f'the expiry {expires_at} is not after now ({accepted_at})')
    if parsed(expires_at) - parsed(accepted_at) > timedelta(days=MAX_ACCEPT_DAYS):
        raise StoreError(f'the expiry {expires_at} is more than {MAX_ACCEPT_DAYS} days after now ({accepted_at})')
    with _transaction(store, accepted_at) as db:
        row = db.execute("SELECT scope FROM findings WHERE id = ? AND repository = ? AND status = 'open'",
                         (finding, repository)).fetchone()
        if row is None:
            raise StoreError(f'finding {finding} is not an open finding of this repository')
        record = db.execute('INSERT INTO accepted_risks (finding_id, scope, actor, reason, accepted_at, expires_at) '
                            'VALUES (?, ?, ?, ?, ?, ?)', (finding, row[0], actor, reason, accepted_at,
                                                          expires_at)).lastrowid
    return {'record': record, 'finding': finding, 'scope': row[0], 'actor': actor, 'reason': reason,
            'accepted_at': accepted_at, 'expires_at': expires_at}


def revoke_risk(store: str, repository: str, finding: int, actor: str, reason: str,
                now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record that `actor` ends, for `reason`, every active accepted risk of stored finding `finding` (F-4.6).

    Each record ended is kept, unchanged except that it also records who revoked it, when and why, and decides
    nothing after. Returns the revocation with the ended records' ids. Raises StoreError, having written nothing,
    when the finding is not a finding of `repository` or has no active accepted risk.
    """
    revoked_at = stamp(now or utc_now())
    with _transaction(store, revoked_at) as db:
        if db.execute('SELECT 1 FROM findings WHERE id = ? AND repository = ?', (finding, repository)).fetchone() is None:
            raise StoreError(f'finding {finding} is not a finding of this repository')
        records = [row[0] for row in db.execute(f'SELECT id FROM accepted_risks WHERE finding_id = ? AND {ACTIVE_RISK} '
                                                'ORDER BY id', (finding, revoked_at))]
        if not records:
            raise StoreError(f'finding {finding} has no active accepted risk')
        db.execute(f'UPDATE accepted_risks SET revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE finding_id = ? '
                   f'AND {ACTIVE_RISK}', (revoked_at, actor, reason, finding, revoked_at))
    return {'finding': finding, 'records': records, 'actor': actor, 'reason': reason, 'revoked_at': revoked_at}


def adopt_baseline(store: str, repository: str, run: int, scope: str, actor: str,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """Adopt recorded run `run` of `repository` as the baseline of `scope`, recording `actor` and the time.

    Only a complete run of `scope` whose findings the store kept (runs recorded at schema version 2 or later)
    can be adopted. It changes no stored finding. Returns the adoption. Raises StoreError, having written nothing,
    otherwise.
    """
    adopted_at = stamp(now or utc_now())
    with _transaction(store, adopted_at) as db:
        findings = _adoptable(db, repository, run, scope)
        db.execute('INSERT INTO baselines (repository, scope, run_id, actor, adopted_at) VALUES (?, ?, ?, ?, ?)',
                   (repository, scope, run, actor, adopted_at))
    return {'run': run, 'findings': findings, 'actor': actor, 'adopted_at': adopted_at}


def _adoptable(db, repository: str, run: int, scope: str) -> int:
    """The number of findings of recorded run `run` of `repository`. Raises StoreError, saying why, when the run
    can't be the baseline of `scope`."""
    row = db.execute('SELECT scope, complete, findings, recorded_schema FROM runs WHERE id = ? AND repository = ?',
                     (run, repository)).fetchone()
    if row is None:
        raise StoreError(f'run {run} is not a run of this repository')
    if not row[1]:
        raise StoreError(f'run {run} is not a complete run: only a full scan can be a baseline')
    if row[0] != scope:
        raise StoreError(f'run {run} has another scope (other rules or severity floor) than this scan')
    if row[3] < 2 or db.execute('SELECT count(*) FROM run_findings WHERE run_id = ?', (run,)).fetchone()[0] != row[2]:
        raise StoreError(f'run {run} was recorded before the store kept each run\'s findings; '
                         'record a new full scan and adopt it')
    return row[2]


def decisions(store: str, repository: str, scope: str, complete: bool, findings: List[Dict[str, Any]],
              now: Optional[datetime] = None) -> Tuple[Optional[int], List[Tuple[Dict[str, Any], Dict[str, Any]]]]:
    """What the store decided about a recorded run's findings: the baseline run, and each decided finding.

    The baseline (the latest adopted run of `scope`) applies only to a complete run, and only when adopt_baseline()
    would still accept its run; otherwise there is none. Returns the baseline run
    (or None) and (finding, decision) pairs, where the decision holds `accepted_risk` (the active record with
    the latest expiry) and/or `baseline_run` (when the baseline run saw the finding). Expired and revoked records
    decide nothing. An accepted risk decides a finding only when every finding of the run with the same path, tool,
    rule id and fingerprint has one: occurrences are numbered in line order, so an added copy of an accepted
    finding could otherwise take its number. Raises StoreError when the store can't be used.
    """
    when = stamp(now or utc_now())
    with _transaction(store, when) as db:
        return _decide(db, repository, scope, complete, findings, when)


def _decide(db, repository, scope, complete, findings, when):
    keyed, risks, decided = identify(findings)[0], {}, []
    baseline = db.execute('SELECT run_id FROM baselines WHERE repository = ? AND scope = ? ORDER BY id DESC '
                          'LIMIT 1', (repository, scope)).fetchone() if complete else None
    if baseline:
        try:
            _adoptable(db, repository, baseline[0], scope)
        except StoreError:
            baseline = None   # a stored baseline row decides only for a run adopt_baseline() would accept
    for key, f in keyed:
        row = db.execute('SELECT id FROM findings WHERE repository = ? AND path = ? AND tool = ? AND rule_id = ? '
                         'AND fingerprint = ? AND occurrence = ?', (repository, *key)).fetchone()
        risk = row and db.execute(
            'SELECT actor, reason, accepted_at, expires_at FROM accepted_risks WHERE finding_id = ? AND scope = ? '
            f'AND {ACTIVE_RISK} ORDER BY expires_at DESC, id DESC LIMIT 1', (row[0], scope, when)).fetchone()
        risks[key] = dict(zip(('actor', 'reason', 'accepted_at', 'expires_at'), risk)) if risk else None
        in_baseline = row and baseline and db.execute(
            'SELECT 1 FROM run_findings WHERE run_id = ? AND finding_id = ?', (baseline[0], row[0])).fetchone()
        decided.append((key, f, {'baseline_run': baseline[0]} if in_baseline else {}))
    unaccepted = {key[:4] for key, risk in risks.items() if risk is None}
    for key, _, decision in decided:
        if key[:4] not in unaccepted:
            decision['accepted_risk'] = risks[key]
    return (baseline[0] if baseline else None), [(f, decision) for _, f, decision in decided if decision]


def open_findings(store: str, repository: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Each open finding of `repository` with its age, due time and overdue status, at `now` (F-4.5).

    A finding is due DEADLINE_DAYS of its priority after the time of the run that first saw it, and overdue once
    that time has passed, unless an accepted risk of its scope is active. Age is in whole days.
    """
    moment = now or utc_now()
    when = stamp(moment)
    with _transaction(store, when) as db:
        rows = db.execute(
            'SELECT f.id, f.path, f.tool, f.rule_id, f.occurrence, f.priority, f.severity, f.start_line, '
            'r.recorded_at, (SELECT a.expires_at FROM accepted_risks a WHERE a.finding_id = f.id AND a.scope = f.scope '
            f'AND a.{ACTIVE_RISK} ORDER BY a.expires_at DESC LIMIT 1) FROM findings f JOIN runs r '
            "ON r.id = f.first_seen_run WHERE f.repository = ? AND f.status = 'open' ORDER BY f.id",
            (when, repository)).fetchall()
    listed = []
    for (finding, path, tool, rule_id, occurrence, priority, severity, line, first_seen, accepted_until) in rows:
        due = parsed(first_seen) + timedelta(days=DEADLINE_DAYS.get(priority, min(DEADLINE_DAYS.values())))
        listed.append({'id': finding, 'path': path, 'tool': tool, 'rule_id': rule_id, 'occurrence': occurrence,
                       'priority': priority, 'severity': severity, 'start_line': line, 'first_seen_at': first_seen,
                       'age_days': (moment - parsed(first_seen)).days, 'due_at': stamp(due),
                       'overdue': moment > due and accepted_until is None, 'accepted_risk_until': accepted_until})
    return listed
