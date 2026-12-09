# Finding store

`--store FILE --repository NAME` records each command-line run, and the lifecycle of each finding it
reports, in the SQLite file `FILE`. A finding is first seen, then fixed when a complete run no longer
sees it, then reintroduced if a later run sees it again. A team can also
[accept a finding's risk for at most 365 days](#accepted-risk), [revoke it early](#revoke-an-accepted-risk),
[adopt a run as the baseline](#baseline) of full scans, and
[list each open finding's age and due time](#age-and-due-time). The store follows
[decision 0004](decisions/0004-finding-datastore.md): SQLite on the one host, with its stable finding
identity. It uses Python's built-in `sqlite3` module and adds no dependency.

The store is off by default. Without `--store`, nothing is read or written, and the report, `--json`,
the output files and the exit status are as before. The GitHub Action and the GitHub App do not use it.

## Switch it on

```bash
scan_repo.py . --store findings.db --repository acme/web
```

- `--store` and `--repository` are used together. Either alone, an empty file name, or a name that is
  blank or has a control character, is a usage error (exit status 2).
- `DIRECTORY` must be the top folder of a git work tree, where its `.git` is. Stored paths are relative
  to the repository root, so a scan of a subfolder, or of a folder outside a work tree, exits with
  status 2.
- `NAME` keeps repositories apart: the same path under two names is never the same finding. Scan one
  repository under one name.
- A new store file is created with mode 600 only when `FILE` does not exist. An existing file must
  already be a sast-triage store; even a zero-length or one-byte file is refused unchanged.
- One line on standard error says what the run changed, for example
  `store: run 3 recorded, 1 findings: 0 first seen, 0 reintroduced, 1 fixed.` With no accepted risk and
  no baseline, the report on standard output, the `--json` document, the `--markdown` and `--sarif`
  files and the exit status are the same as without `--store`.

## What makes a finding

Two findings are the same finding when their repository, `path`, `tool`, `rule_id`, `fingerprint` and
occurrence are equal, as decision 0004 defines them:

- `tool` is the imported report's tool name. sast-triage's own scan has none, which the store writes as
  an empty string.
- The occurrence numbers the findings of one file that share `tool`, `rule_id` and `fingerprint`, in
  line order, from 1.
- A finding whose lines only moved keeps its identity. The store keeps the latest run's severity,
  priority, CWE and lines for it.
- A finding without a fingerprint has no stable identity, so it is not stored. The run counts it as
  `unidentified`, and the stored findings in its file keep their state.

## Runs and scopes

Each run has a scope, and only a complete run can mark a finding fixed:

| Run | Scope | Complete |
|---|---|---|
| Full scan (no `--base`) | `scan`, the service-owned rules' digest and the severity floor | Yes |
| `--base REF` | The same as a full scan | No: it reads only the changed files |
| `--import-sarif` | `imported reports` | No: sast-triage can't tell whether a report covered the whole repository |

A scan that stops with exit status 2, such as on a scanner error or a timeout, issues no result and
records nothing. A `--markdown` or `--sarif` file that is the store, also through a link, a hard link or
another spelling of its path, is refused before the run starts: exit status 2, and the store is unchanged.
So is a `--store` that is a symbolic link, is reached through one in `DIRECTORY`, has a symbolic link as its
SQLite journal or has another name in `DIRECTORY` (see [Command line](command-line.md#exit-codes)).

The store does not get the reports' guarantee that a file is written only into the folder that was
checked. SQLite opens the store by its path, and creates its journal beside it by path at each write;
Python's `sqlite3` can't open a database through an open folder. Instead, just before SQLite opens the
store, the run checks again, through the folder it opened before any work, that the store's folder path
still leads to that folder without a link and that the store is still the file checked (or a new file).
If not, it stops with exit status 2 and one line, such as
`error: --store FILE is in a folder that changed during the run, no result issued.`, and SQLite never opens
it. A change made after that check, while SQLite opens or writes the store, is not caught: making one needs
another program with write access to the store's folder during the run.

## Lifecycle

- **First seen.** A run reports a finding the store does not have: it is stored as `open`, with that
  run as its first-seen run.
- **Seen again.** A later run reports it: its last-seen run and latest values change, and its first-seen
  run never does. No finding is stored twice.
- **Fixed.** A complete run does not report an open finding that a run of the same scope saw last: it
  becomes `fixed`. A run under other rules or another severity floor is another scope, so a rule
  change never marks a finding fixed. A finding in a file or folder the run left out (`Skipped:` in the
  report) keeps its state.
- **Reintroduced.** Any run that reports a `fixed` finding makes it `open` again.
- **Replay.** A run with the same findings and values as the latest run of its scope records nothing, so
  replaying a run changes nothing.
- No run removes a finding.

The `finding_events` table keeps each finding's history: one `first_seen`, `fixed` or `reintroduced`
row per run that changed it.

## Decisions without a scan

`--accept-risk`, `--revoke-risk`, `--adopt-baseline` and `--list-findings` each need `--store` and
`--repository`, and `DIRECTORY` at the top of the git work tree, which they do not scan. They take no scan option (`--base`,
`--markdown`, `--sarif`, `--github-annotations`, `--import-sarif`, `--base-sarif`; `--json` only with
`--list-findings`), use an existing store only, and exit 0 when done or 2 with nothing written. Every
time the store writes or compares is UTC, from one clock (`utc_now()` in `analyzers/finding_store.py`).

### Accepted risk

```bash
scan_repo.py . --store findings.db --repository acme/web \
  --accept-risk 12 --until 2027-03-01 --reason "Admin-only endpoint; fix planned in Q1" --actor alice
```

- `--accept-risk FINDING` names a stored open finding of the repository by its number (`#12` in
  `--list-findings`). `--until`, `--reason` and `--actor` are required: there is no record without an
  expiry.
- The record keeps who accepted it (`--actor`, at most 100 characters), why (`--reason`, at most 500
  characters), when, and its expiry: the start of the `--until` day, 00:00 UTC. The date is written as
  `YYYY-MM-DD` and must be after now and at most 365 days after now: with the clock at
  `2026-12-02T00:00:00Z`, `--until 2027-12-02` is recorded and `--until 2027-12-03` exits with status 2
  and writes nothing. The limit is `MAX_ACCEPT_DAYS` in `analyzers/finding_store.py`. A record written
  before this limit keeps its expiry; revoke it to end it.
- While the record is active, a run of the same scope reports the finding as pre-existing, with
  `accepted_risk` (`actor`, `reason`, `accepted_at`, `expires_at`) in `--json` and
  `(accepted risk until ...)` on its report line, so it no longer fails the gate. It is still listed
  in every output, keeps its priority, and its annotation is a notice. A line on standard error says
  how many findings were counted as pre-existing.
- At its expiry and after, the record suppresses nothing: the run's output and exit status are what
  they are without it. The record is kept for audit.
- A record applies only to the stored finding it names, in the scope of the run that saw it last: it
  never applies to another repository, another tool's finding of the same rule and lines, or a run
  under other rules or another severity floor. A `--base` scan has the same scope as a full scan, so a
  record applies to both.
- A record decides nothing while the run has another finding in the same file with the same tool, rule
  and covered text (a copy of the accepted lines) and no active record of its own: an added copy is
  never suppressed by the record of the original.
- A `nosemgrep` comment in the scanned code creates no record: the scan ignores such comments, so the
  finding is reported and gates as before.
- A finding with more than one active record uses the one that expires last. A record can't be
  changed or removed; a new record can extend it, and `--revoke-risk` ends it.

### Revoke an accepted risk

```bash
scan_repo.py . --store findings.db --repository acme/web \
  --revoke-risk 12 --reason "The endpoint is public now" --actor dave
```

- `--revoke-risk FINDING --reason TEXT --actor NAME` ends every active accepted risk of stored finding
  `FINDING`, in every scope, and prints `store: record 3 revoked: the risk of finding 12 is no longer
  accepted.` `--reason` and `--actor` follow the rules of `--accept-risk`.
- Each revoked record is kept for audit, unchanged except that it also records who revoked it
  (`revoked_by`), when (`revoked_at`, from the same clock) and why (`revoked_reason`).
- The next run of the same scope treats the finding exactly as if it never had an accepted risk: the
  same output and exit status, no `accepted_risk`, and no accepted-risk date in `--list-findings`. A
  revoked new P1 fails the gate again. A finding the adopted baseline saw stays pre-existing, with
  `baseline_run`.
- A finding that is not a stored finding of the repository, or has no active accepted risk (never
  accepted, expired or already revoked), is refused with exit status 2 and the store unchanged.
- A later `--accept-risk` records a new record, which is active until it expires or is revoked.

### Baseline

```bash
scan_repo.py . --store findings.db --repository acme/web --adopt-baseline 4 --actor bob
```

- `--adopt-baseline RUN` adopts recorded run `RUN` as the baseline of later full scans of the
  repository with the same scope, recording who (`--actor`) and when. It changes no stored finding.
- Only a complete run (a full scan) of the scope of this scan, the current rules and severity floor,
  can be adopted. A `--base` scan, an imported report, a run under other rules or another severity
  floor, or another repository's run is refused. So is a run recorded before schema version 2, which
  did not keep the list of its findings, even when it had zero findings. The refusal says
  `run RUN was recorded before the store kept each run's findings; record a new full scan and adopt it`.
  Schema version 3 records each new run's format explicitly. An empty run in an existing version-2
  draft store has no proof of its format and is also refused; a fresh full scan records a new run
  instead of replaying that ambiguous empty run. No timestamp comparison guesses its format.
- After adopting a complete run, a full scan reports a finding the baseline run saw as pre-existing,
  with `baseline_run` in `--json` and `(in the baseline, run 4)` on its report line, so only an
  additional finding is new. The report says
  `Full scan: a finding is new unless the baseline adopted from run 4 has it.`, and the Markdown
  legend says `New: not in the baseline adopted from run 4.`
- The latest adoption is the baseline. A `--base` scan and an imported report label findings as before.
- A full scan checks the baseline's run again, as `--adopt-baseline` does. A stored baseline whose run
  could not be adopted (not complete, another scope or repository, or recorded before the store kept each
  run's findings) decides nothing: the scan labels findings, and exits, as it would with no baseline.
- Keep one baseline per branch by storing each branch under its own `--repository` name or store file.

### Age and due time

```bash
scan_repo.py . --store findings.db --repository acme/web --list-findings [--json]
```

lists each open finding with its number, priority, path, line and rule, its age in whole days since the
run that first saw it, its due time and whether it is overdue. A finding is due this many days after it
was first seen:

| Priority | Days |
|---|---|
| P1 | 7 |
| P2 | 30 |
| P3 | 90 |

The table is `DEADLINE_DAYS` in `analyzers/finding_store.py`, and a test checks that both agree. A
finding with no priority gets the shortest deadline; an unknown priority string makes the store
unusable. A finding is overdue once its due time has
passed: at the due time exactly it is not yet overdue. A finding with an active accepted risk is not
overdue. A reintroduced finding keeps its first-seen time, so its age counts from then. For example:

```text
store: 1 open findings of acme/web.
  #1 [P1] app.py:1  py-dangerous-eval  age 8 days, due 2026-12-08T00:00:00Z, OVERDUE
```

With `--json`, each finding has `id`, `path`, `tool`, `rule_id`, `occurrence`, `priority`, `severity`,
`start_line`, `first_seen_at`, `age_days`, `due_at`, `overdue` and `accepted_risk_until`.

## Failures

Each of these exits with status 2 and
`error: cannot record the run in the store FILE, no result issued.` (for `--accept-risk`, `--revoke-risk`,
`--adopt-baseline` and `--list-findings`: `error: the store FILE is unchanged:`), followed by the reason on the
same line, with no traceback. The store's bytes are unchanged, no run is recorded, and no report,
`--markdown` file or `--sarif` file is written:

- any existing file that is not a sast-triage store, including zero-length, one-byte, two-byte and
  random-byte files, or a foreign SQLite database (even one with no tables);
- a store that is truncated or corrupt (`PRAGMA quick_check`);
- a store with an unknown schema version, including a negative version or a newer version than this
  sast-triage supports;
- unreadable stored data: missing columns or referenced rows, missing required values, wrong types,
  noncanonical or impossible UTC timestamps, dates whose due time would overflow, unknown status,
  priority or severity strings, invalid numeric ranges, reversed line ranges, invalid expiry order, or a
  revocation without all of who, when and why, or at or after its record's expiry.
  All commands validate stored data before any migration or write and use the same
  `cannot use this store: unreadable stored data` reason. Optional NULL metadata remains supported;
- a store another process is writing for more than 5 seconds (locked);
- a store that can't be created or opened, such as one in a missing folder or a folder's name. No new
  file is left behind. `--accept-risk`, `--revoke-risk`, `--adopt-baseline` and `--list-findings` never
  create a store.

`--accept-risk`, `--revoke-risk` and `--adopt-baseline` also exit with status 2 and write nothing when
the finding is not an open finding of the repository (for `--revoke-risk`: not a finding of the
repository, or one with no active accepted risk), the expiry is not after now or is more than 365 days
after now, or the run can't be a baseline.
A date that is not a real `YYYY-MM-DD` date, a finding or run number that is not a plain number, and
an `--actor` or `--reason` that is blank, too long, or has a control, format or line-ending character
(such as a terminal escape) are usage errors, with exit status 2. Printed paths and names replace
control characters with `?`.

Every change a run makes is one transaction. The run is recorded before the output files are written:
if an output file then can't be written, the command exits with status 2 and the run stays recorded,
because the scan itself was complete.

Paths and rule IDs are stored in full, however long.

## Schema

The schema version is SQLite's `PRAGMA user_version`, now 4. Each forward migration runs in order from
the store's version, in the same transaction as the run or decision, and is recorded in
`schema_migrations` with the time it was applied. Stores of versions 1 to 3 migrate forward on first
use, preserving their history; a command that is refused writes nothing, not even the migration. Version 3 adds `runs.recorded_schema`: old runs default to 1, and
existing version-2 runs with stored finding membership are marked 2. New runs record their schema
version directly. Empty old runs remain unproven, including when migration and recording share a
timestamp or the clock moves backwards. Version 4 adds `revoked_at`, `revoked_by` and `revoked_reason`
to `accepted_risks`; records accepted before are not revoked.

| Table | Holds |
|---|---|
| `schema_migrations` | `version`, `applied_at` |
| `runs` | `id`, `repository`, `scope`, `complete`, `run_key` (a digest of what the run saw), `recorded_at`, `findings`, `unidentified`, `recorded_schema` (version 3) |
| `findings` | `id`, the identity (`repository`, `path`, `tool`, `rule_id`, `fingerprint`, `occurrence`, unique together), `status` (`open` or `fixed`), `scope` of the run that saw it last, `first_seen_run`, `last_seen_run`, and the latest `severity`, `priority`, `cwe`, `start_line`, `end_line` |
| `finding_events` | `finding_id`, `run_id`, `event` (`first_seen`, `fixed` or `reintroduced`) |
| `run_findings` | `run_id`, `finding_id`: each finding a run saw (version 2) |
| `accepted_risks` | `id`, `finding_id`, `scope`, `actor`, `reason`, `accepted_at`, `expires_at` (after `accepted_at`) (version 2); `revoked_at` (before `expires_at`), `revoked_by`, `revoked_reason`, all empty or all set (version 4) |
| `baselines` | `id`, `repository`, `scope`, `run_id`, `actor`, `adopted_at` (version 2) |
