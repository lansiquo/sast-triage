# Finding store

`--store FILE --repository NAME` records each command-line run, and the lifecycle of each finding it
reports, in the SQLite file `FILE`. A finding is first seen, then fixed when a complete run no longer
sees it, then reintroduced if a later run sees it again. The store follows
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
  `store: run 3 recorded, 1 findings: 0 first seen, 0 reintroduced, 1 fixed.` The report on standard
  output and the `--json` document are the same as without `--store`.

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
records nothing.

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

## Failures

Each of these exits with status 2 and
`error: cannot record the run in the store FILE, no result issued.`, followed by the reason on the
same line, with no traceback. The store's bytes are unchanged, no run is recorded, and no report,
`--markdown` file or `--sarif` file is written:

- any existing file that is not a sast-triage store, including zero-length, one-byte, two-byte and
  random-byte files, or a foreign SQLite database (even one with no tables);
- a store that is truncated or corrupt (`PRAGMA quick_check`);
- a store from a newer schema version than this sast-triage supports;
- a store another process is writing for more than 5 seconds (locked);
- a store that can't be created or opened, such as one in a missing folder or a folder's name. No new
  file is left behind.

Every change a run makes is one transaction. The run is recorded before the output files are written:
if an output file then can't be written, the command exits with status 2 and the run stays recorded,
because the scan itself was complete.

Paths and rule IDs are stored in full, however long.

## Schema

The schema version is SQLite's `PRAGMA user_version`, now 1. Each forward migration runs in order from
the store's version, in the same transaction as the run, and is recorded in `schema_migrations` with
the time it was applied.

| Table | Holds |
|---|---|
| `schema_migrations` | `version`, `applied_at` |
| `runs` | `id`, `repository`, `scope`, `complete`, `run_key` (a digest of what the run saw), `recorded_at`, `findings`, `unidentified` |
| `findings` | `id`, the identity (`repository`, `path`, `tool`, `rule_id`, `fingerprint`, `occurrence`, unique together), `status` (`open` or `fixed`), `scope` of the run that saw it last, `first_seen_run`, `last_seen_run`, and the latest `severity`, `priority`, `cwe`, `start_line`, `end_line` |
| `finding_events` | `finding_id`, `run_id`, `event` (`first_seen`, `fixed` or `reintroduced`) |
