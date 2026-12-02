# Decision 0004: the finding datastore and stable finding identity

- Status: decided
- Date: 2026-12-01
- Decided by: Robin (owner), approval A-439 (5)
- Roadmap item: F-3.5, "Decide the finding datastore path before Phase 2" ([ROADMAP.md](../../ROADMAP.md), Step 3)

This record names the datastore that Step 4 (persistence and finding lifecycle) builds on, and defines what makes two findings the same finding over time, from what the code computes today. It records a decision. It changes no code, dependency, scan result or exit status, and it authorizes no action: see "Not decided here / not authorized" below.

## Decision

Robin's decision, quoted: "sast-triage F-3.5 datastore: SQLite on the one host now, Postgres later (F-7.1)".

- **Now:** SQLite, on the one host of [decision 0001](0001-hosting-and-trust.md). Findings and runs (Step 4) are stored in SQLite, as durable mode's job queue already is (`job_store.py`, which uses Python's built-in `sqlite3` module).
- **Later:** Postgres, through F-7.1, "Specify the Postgres schema and migration contract" ([ROADMAP.md](../../ROADMAP.md), Step 7). Its acceptance is that "every table, key and constraint maps from SQLite to Postgres with rollback examples", so every SQLite table and key that Step 4 adds must have a Postgres equivalent.
- **Finding identity:** defined below. It is the same in SQLite and in Postgres.

## Context

- [ROADMAP.md](../../ROADMAP.md), "Where it stands today", the "Scale" row: today is "Single-host SQLite, one worker per queue"; the enterprise bar is "HA datastore, horizontal workers".
- Step 4's goal is to "Store findings and runs to track security posture over time", and F-4.1's acceptance is "Replaying a completed run duplicates no finding and keeps first-seen". That needs one agreed answer to "is this the same finding as before?".
- Today nothing stores findings. The only datastore is durable mode's SQLite queue in `job_store.py`, whose `jobs` table holds job identifiers, payloads and states, not findings ([ARCHITECTURE.md](../../ARCHITECTURE.md), "Components").
- Decision 0001 runs durable mode on one dedicated Linux VM, and its "Option not chosen" notes that a multi-tenant service needs "a datastore beyond single-host SQLite (Step 7)".

## Options considered

**SQLite on the one host now, Postgres later (chosen).** SQLite is in Python's standard library, so it adds no dependency, and the project already runs it in `job_store.py`. It fits one host and one worker, which is what decision 0001 sets. Moving to Postgres waits for F-7.1, which must map every table, key and constraint with rollback examples.

**Postgres now.** Not chosen: it adds a database server and a client dependency on a host that runs one worker, before Step 7 needs more than one, and every dependency is an owner decision.

**No datastore: keep findings only in each run's output (`--json`, `--sarif`, the Check Run).** Not chosen: Step 4's "Done when" line needs a finding's first-seen, fixed and reintroduced state to persist "across runs", which output files alone do not keep.

## Stable finding identity

Two findings are the same finding when they are in the same repository and these five fields are equal. The first four are fields the code already computes, and the functions are named for each statement; the store adds the occurrence.

| Field | Where it comes from |
|---|---|
| `path` | The forward-slash path relative to the repository root. Semgrep scan: `analyzers/semgrep_runner.py`, the findings it yields from Semgrep's `path`. Imported report: `analyzers/sarif_import.py`, `_location()` and `_relative_path()`. |
| `tool` | Imported report: the run's `tool.driver.name`, set in `analyzers/sarif_import.py`, `_read_run()`. sast-triage's own Semgrep scan sets no `tool`, so it is `None` (`analyzers/triage.py`, `baseline_counts()` and `triage()` read it with `f.get("tool")`). |
| `rule_id` | Semgrep scan: Semgrep's `check_id` (`analyzers/semgrep_runner.py`). Imported report: the result's `ruleId`, or `rule.id` when `ruleId` is absent; the two may not differ (`analyzers/sarif_import.py`, `_read_result()`). |
| `fingerprint` | sast-triage's own fingerprint, from `analyzers/semgrep_runner.py`, `add_fingerprints()`: the first 16 hex characters of the SHA-256 of the lines the finding covers (`start_line` to `end_line`), with all runs of whitespace collapsed to one space. |
| occurrence | When one file has more than one finding with the same `tool`, `rule_id` and `fingerprint`, each is a separate finding, numbered in line order. The code computes no such number: the store adds it. Labelling tells such repeats apart by line instead, as the next paragraph says. |

Labelling a pull request uses a stricter key that includes the line. In `analyzers/triage.py`, `baseline_counts()` counts each base finding under (`tool`, `rule_id`, `fingerprint`, `start_line`), per path, and `triage()` looks a head finding up under (`tool`, `rule_id`, `fingerprint`, the base line that `ChangedLines.base_line()` maps its `start_line` to). The stored identity keeps `path`, `tool`, `rule_id` and `fingerprint` and drops the line, for the reason under "A moved line".

The repository is not a field the triage code computes: every path is relative to one checkout. The store adds it, so that the same path in two repositories is never the same finding.

### A moved line

A finding whose lines moved, with their text unchanged apart from whitespace, keeps its identity. `add_fingerprints()` hashes the covered text only, not the line numbers, and its docstring says so: "The fingerprint ignores line numbers and whitespace, so the same finding is recognised in another version of the file even after it has moved."

Labelling a pull request is stricter than identity. In `analyzers/triage.py`, `triage()`, a finding on unchanged lines is pre-existing only if the base has the same `tool`, `rule_id` and `fingerprint` on the line the diff says it came from (`ChangedLines.base_line()`). So a finding with the same fingerprint on another line is labelled new, even though it has the identity of the base finding. For example, with the finding on base line 7 only, and the same finding on head lines 2 and 7, both unchanged, `triage()` labels line 2 new ("not in the base version") and line 7 pre-existing. This record does not change that rule.

A finding whose covered text changed, apart from whitespace, gets a new `fingerprint`, so it is a new identity. A finding on changed lines is labelled new in `triage()` whatever the base holds.

### A changed message

The message, title, severity, CWE, OWASP category, fix, confidence and likelihood are not part of identity. A rule whose message or severity changes between runs still reports the same finding. The stored record keeps the latest values of these fields; that is a Step 4 choice, not one made here.

### A renamed file

`path` is part of identity, so a renamed file's findings have new identities. Labelling is different. In `analyzers/triage.py`, `label()` maps each changed file to its path in the base (`previous`), calls its `scan_base` argument for the findings of those base paths, calls `baseline_counts()` without `head_path`, so the counts stay keyed by base path, and then copies each base path's counts onto the head paths that came from it. So a renamed file's finding on an unchanged line stays pre-existing when its base line has the same `tool`, `rule_id` and `fingerprint`: with `old.py` renamed to `app.py`, a finding on line 7 of both is labelled pre-existing. Carrying a stored finding across a rename is not decided here.

### A finding without a fingerprint

`add_fingerprints()` leaves `fingerprint` as `None` when the file cannot be read or ends before the finding's last line, and in `triage()` a finding without a fingerprint never matches a base finding. Such a finding has no stable identity: it is never merged with a stored finding. How Step 4 records it, without letting it hide a finding or duplicate one, is not decided here.

### Imported SARIF findings

An imported finding has the same five fields, so it maps onto the same identity:

- `path`, `rule_id` and `tool` come from the report, as in the table above.
- `fingerprint` is never the report's. `analyzers/sarif_import.py`, `load_sarif()` returns the result's `partialFingerprints` value as `fingerprint` (with several, the one under the first key in sorted order, from `_fingerprint()`), but the command line's import path in `scan_repo.py` replaces it with `add_fingerprints()` of the checkout before labelling, and `imported_base()` does the same for the base report from the merge base. So `partialFingerprints` never decides identity, as it never decides a label (F-3.3).
- `tool` is part of identity, so a finding sast-triage's own Semgrep scan reports (`tool` `None`) and the same finding in an imported Semgrep report (`tool` such as `Semgrep OSS`) are two findings, and so are the same rule and lines reported by two tools. Merging them is not decided here.
- sast-triage's own `--sarif` output writes its fingerprint under `partialFingerprints` (`scan_repo.py`, `sarif_document()`), with `tool.driver.name` `sast-triage`. Imported back, it keeps the same rule and lines, gets the fingerprint from `add_fingerprints()` again and has `tool` `sast-triage`.

## Consequences

- Step 4 (F-4.1 to F-4.5) stores runs and findings in SQLite on the one host, and keys each finding on repository, `path`, `tool`, `rule_id`, `fingerprint` and occurrence.
- F-7.1 must map those tables and keys to Postgres with rollback examples. A Postgres schema that changes the identity fields is a new decision.
- Changing `add_fingerprints()` (what it hashes, how it treats whitespace, the 16-character length) changes every finding's identity, so it needs a migration of stored findings and its own decision.
- One labelling path stays: the command line, imported reports and the GitHub App all label through `analyzers/triage.py`, `label()`, so they share this identity.
- `analyzers/triage.py`, `most_severe_per_flaw()` keeps one finding with a CWE per path, line, CWE and label. A finding it drops is never reported, so it has no stored record.

## What would change it

- A second worker or a second host (Step 7, F-7.2 and F-7.5), which SQLite on one host does not serve: the move to Postgres through F-7.1.
- More than one organization or repository per deployment (decision 0001 sets one), which needs F-7.1 first.
- A change to how the code fingerprints or labels findings, which changes identity as listed under "Consequences".
- A new owner decision.

## Not decided here / not authorized

Each of these needs a separate owner decision or approval. This record gives none of them.

- **Building Step 4 or F-7.1:** each keeps its "Needs owner" mark in ROADMAP.md.
Building Step 4 F-4.1 to F-4.5 was approved on 2026-12-02 (owner decision recorded privately).
- **A schema:** tables, columns, migrations and retention.
- **A Postgres dependency or server**, and when to move.
- **Findings without a fingerprint, renamed files, and the same flaw from two tools:** how the store treats them.
- **Code and dependencies:** any change to code, a dependency or a pinned version, to the gate, to P1, P2 and P3, or to exit statuses 0, 1 and 2.

## Existing statements that differ

The decision was compared with [README.md](../../README.md), [ARCHITECTURE.md](../../ARCHITECTURE.md), [ROADMAP.md](../../ROADMAP.md), `docs/triage.md` and `docs/command-line.md` as they stood on 2026-12-02. This record changes none of them, apart from the F-3.5 row of ROADMAP.md. Nothing that was checked disagrees: ARCHITECTURE.md and decision 0001 describe single-host SQLite, ROADMAP.md puts the HA datastore in Step 7, and `docs/triage.md` and `docs/command-line.md` already say that `partialFingerprints` values never decide a label.
