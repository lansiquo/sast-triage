# sast-triage: roadmap to an enterprise-grade SAST platform

Owner: Robin. Adopted 2026-11-11.

Owner-approved order of work for sast-triage. Items are built one at a time, lowest step first.
Status changes only through merged pull requests.

sast-triage is a diff-aware SAST gate for Python, JavaScript and TypeScript (CLI, GitHub Action, GitHub App; v2.6.5). This roadmap takes it to a multi-tool, multi-tenant platform: five quick wins (Step 1), then Robin's Phases 0–6 (Steps 2–8). Steps 9 and 10 add research-backed work: findings a developer can act on, then two later experiments. Each item is one week-sized PR.

Merging approves order and acceptance, never a `Needs owner` decision or any dependency, deployment, workflow, hosting, release or trust-boundary change. "Done when" gates need real evidence, and the next step waits for them. Steps 2–10 have one row per item; full Why, Out of scope and Touches arrive by roadmap PR before a step becomes current.

## Where it stands today

- One engine, three surfaces; findings are new or pre-existing against the base, ranked P1–P3; only a new P1 fails the gate.
- Fail closed everywhere; 41 service-owned rules (8 taint-mode); 204 tests on Python 3.11–3.14.
- SARIF import (Step 3, `--import-sarif`) is on the default branch only: release v2.6.5 does not contain `analyzers/sarif_import.py`, and CHANGELOG.md lists the import under "Unreleased".

| Dimension | Today | Enterprise bar |
|---|---|---|
| Deployment | Durable mode never run live | Running service, recovery proven on a real host |
| Scanner coverage | Semgrep; Python/JS/TS | Many scanners and languages via a common format |
| Persistence | Check Run and job summary per PR | Findings stored and tracked over time |
| Finding lifecycle | None | First-seen/fixed/reintroduced, audited suppression, SLA |
| Tenancy and policy | One repo and installation; gate fixed at new P1 | Many tenants, per-team policy-as-code |
| Access control | None (no UI or API) | SSO and RBAC |
| Surfaces | CLI, Action summary, GitHub Checks | API, dashboard, SCM and ticketing integrations |
| Distribution | Clone and run | Signed, versioned package, image and SBOM |
| Observability | No alerts | Metrics, traces, alerting, audit log |
| Scale | Single-host SQLite, one worker per queue | HA datastore, horizontal workers |

## Where to start

First, in weeks, not months: Step 2, the biggest credibility jump; Step 3, the defining architectural move; then Step 4, which every later enterprise feature needs. Steps 2–4 stand on their own; Steps 5–8 are a multi-quarter build.

F-5.6 and then F-5.7 are built next, before Step 9 and before any new feature: they add property and fuzz tests for the parsers of untrusted input that each item lists, and change no behavior. Their IDs are in Step 5 because it is the lowest step with planned items.

Step 9 is the one exception to step-number order among features: it is built after F-5.6 and F-5.7 and before the rest of Step 5 (F-5.1–F-5.5), because clearer findings, preserved evidence and readable scan completion help a developer on one repository without a hosted service. Its number is higher only because item IDs are never renumbered. F-5.1–F-5.5 and Steps 6–8 follow Step 9. Step 10 is last: two separate experiments, each started only after Step 8. The whole order: F-5.6, F-5.7, Step 9, F-5.1–F-5.5, Steps 6–8, Step 10.

### The next 20, in build order

These 20 items are ranked by what gives a first useful result soonest: an installable release, findings a developer can read, preserved scanner evidence, then governance and operations. F-5.6 and F-5.7 keep their place ahead of all of them. After those two, the first built are ranks 4, 9, 10, 12 and 17, in that order, then the rest by rank. Steps 11 and 12 are new, so their IDs follow the existing ones; nothing is renumbered. An item marked `Needs owner` is not built until Robin decides it. Existing items keep their rows as they are; a rank marked "row unchanged" has no new text yet.

| Rank | Item | Owner | Where |
|---:|---|---|---|
| 1 | F-12.2 Versioned command-line wheel with a pinned install recipe | Needs owner | Step 12, new |
| 2 | F-9.1 Show rule guidance with each finding | Needs owner | Step 9, row unchanged |
| 3 | F-9.3 Preserve scanner provenance and supplied trace context | Needs owner | Step 9, row unchanged |
| 4 | F-9.5 Report scan completion, coverage and elapsed time | Needs owner | Step 9, written in full |
| 5 | F-9.4 Show why a finding has its priority | Needs owner | Step 9, row unchanged |
| 6 | F-12.3 Action inputs for supplied SARIF reports | Needs owner | Step 12, new |
| 7 | F-12.1 Release-pinned quick start | none | Step 12, new |
| 8 | F-12.4 Monorepo component identity | Needs owner | Step 12, new |
| 9 | F-11.1 Preview a baseline adoption | none | Step 11, new, in full |
| 10 | F-11.2 Review accepted-risk exceptions | none | Step 11, new, in full |
| 11 | F-6.3 Export stored findings as SARIF, CSV and JSON | Needs owner | Step 6, row unchanged |
| 12 | F-11.3 SARIF compatibility diagnostic | none | Step 11, new, in full |
| 13 | F-9.2 Suggest fixes for selected rules | Needs owner | Step 9, row unchanged |
| 14 | F-5.4 Load centrally governed team gate policy | Needs owner | Step 5, row unchanged |
| 15 | F-5.1 Opt-in gate on new P2 findings | Needs owner | Step 5, row unchanged |
| 16 | F-8.4 Specify release provenance and recurring supply-chain checks, to be extended into a release-evidence verifier | Needs owner | Step 8, row unchanged; the extension arrives by a later roadmap PR |
| 17 | F-11.4 Preview finding-history matches after file moves | none | Step 11, new, in full |
| 18 | F-8.2 Make security decisions auditable with a hash chain | Needs owner | Step 8, row unchanged |
| 19 | F-8.1 Define operational signals and alert contracts | Needs owner | Step 8, row unchanged |
| 20 | F-7.3 Drain a worker without losing claimed jobs | Needs owner | Step 7, row unchanged |

Where this order and the whole-order sentence above differ, this order wins for these 20 items; every other item keeps the order above.

## Step 1: Quick wins (no owner decisions)

Goal: Users can export SARIF, diagnose missing base history and use the existing CLI controls and reports through the tokenless Action.

### F-1.1 SARIF output from the command line (`--sarif FILE`)

- Status: done
- Why: README offers only the console report, `--json` and `--markdown`, and the Action only a job summary, so findings can't reach code scanning or other SARIF tools. CHANGELOG 0.1.2's upload workflow was removed in commit `39da7e6`, before v1.0.0. Serializing the existing triage result, this defines the finding model reused by F-3.1–F-3.4.
- Acceptance:
  - `scan_repo.py DIR --sarif FILE` writes SARIF 2.1.0 JSON (`"version": "2.1.0"`): one run, `tool.driver.name` `sast-triage`, each reported rule ID once in `tool.driver.rules`, one result per `--json` finding for the same input, in the same order.
  - Each result has `ruleId`, the forward-slash relative path as `locations[0].physicalLocation.artifactLocation.uri`, `region.startLine`, `region.endLine`, `fingerprint` under `partialFingerprints`, and `properties` `priority`, `new`, `new_because`, `cwe` equal to `--json`.
  - `level` follows Check Run annotations: `error` for a new P1, `warning` for a new P2, `note` otherwise.
  - With `--base REF`, `properties.new` is false for pre-existing and true for new findings, matching `--json`.
  - Nothing to scan: exit 0, FILE holds one run with no results.
  - Scanner error, git error or file over 1 MiB: exit 2, FILE not created, an existing FILE unchanged.
  - `--sarif` changes no exit status, console report, `--json` or `--markdown` output.
  - Unwritable destination or invalid option: exit 2, no partial artifact. Tests cover full and `--base` scans.
- Out of scope: uploading; an Action input (F-1.5); new `--json` fields.
- Touches: scan_repo.py, tests/test_scan_repo.py, README.md, CHANGELOG.md
- Size: M

### F-1.2 Actionable errors when the `--base` history is missing

- Status: done
- Why: Without base history (`fetch-depth: 0`), `scan_repo.py` says only "cannot diff against origin/main, no result issued." and "git rev-parse failed", or git's "no merge base" text, with no hint.
- Acceptance:
  - Without the ref, `scan_repo.py DIR --base origin/missing` exits 2 with no result; stderr names the ref, says it is not a commit in this checkout, and mentions `git fetch` and `fetch-depth: 0`.
  - In a shallow clone (`git clone --depth 1`) whose base ref exists but whose merge base with `HEAD` is missing, it exits 2 with no result; stderr says no merge base was found and mentions `fetch-depth: 0`.
  - A `--base` value starting with `-` is still refused with exit 2 before git runs.
  - A successful `--base` scan's exit status and output are unchanged.
- Out of scope: fetching history (scans make no network calls); the Action's checkout instructions.
- Touches: scan_repo.py, tests/test_scan_repo.py, README.md ("Exit codes", if wording changes), CHANGELOG.md
- Size: S

### F-1.3 Action input for the scan time limit

- Status: done
- Why: `--timeout` (default 300 seconds) is the only way to give a large scan more time, but `action.yml` has only `path` and `base` inputs, so a slower Action scan exits 2.
- Acceptance:
  - `action.yml` declares an optional `timeout` input, default `""`.
  - With `timeout` empty the Scan step runs `scan_repo.py` with today's arguments (no `--timeout`); `timeout: 600` adds `--timeout 600`. A test runs the step's script from `action.yml` with a stub interpreter and checks both.
  - The input reaches the script only through an environment variable, like `path` and `base`: `${{ inputs.timeout }}` never appears in a `run` script.
  - A value that is not a whole number exits 2 with no result, as `scan_repo.py --timeout abc` does.
  - README "GitHub Action" documents the input and its default.
  - Tests repeat the empty, valid and invalid cases with a base ref and with `base: none`; base arguments and gate result are unchanged.
- Out of scope: the App's scan timeout; the values `--timeout` accepts; the Action's install step and permissions.
- Touches: action.yml, tests/test_scan_repo.py, README.md, CHANGELOG.md
- Size: S

### F-1.4 Pull request annotations from the command line and the Action

- Status: done
- Why: The App annotates up to 200 findings, P1 first; the Action's summary names at most 10 new P1 findings and no others (`summarize_findings` in `analyzers/semgrep_runner.py`), so users must read the log.
- Acceptance:
  - `scan_repo.py DIR --github-annotations` prints, after the report, one GitHub workflow command per finding with `file`, `line`, `endLine` and `title`: `::error` for a new P1, `::warning` for a new P2, `::notice` otherwise, the App's levels.
  - At most 200 commands, in the App's annotation order (P1 first).
  - Text is escaped as GitHub requires (`%`, carriage return, line feed in messages; also `:` and `,` in properties): a path holding a comma, colon, percent sign and line feed yields exactly one command line, with the escaped path.
  - `--github-annotations` with `--json` exits 2 with a usage error.
  - A scanner or git error exits 2 and prints no workflow command.
  - Without the flag, output is unchanged.
  - `action.yml` has an optional `annotations` input, default `"false"`; `"true"` adds the flag; any other value exits 2 before scanning. It reaches the script only through an environment variable.
  - A `--base` fixture with one new and one pre-existing finding yields the matching levels without changing the gate. Hostile finding text cannot create an extra workflow command.
- Out of scope: Check Runs from the Action (it uses no token); the App's annotations.
- Touches: scan_repo.py, analyzers/semgrep_runner.py (annotation levels only), action.yml, tests/test_scan_repo.py, README.md, CHANGELOG.md
- Size: M

### F-1.5 Action input that writes SARIF

- Status: done
- Why: After F-1.1 the CLI writes SARIF but the Action can't request it. The Action uses no token (SECURITY.md) and no other actions (README), so the user's own workflow step must upload.
- Acceptance:
  - `action.yml` has an optional `sarif` input, default `""`; when set, the Scan step passes `--sarif` with that path; when empty, arguments are unchanged. It reaches the script only through an environment variable.
  - When the scan exits 2, no file is created at that path and an existing file is unchanged. The documented upload step checks for a completed exit-0 or exit-1 scan, so it never uploads a stale file.
  - README "GitHub Action" shows a separate upload step in the user's workflow, pinned to a full commit SHA, notes it needs `security-events: write`, and states that sast-triage itself still uses no token and no other actions.
  - Tests cover full and `--base` scans, paths with spaces, and invalid or unwritable paths (exit 2, no partial artifact).
- Out of scope: uploading from the Action (F-6.1); the Action's permissions.
- Touches: action.yml, tests/test_scan_repo.py, README.md, CHANGELOG.md
- Size: S

## Step 2: Go live, and ship a real release

Goal: Run the designed durable mode as a verified service and make the project installable.

Done when: a real PR is scanned end to end in durable mode on the host, worker recovery is proven against GitHub, and a tagged release ships a signed image and SBOM.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-2.1 | Decide hosting and trust | S | done | Needs owner | A decision document records one option and each yes/no. |
| F-2.2 | Decide the durable scanner path | S | done | Needs owner | A decision record names one scanner, exact version and required compatibility evidence. |
| F-2.3 | Make the go-live evidence checklist reviewable | M | done | Needs owner | Every required release verification has an expected result and a NOT_RUN evidence field. |
| F-2.4 | Prepare a locally installable CLI package | M | done | Needs owner | An offline-built wheel's entry point scans `tests/fixtures/project` with exit 1. |
| F-2.5 | Decide the product framing before Phase 1 | S | done | Needs owner | A decision document records one choice and an in/out scope list. |

## Step 3: Become a triage platform (SARIF ingestion)

Goal: Ingest SARIF 2.1.0 from any scanner and apply the same new/pre-existing, P1–P3 and gate logic.

Done when: two scanners' SARIF (for example Semgrep and CodeQL) pass through one gate with new/pre-existing labels intact.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-3.1 | Parse SARIF into the shared finding model | M | done | Needs owner | Semgrep and CodeQL fixtures load into F-1.1 fields; malformed input yields no findings. |
| F-3.2 | Define explicit severity mappings for imported results | M | done | Needs owner | Equivalent high-severity Semgrep and CodeQL fixtures rank identically; unknown severities fail. |
| F-3.3 | Carry diff-aware labels through imported findings | M | done | Needs owner | A finding absent from the base stays new despite a matching `partialFingerprint`. |
| F-3.4 | Triage supplied Semgrep and CodeQL reports from the CLI | M | done | Needs owner | Import exits 1 for a new P1, 0 for a complete clean report, 2 for invalid input. |
| F-3.5 | Decide the finding datastore path before Phase 2 | S | done | Robin, A-439 (5) | A decision record names one datastore path and defines stable finding identity. |

## Step 4: Persistence and finding lifecycle

Goal: Store findings and runs to track security posture over time.

Done when: a finding's lifecycle (first-seen, fixed, reintroduced) persists across runs with an auditable suppression trail.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-4.1 | Persist completed runs and stable finding records | M | done | Needs owner (decided) | Replaying a completed run duplicates no finding and keeps first-seen. |
| F-4.2 | Track fixed and reintroduced findings | M | done | Needs owner (decided) | Only a complete same-scope run can mark an absent finding fixed. |
| F-4.3 | Record expiring accepted-risk decisions | M | done | Needs owner (decided) | A fake clock shows expiry restores unsuppressed behavior; `nosemgrep` creates no record. |
| F-4.4 | Adopt an explicit branch baseline | M | done | Needs owner (decided) | After adopting a complete run, only an additional finding is new. |
| F-4.5 | Compute finding age and overdue status | S | done | Needs owner (decided) | Fake-clock tests cover just before, at and after each deadline. |

### F-4.6 Limit and revoke accepted-risk decisions

- Status: done
- Owner: Needs owner (decided)
- Why: `accept_risk` in `analyzers/finding_store.py` (line 393) refuses only an expiry that is not after now, so `--until` has no upper limit, and the store actions in `scan_repo.py` (`store_action_options`, line 720) have no way to end an accepted risk before its expiry.
- Acceptance:
  - `scan_repo.py DIR --store FILE --repository NAME --accept-risk FINDING --until DATE --reason TEXT --actor NAME` exits 2 with a one-line error and leaves the store unchanged when the expiry is more than 365 days after the accept time; an expiry exactly 365 days after it is recorded. Fake-clock tests cover just under, at and just over the limit.
  - A new store action, `--revoke-risk FINDING --reason TEXT --actor NAME` with `--store` and `--repository`, ends every active accepted risk of that stored finding without scanning and exits 0. It follows the `--actor` and `--reason` rules of `--accept-risk`, and is mutually exclusive with the other store actions.
  - Each revoked record is kept for audit, unchanged except that it also records who revoked it, when (from the store's one clock) and why.
  - The next run of the same scope after a revocation treats the finding exactly as if it never had an accepted risk: same output and exit status, no `accepted_risk`, and `--list-findings` shows no accepted-risk date for it. A revoked P1 that is new fails the gate again. A revoked finding may still be pre-existing through an adopted baseline or the diff base: a test revokes the risk of a P1 that the adopted baseline run saw, and the next full scan exits 0 and reports it as pre-existing with `baseline_run` and no `accepted_risk`.
  - `--revoke-risk` exits 2 and leaves the store unchanged when the finding is unknown, belongs to another repository, or has no active accepted risk (never accepted, already expired or already revoked).
  - A store written before this item is still read, and a malformed stored revocation value is refused with exit 2 like other malformed stored data.
  - `docs/store.md` and `docs/command-line.md` state the 365-day limit and the revoke action; CHANGELOG.md lists both under "Unreleased".
- Out of scope: changing any other field of an existing accepted-risk record (for example shortening or extending its expiry), since a revocation only adds the revocation fields (who, when, why) to the record it ends; deleting records; a configurable limit; revoking a baseline adoption; any change to exit codes, gate meaning or dependencies.
- Touches: analyzers/finding_store.py, scan_repo.py, tests/test_finding_store.py, tests/test_scan_repo.py, docs/store.md, docs/command-line.md, CHANGELOG.md
- Size: S

## Step 5: Multi-tenancy, policy-as-code and access control

Goal: Lift the one-repo, one-installation limit; make gate policy and access configurable per team.

Done when: two tenants run fully isolated, each with its own enforced gate policy and role-controlled access.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-5.1 | Opt-in gate on new P2 findings | M | planned | Needs owner | If approved: `scan_repo.py DIR --fail-on P2` exits 1 on a new P1 or P2, else 0. |
| F-5.2 | Enforce tenant isolation in stored findings | M | planned | Needs owner | Tenant A cannot read or mutate tenant B's data. |
| F-5.3 | Route App jobs by approved installation and repository | M | planned | Needs owner | Each token is narrowed to its job's one repository; unknown pairs enqueue nothing. |
| F-5.4 | Load centrally governed team gate policy | M | planned | Needs owner | Missing or invalid policy fails closed; repository-authored policy cannot override it. |
| F-5.5 | Define and enforce the tenant role boundary | M | planned | Needs owner | Missing identity, unknown roles and tenant mismatch are denied, state unchanged. |

### F-5.6 Property and fuzz tests for the command line's parsers of untrusted input

- Status: planned
- Owner: Needs owner (decided)
- Why: The command-line scan reads input its user did not write, of at least these five kinds, through at least these functions (the list is a starting point; the inventory in the first acceptance condition decides what is covered): a supplied SARIF report (`read_report` in `scan_repo.py`, line 878, and `load_report` in `analyzers/sarif_import.py`, line 73); git's output for a `--base` value, for base versions of files and for the file listing, file names included (`git`, `changes_since`, `stage_base` and `source_files` in `scan_repo.py`, lines 144, 183, 279 and 359, and the patch parser `added_lines` in `analyzers/triage.py`, line 52); the scanner's output (`_bounded_container_run`, `_parse_json_or_raise`, `_validate_results` and `_normalize_results` in `analyzers/semgrep_runner.py`, lines 382, 536, 544 and 565, and the reading of the output's envelope and of the scanned-path coverage in `run_semgrep`, line 105, at lines 249 to 261); the findings store's file and stored values (`_check` and `_read_store` in `analyzers/finding_store.py`, lines 246 and 296); and the scanned source files' bytes where a finding's fingerprint is computed (`add_fingerprints` in `analyzers/semgrep_runner.py`, line 29, which decodes the bytes, selects the finding's lines, normalizes whitespace and hashes the result). Existing coverage includes generated cases (`stored_corruptions` in `tests/test_finding_store.py`, line 661, used at line 728; `os.urandom` at line 203).
- Acceptance:
  - Inventory first: a test or script in the repository finds every function outside `tests/` and `deploy/` that reads git output, scanner output, a SARIF report, stored values or scanned source bytes, by a search rule written in that test or script, and fails when a function it finds is neither reached by the generated cases below nor listed there as excluded with a reason. The functions in the Why are its starting list.
  - The new tests run with `python -m pytest` and the existing requirements. Their generators use only the standard library's `random.Random` with a fixed seed written in the test file. No file that declares or locks a dependency changes, and no workflow changes.
  - Every generated case can be replayed: a failing assertion's message contains the seed and the case number, and a test shows that one seed produces the same cases twice.
  - For each kind of input in the Why, at least 200 generated cases per run in each of these classes: malformed (truncated, invalid UTF-8, broken syntax); wrong type (each field in turn replaced by every other JSON or SQLite type); deeply nested (below, at and above the parser's nesting limit, where it has one); lookalike (keys and values that differ from a valid one only by case, surrounding whitespace, duplicated keys, or invisible, bidirectional or lookalike Unicode characters). Oversize cases cover each size or count limit the parser declares at just under, at and just over the limit.
  - No case crashes: through `scan_repo.py` every case ends with exit status 0, 1 or 2 (README.md, "Exit codes") and no Python traceback on stderr; called directly, a parser returns a value or raises only its own error (`SarifImportError`, `DiffError`, `SemgrepInvocationError`, `StoreError`).
  - No case hangs: every case finishes within 10 seconds, and the tests enforce it so that a hang fails the test with its seed instead of blocking the run (for example a subprocess with a timeout).
  - Refusals stay fail closed: a SARIF report, scanner output or stored value the parser refuses gives exit status 2 with no result, never 0; a patch that does not parse leaves every finding in that file new.
  - Gate-bypass property: starting from inputs for which the gate fails (exit status 1, a new P1), no generated mutation gives exit status 0 unless the mutation removes the finding itself; every other mutation ends with exit status 1 or 2. The test generates each of these mutation classes for each input that has such a field: rule and result ids; paths; indexes and line numbers; levels or severities; value types; unknown enum strings; invisible and lookalike characters.
  - "Removes the finding itself" is decided by a rule written in the test, never by the observed exit status: the mutated input is still valid and states, in values the parser documents as supported, no finding or a finding that is not a new P1.
  - The property is shown to detect a bypass: run against a test-only stand-in that ignores a result with an unknown level, it fails.
  - CONTRIBUTING.md says how to rerun one failing case from its seed and case number.
- Out of scope: any change to a parser, limit, exit code or the gate (a defect these tests find is a separate fix, handled under SECURITY.md, and this item merges with every test passing); a new dependency or a coverage-guided fuzzer; workflow changes; the GitHub App's inputs (F-5.7); rule files. Not covered, because the input is not untrusted or is not parsed here: command-line options and environment variables (`arguments` in `scan_repo.py`, `_severity_floor` in `analyzers/semgrep_runner.py`), written by the person who runs the scan; the installed scanner's launcher (`_spaced_interpreter`, `_launcher_is_usable`), which the person who runs the scan installed; `check_lock.py`, which reads this project's own lock file; `trusted_rules.py`, the project's own rules; and the operator scripts under `deploy/`.
- Touches: tests/test_parser_fuzz.py (new), tests/conftest.py, CONTRIBUTING.md
- Size: L

### F-5.7 Property and fuzz tests for the GitHub App's parsers of untrusted input

- Status: planned
- Owner: Needs owner (decided)
- Why: The App and its worker read input they did not write, of at least these three further kinds, through at least these functions (the list is a starting point; the inventory in the first acceptance condition decides what is covered).
  - The webhook body and the job fields taken from it: `webhook` and `handle_rerequest` in `app.py` (lines 670 and 604); `identifier`, `sha`, `branch` and `pr_job` in `job_payload.py` (lines 5, 11, 17 and 27).
  - GitHub's answers, in `app.py` unless another file is named: status and rate-limit headers (`_raise_for_rate_limit`, line 130, called from `_gh_request`, line 159); the JSON of posts, patches and reads (`_post_json`, `_patch_json` and `_get_json`, lines 174, 189 and 200) and the Check Run id read from it (`_create_check_in_progress`, line 228; `process_job` in `worker.py`, line 54); the installation token (`_get_installation_token`, line 207); the changed-file list and each entry's patch (`list_changed_files`, line 266; `changed_lines` in `analyzers/triage.py`, line 126); a file's contents (`fetch_files` and `_file_contents`, lines 290 and 328); the merge base (`merge_base_sha`, line 344); the pull request's current state (`_stale` in `run_semgrep_pipeline`, line 403); the pull requests of a re-requested commit (`rerequest_scan_jobs`, line 562); and, in `worker.py`, the existing-check lookup and the base-push expansion (`find_existing_check` and `expand_base_push`, lines 17 and 33).
  - Stored queue values: a job's row and payload (`json.loads` in `job_store.py`, lines 110 and 141, in `quarantine_legacy` and `claim`; `process_job` in `worker.py`, line 54); the queue file that maintenance inspects (`inspect_connection` in `queue_maintenance.py`, line 21); and, in `JobStore` in `job_store.py`, the schema version and column check (`__init__`, line 16), the cooldown read (`claim`, line 128), the attempts read (`retry`, line 153), the state read (`requeue_failed`, line 174), the counts, cooldown and failure rows (`status`, line 187) and the worker heartbeat (`ready`, line 203).
- Acceptance:
  - Inventory first: the inventory test or script of F-5.6 is extended to find every function outside `tests/` and `deploy/` that reads a webhook body, a GitHub answer, a job payload or a stored queue value, by a search rule written in it, and fails when a function it finds is neither reached by the generated cases below nor listed there as excluded with a reason. The functions in the Why are its starting list.
  - The generators, seed, replay message, input classes and case counts are those of F-5.6, reused and not copied, applied to each input in the Why; no file that declares or locks a dependency changes, no workflow changes, and every test runs without a network, with GitHub mocked as in `tests/test_webhook_integration.py`.
  - Every function the Why names is reached by generated cases or is listed in the inventory as excluded with a reason, and a test fails when one of them is neither.
  - No case crashes or hangs: a generated webhook body gets an HTTP status the handler chooses, never an unhandled exception or status 500; a generated GitHub answer or stored queue value is used or refused without an unhandled exception, so that in durable mode the job ends in a state `job_store.py` defines (`done`, `queued` or `failed`) and the worker loop goes on to the next job; `inspect_connection` returns its report or raises only `ValueError` or `sqlite3.Error`; every case finishes within 10 seconds, enforced as in F-5.6.
  - A refused webhook body enqueues no job and creates no Check Run; a body over the webhook size limit (`MAX_WEBHOOK_BYTES` in `app.py`) gets status 413.
  - For generated `Retry-After` and `X-RateLimit-Reset` values (not a number, negative, infinite, not-a-number, a date), the delay a `GitHubRateLimitError` carries is a finite number that is never negative.
  - Gate-bypass property: starting from a mocked pull request whose scan ends in the `failure` Check Run conclusion, no generated mutation of the webhook body, of any mocked GitHub answer in the Why (status and headers included) or of the stored job row and payload produces a passing conclusion (`success` or `neutral`) for that head commit, unless the mutation removes the finding itself (decided by a rule in the test, as in F-5.6). Allowed outcomes are `failure`, `cancelled`, or no completed Check Run. Mutation classes: repository, owner, installation, app and Check Run ids; commit SHAs and branch names; paths; sizes, indexes and page lengths; status codes and header values; value types; unknown event, action, state and encoding strings; invisible and lookalike characters.
  - The property is shown to detect a bypass: run against a test-only stand-in that reads a changed-file list of the wrong type as an empty list, it fails.
- Out of scope: any change to `app.py`, `worker.py`, `job_payload.py`, `job_store.py` or `queue_maintenance.py` (a defect these tests find is a separate fix, handled under SECURITY.md, and this item merges with every test passing); App permissions, token scope and deployment files; a new dependency; workflow changes. Not covered, because the input is not untrusted or is covered elsewhere: the webhook signature, which is compared and not parsed (generated bodies are signed with a test secret so that they reach the parser); environment variables read at start-up in `app.py`, and the arguments of `manage_jobs.py` and `queue_maintenance.py`, written by the operator; the local Docker daemon's answer at worker start (`verify_docker_sandbox` in `analyzers/semgrep_runner.py`), the operator's own daemon, read before any job; the scanner's output, the same parser as in F-5.6.
- Touches: tests/test_parser_fuzz.py, tests/test_app_parser_fuzz.py (new)
- Size: L

## Step 6: Surfaces: API, dashboard, integrations

Goal: Make persisted data usable by people and systems beyond a Check Run.

Done when: a real team triages findings through the API and dashboard and files a ticket from a finding.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-6.1 | Upload SARIF to code scanning from the Action | M | planned | Needs owner | If approved: one mocked upload after a complete scan; exit 2 uploads nothing. |
| F-6.2 | Expose a read-only findings and runs API | M | planned | Needs owner | Missing identity returns 401; a forbidden tenant or role returns 403 without data. |
| F-6.3 | Export stored findings as SARIF, CSV and JSON | M | planned | Needs owner | Export counts match authorized findings; unauthorized export writes no artifact. |
| F-6.4 | Show a read-only posture dashboard | M | planned | Needs owner | An API failure shows an error, never a clean posture. |
| F-6.5 | Create one Jira ticket from a finding | M | planned | Needs owner | A mocked retry returns the stored ticket mapping, no duplicate. |

## Step 7: Scale and reliability

Goal: Support many organizations and repositories with high availability.

Done when: a load test passes at the target throughput and a failover loses no jobs.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-7.1 | Specify the Postgres schema and migration contract | S | planned | Needs owner | Every table, key and constraint maps from SQLite to Postgres with rollback examples. |
| F-7.2 | Specify concurrent queue claims and backpressure | M | planned | Needs owner | A two-worker fake-clock model keeps one lease per job and loses none after a crash. |
| F-7.3 | Drain a worker without losing claimed jobs | M | planned | Needs owner | After a synthetic shutdown the worker stops claiming and restarts without losing its job. |
| F-7.4 | Add a bounded capacity and latency model | M | planned | Needs owner | A fake-clock harness gives deterministic latency percentiles and fails on a missed target. |
| F-7.5 | Specify isolated horizontal workers and HA failover | S | planned | Needs owner | A failure table names queue state, Check state and recovery per loss scenario. |

## Step 8: Enterprise operations and compliance

Goal: Provide the operational and trust surface an enterprise needs.

Done when: the service emits metrics and alerts, every release ships signed with an SBOM, and a control mapping and an external pen test are in place.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-8.1 | Define operational signals and alert contracts | S | planned | Needs owner | Fixtures map healthy, stale-worker, terminal-failure and recovery events to expected alert states. |
| F-8.2 | Make security decisions auditable with a hash chain | M | planned | Needs owner | Changing or deleting an interior event fails chain verification. |
| F-8.3 | Define retention, residency and the data map | S | planned | Needs owner | Timestamp fixtures give keep, delete or hold at each boundary. |
| F-8.4 | Specify release provenance and recurring supply-chain checks | S | planned | Needs owner | Valid and invalid evidence examples have expected verification outcomes. |
| F-8.5 | Map controls and prepare external assurance | M | planned | Needs owner | The threat model maps each new data flow to a control, test or open owner gate. |

## Step 9: Findings a developer can act on

Goal: Show why each finding is reported and ranked, what to do about it and what the scan covered.

Built after F-5.6 and F-5.7 and before the rest of Step 5, F-5.1–F-5.5 (see "Where to start").

Done when: a developer can read, from a scan's outputs, each finding's guidance, supplied evidence and priority reason, and what the run covered and how long it took.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-9.1 | Show rule guidance with each finding | M | planned | Needs owner | Written when the owner decision is recorded. |
| F-9.2 | Suggest fixes for selected rules | M | planned | Needs owner | Written when the owner decision is recorded. |
| F-9.3 | Preserve scanner provenance and supplied trace context | M | planned | Needs owner | Written when the owner decision is recorded. |
| F-9.4 | Show why a finding has its priority | S | planned | Needs owner | Written when the owner decision is recorded. |

Why, one sentence per item:

- F-9.1: A finding prints a "Suggested fix" line only when its rule supplies one (`analyzers/semgrep_runner.py`), so most findings say what is wrong but not what to do.
- F-9.2: No rule file under `rules/` defines a `fix:` and imported findings carry none (`"fix": None` in `analyzers/sarif_import.py`).
- F-9.3: The SARIF import keeps the reporting tool's name but reads no trace context from a report (`analyzers/sarif_import.py`), so evidence a scanner supplied is lost before a developer sees it.
- F-9.4: Triage records why a finding is new (`new_because` in `analyzers/triage.py`) but no reason for its P1–P3 rank.
- F-9.5 is written in full below.

### F-9.5 Report scan completion, coverage and elapsed time

- Status: planned
- Owner: Needs owner
- Why: A scan lists the paths it skipped (`skipped_paths()` in `scan_repo.py`, line 506) but reports no elapsed time, and `print_report` (`scan_repo.py`, line 1475) writes `files_scanned` and `skipped_paths` without saying whether the run completed. A run with no supported files ends `neutral` (`scanned`, `scan_repo.py`, line 1176), which reads like a clean result. A scan that is refused instead exits 2 with no result, so a result that exists is already a completed one; the report just never says so.
- Acceptance:
  - `scan_repo.py DIR --json` adds one object, `completion`, and changes no existing key, value or key order: removing `completion` from the new output gives the output of the same command before this item, for a full scan, a `--base` scan and an `--import-sarif` run.
  - For a scan, `completion` holds `state` (`complete`, or `nothing_to_scan` when no supported file was found), `files_selected` (files handed to the scanner), `files_scanned` (equal to `files_selected`: a result is issued only when the scanner reported every selected file, `semgrep_runner.py` line 274) and `files_skipped` (the length of `skipped_paths` for a full scan, of `skipped_changed_files` with `--base`), and `seconds`: `select`, `scan`, `triage` and `total`, each a number of seconds with three decimals.
  - For `--import-sarif`, `state` is `imported`, `files_selected`, `files_scanned` and `files_skipped` are `null` (no scan ran, and a report does not show that it covered the repository), and `seconds` has `total` only.
  - Timings come from one clock that a test replaces: with a fake clock, each phase's seconds equal the fake time between its start and end, and `total` is at least their sum. A test with a stub scanner shows `files_scanned` equal to `files_selected`, and a stub that omits a selected file still exits 2 with no result, as today.
  - The console report prints one line after the file count: `Completed: <state>; files selected N, scanned N, skipped N; N.NNN s (select N.NNN, scan N.NNN, triage N.NNN).` For an import it prints `Completed: imported reports (no scan); N.NNN s.` The Markdown file, the SARIF file, the annotations and the exit status are byte-for-byte unchanged, and so are the findings' fingerprints and the `--store` contents.
  - Never guess: the scan's file counts are read from lists the run already holds; no count is estimated, and a phase that did not run (no files) reports `0.000`, not a missing key.
  - `docs/command-line.md` documents `completion` and says a timing is elapsed wall time on the machine that ran the scan, not a benchmark; CHANGELOG.md lists it under "Unreleased".
- Out of scope: any change to `run_semgrep` or the GitHub App's output; performance tuning or a time budget; storing timings in the finding store; a new exit code, gate rule or dependency; coverage of an imported report's repository.
- Touches: scan_repo.py, tests/test_scan_repo.py, docs/command-line.md, CHANGELOG.md
- Size: M

## Step 10: Later experiments

Goal: Test, one at a time and after Step 8, whether two unproven ideas improve triage before either becomes a feature.

Done when: each experiment has a written result that says whether to build the feature.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-10.1 | Experiment: entry-point reachability as triage context | L | planned | Needs owner | Written when the owner decision is recorded. |
| F-10.2 | Experiment: optional model-written explanations | M | planned | Needs owner | Written when the owner decision is recorded. |

Why, one sentence per item:

- F-10.1: Rules match within one file (README.md, "Scope and limits"), so whether a finding can be reached from a route or handler is unknown today.
- F-10.2: A scan needs no network (README.md, docs/command-line.md), so no explanation in its output is model-written today.

## Step 11: Read-only views of what stored decisions and reports would do

Goal: Let a team see what a baseline, an accepted risk, a SARIF report or a moved file would do before anything changes.

Done when: each of the four commands below runs against a real store or report, leaves it byte for byte unchanged, and refuses what it cannot read with exit 2 instead of guessing.

Every item here is read-only. A new store or report action exits 0 when it can show its result and 2 when it cannot; it never exits 1, since it is not a gate, and it changes no exit code, gate rule or existing output. It reads a store only through the checks that every store action already applies, so a store that is malformed, from a newer schema or not a store is refused whole, with no partial result. None adds a dependency.

### F-11.1 Preview a baseline adoption (`--preview-baseline RUN`)

- Status: planned
- Why: `--adopt-baseline RUN` changes later scans at once (`adopt_baseline`, `analyzers/finding_store.py`, line 448; `store_action`, `scan_repo.py`, line 1350), and a full scan then labels every finding the run saw as pre-existing (`decisions`, `finding_store.py`, line 474). Nothing shows which findings that would cover, or whether a gate that fails today would pass after it, before the adoption is recorded.
- Acceptance:
  - `scan_repo.py . --store FILE --repository NAME --preview-baseline RUN` exits 0 and prints, from the store alone and with no scan: run `RUN`, its scope, how many findings it holds, and for the latest complete run of the same scope that is not `RUN`: how many of its findings the baseline would make pre-existing and how many would stay new, each by priority, and `gate_now` and `gate_after` (`fail` when a new P1 exists, else `pass`, the rule a scan applies). With no such later run it prints `latest_run: null` and no counts. `--json` prints the same fields as one JSON object.
  - Read-only: the SHA-256 of the store file is the same before and after, no `-journal` or `-wal` file is left beside it, and the command works on a store file whose permissions are read-only (mode 0444). A test fails if the store is opened for writing.
  - Same refusals as the real action: for an unknown run, an incomplete run, a run of another scope, a run recorded before the store kept each run's findings and a run of another repository, it exits 2 with the message `--adopt-baseline` gives for the same case, prints nothing on stdout, and leaves the store unchanged. A test runs both commands on each case and compares the messages.
  - Never guess: a store from a newer or unknown schema version, a file that is not a store, and a stored value outside what the store defines each give exit 2 and no counts. A finding whose identity cannot be established is counted under `unidentified` and in neither number.
  - Preview and application agree: a test records two full runs, previews run 1, adopts it with `--adopt-baseline 1`, scans again, and finds the same numbers of new and pre-existing findings and the same gate as the preview said.
  - `--preview-baseline` with a scan option, another store action or `--actor` exits 2 with a usage error, as `--list-findings` does.
  - `docs/store.md` ("Baseline") and `docs/command-line.md` describe it and say that it records nothing; CHANGELOG.md lists it under "Unreleased".
- Out of scope: adopting a baseline or any other write to the store; a second baseline or suppression mechanism; changing `adopt_baseline`, a scan's labels, exit codes or the gate; a schema change; an Action input; a dependency.
- Touches: scan_repo.py, analyzers/finding_store.py, tests/test_finding_store.py, tests/test_scan_repo.py, docs/store.md, docs/command-line.md, CHANGELOG.md
- Size: M

### F-11.2 Review accepted-risk exceptions (`--list-exceptions`)

- Status: planned
- Why: Accepted risks and their revocations are stored with who, why and when (`accept_risk`, line 401, and `revoke_risk`, line 427, in `analyzers/finding_store.py`), but `--list-findings` shows only the latest expiry date of an open finding (`open_findings`, line 511; `print_findings`, `scan_repo.py`, line 1379). A reviewer cannot see the reason, the actor, a revoked record or an expiry that is coming, without reading the SQLite file.
- Acceptance:
  - `scan_repo.py . --store FILE --repository NAME --list-exceptions` exits 0 and lists every accepted-risk record of the repository, ordered by expiry then record id, each with: record id, finding id, `path`, `rule_id`, `actor`, `reason`, `accepted_at`, `expires_at`, `state` (`active`, `expired` or `revoked`; a revoked record is `revoked` even when its expiry has passed), `revoked_at`, `revoked_by`, `revoked_reason`, and `expiring_soon` (true only for an active record that expires within 30 days, a number written in the code and in `docs/store.md`). Times are the store's own UTC stamps. `--json` gives the same fields.
  - A fake clock tests every boundary: an expiry 31, 30 and 29 days away, exactly at the clock, and just before and after it, and a record revoked before and after its expiry. With no records it prints `0 accepted-risk records` and exits 0.
  - The output never calls an actor verified: the console report ends with `Actors are recorded as typed; sast-triage does not verify them.` and `--json` has `"actors_verified": false`.
  - Read-only, with the same store checks and tests as F-11.1: the store file's SHA-256 is unchanged, nothing is left beside it, and a store that is unreadable, newer or has a malformed stored value gives exit 2 and no partial list.
  - The listing does not change what a scan treats as accepted: a scan before and after has identical output and exit status, and an expired or revoked record is listed but still decides nothing.
  - `--list-exceptions` with a scan option, another store action, `--actor`, `--reason` or `--until` exits 2 with a usage error; with `--json` it is allowed, as for `--list-findings`.
  - `docs/store.md` ("Accepted risk") and `docs/command-line.md` describe it; CHANGELOG.md lists it under "Unreleased".
- Out of scope: accepting, revoking or extending a risk; a notification or a gate on an expiring record; verifying who an actor is; a schema change; a dependency.
- Touches: scan_repo.py, analyzers/finding_store.py, tests/test_finding_store.py, tests/test_scan_repo.py, docs/store.md, docs/command-line.md, CHANGELOG.md
- Size: S

### F-11.3 SARIF compatibility diagnostic (`--check-sarif FILE`)

- Status: planned
- Why: `--import-sarif` refuses a report with a single error line (`read_report`, `scan_repo.py`, line 1192) and silently ignores what it does not use: results that are not `fail`, locations after the first, and every structure the importer never reads (`_read_result`, `analyzers/sarif_import.py`, line 274). A team bringing a Semgrep or CodeQL report cannot tell what was dropped, or what to change in a refused one.
- Acceptance:
  - `scan_repo.py DIR --check-sarif FILE` (repeatable) reads each report with the importer's own `load_report` (`analyzers/sarif_import.py`, line 73) and no second parser: it runs no scan, writes no file, reads no store and needs no git history. For every report under `tests/fixtures/sarif`, it exits 0 exactly when `--import-sarif` accepts the same report and 2 exactly when it refuses it; a test checks every fixture both ways.
  - For a report the importer accepts it exits 0 and prints, for each run: the tool name, how many results are findings, how many are not (a `kind` other than `fail`) and how many findings have no `partialFingerprints` value (they could not be stored). It also counts the results that carry each of these structures, which the importer does not use: `codeFlows`, `relatedLocations`, `suppressions`, `baselineState`, `fixes`, and locations after the first. A count is shown only for what is present in the report; a structure not in that list is never named.
  - For a report the importer refuses it exits 2 and prints the importer's own error, which names the run and result, followed by one line starting `To fix:` for each of these refusals: not SARIF 2.1.0; no `results` list; an invocation that is not successful; a result with no file location; a uri that is not a contained relative path; an unknown level, kind or rule index; reports that name different repositories; a report over the size limit. Any other refusal prints the error with no `To fix:` line, never a guessed one. A test feeds one fixture for each case above and one for another refusal.
  - The output states `This lists what sast-triage imports. It does not certify that the report conforms to SARIF.` and never uses the words "valid" or "conformant" about a report.
  - A report that cannot be read (missing, not a regular file, a FIFO) gives exit 2 with the importer's error, and no case hangs.
  - `--json` prints the same facts as one JSON object per report. `--check-sarif` with a scan option, `--store` or `--import-sarif` exits 2 with a usage error. It never exits 1.
  - `docs/command-line.md` ("Imported reports") describes it; CHANGELOG.md lists it under "Unreleased".
- Out of scope: reading more of a report (trace context is F-9.3); changing what `--import-sarif` accepts or refuses; any claim of SARIF conformance; a new adapter; a dependency.
- Touches: scan_repo.py, analyzers/sarif_import.py, tests/test_sarif_import.py, tests/test_scan_repo.py, docs/command-line.md, CHANGELOG.md
- Size: M

### F-11.4 Preview finding-history matches after file moves (`--preview-moves`)

- Status: planned
- Why: A stored finding's identity includes its `path` (`docs/store.md`, line 37; `identify`, `analyzers/finding_store.py`, line 151), so after a file moves, the old record is marked fixed (`_mark_fixed`, line 377) and the finding at the new path is first seen. An accepted risk or baseline membership stays with the old record. Nobody can see which old and new records look like the same finding.
- Acceptance:
  - `scan_repo.py . --store FILE --repository NAME --preview-moves` exits 0 and lists possible matches from the stored data alone: an old record is paired with a new one only when both have the same `tool`, `rule_id` and `fingerprint` and a different `path`, the old one was marked fixed by a complete run, and the new one was first seen in that same run. Each pair shows both records' ids, paths, lines and priority, whether the old record had an active accepted risk or was in an adopted baseline, and the words `possible match, needs review`.
  - Never guess: a record with no fingerprint, or whose lines changed (so its fingerprint differs), is never paired. When one old record matches several new ones or the other way round, each such record is listed with `ambiguous: true` and no pair is suggested. The output says that a match is not proof that a file was moved, and the command does not read git history.
  - Nothing moves: a test shows that after the preview the accepted-risk records, baseline, finding records and statuses are unchanged, the store file's SHA-256 is the same, a following scan has the same output, exit status and gate as one without the preview, and no accepted risk or baseline membership applies to the new record.
  - Cases covered: a file moved between two complete runs (one pair); a file copied so two new records match one old (ambiguous); a moved file whose matching lines were edited (no pair); a finding with no fingerprint (no pair); an old record from a `--base` or imported run (never paired, as only a complete run marks anything fixed); no moves (prints `0 possible matches`, exit 0).
  - Same read-only and refusal rules as F-11.1: a store that is unreadable, newer or has a malformed stored value gives exit 2 and no partial list; `--json` gives the same fields; it never exits 1; a scan option or another store action with it exits 2.
  - `docs/store.md` ("What makes a finding") and `docs/command-line.md` describe it; CHANGELOG.md lists it under "Unreleased".
- Out of scope: transferring an accepted risk or baseline membership, re-keying a finding, changing finding identity or the gate, or any write to the store; detecting moves from git history; a dependency.
- Touches: scan_repo.py, analyzers/finding_store.py, tests/test_finding_store.py, tests/test_scan_repo.py, docs/store.md, docs/command-line.md, CHANGELOG.md
- Size: M

## Step 12: Install, quick start and wider inputs

Goal: Make the finished work installable and easy to try, then widen what the Action accepts and how a monorepo is named.

Done when: a new user can install a pinned release and run the quick start's three examples offline, and the Action and monorepo rows have an owner decision recorded.

Full Why, Out of scope and Touches of these rows arrive by roadmap PR before their step becomes current.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-12.1 | Release-pinned quick start with new, pre-existing and error examples | S | planned | none | `docs/quick-start.md` names a release tag in every install command and no branch; it holds three examples, each with a fixture and its expected exit status (a new P1 exits 1, only pre-existing findings exit 0, a bad `--base` exits 2), and a test runs each command on its fixture and checks the status and the first output line; every option it uses is in that release's `docs/command-line.md`; a comparison table lists the documented defaults of the Semgrep CLI and CodeQL, each row naming the page it states and the date it was read, and no sentence says that blocking only new serious findings is unique to sast-triage (a test fails on "only", "unique", "unlike" and "first" in the table's text). |
| F-12.2 | Versioned command-line wheel with a pinned install recipe | M | planned | Needs owner | The wheel built from a release tag contains `analyzers/sarif_import.py` and `analyzers/finding_store.py`; installed offline into a fresh virtual environment with `requirements-cli.lock`, its `sast-triage` entry point scans `tests/fixtures/project` with exit 1 and runs `--import-sarif` on a report in `tests/fixtures/sarif` with the exit status `scan_repo.py` gives; the README's install recipe names the exact version and the wheel's SHA-256, and a test checks both against the built file. The item ends at a verified file. |
| F-12.3 | Action inputs for supplied head and base SARIF reports | M | planned | Needs owner | `action.yml` has optional inputs `import-sarif` and `base-sarif`, default `""`; empty leaves today's arguments unchanged, set adds `--import-sarif` and `--base-sarif`; both reach the script only through environment variables; a test runs the step's script with a stub interpreter and checks exit 0, 1 and 2 equal the command line's for the same inputs, including `base-sarif` set without `base` (exit 2, no result) and paths with spaces; README "GitHub Action" documents both inputs. |
| F-12.4 | Monorepo component identity and distinct SARIF categories | M | planned | Needs owner | A fixture repository with two components, scanned separately with a component name each, gives SARIF files whose `runs[0].automationDetails.id` differ and whose result paths are relative to the repository root with `/` separators; a store run of one component never marks the other's findings fixed; a component name that is empty, over 64 characters or holds a control character exits 2 with no result. |

## Cross-cutting tracks

- Packaging and release: versioned package, pinned CLI, signed image, changelog-derived release notes (F-2.4, F-8.4).
- Testing: fail-closed discipline plus adapter contract, GitHub sandbox, property and load tests behind CI coverage gates.
- Documentation: docs site, integration guides, operator runbook, API reference.
- Security of the tool: current threat model; scheduled dependency and scanner-image audits.
- Performance budgets: end-to-end latency budgets beside these existing limits: 1 MiB per source file (`MAX_FILE_BYTES` in `scan_repo.py`), 8 MiB of retained scanner output (`_bounded_container_run` in `analyzers/semgrep_runner.py`) and the scanner time limit (`--timeout`, default 300 seconds, in `scan_repo.py`) (F-9.5, F-7.4).

### Native rule coverage

Needs owner. These three candidates from the previous proposal are deliberately deferred, with no scheduled F IDs until a roadmap PR schedules them. They change no gate threshold and add no language.

- **Log injection:** `py-log-injection` and `js-log-injection`, WARNING/medium, CWE-117. README's NodeGoat "Missed" list provides the evidence. Preserve the proposed within-function request-to-logging coverage for Python `logging` and Express-to-`console`, including later arguments; live positive/negative fixtures must distinguish request text from literals, numeric conversion, removed line breaks and JSON serialization. No cross-function flow or extra logging libraries.
- **Nested-quantifier regex:** `py-regex-nested-quantifier` and `js-regex-nested-quantifier`, WARNING/medium, CWE-1333. README names the missed ReDoS-prone regex. Preserve literal nested-repetition cases in Python `re`, JS regex literals and `RegExp`; safe non-nested patterns, runtime-built patterns and unrelated strings must remain unflagged. No general claim to decide regex complexity.
- **FastAPI/Starlette request data:** extend `py-sql-injection`, `py-path-traversal` and `py-ssrf` to `request.query_params` and `request.path_params`. README currently names Flask/Django. Preserve positive request-to-sink cases and negative numeric, parameterized-query, safe-filename and fixed-host examples; no `py-xss`, typed handler parameters or new rule IDs.

Each scheduled rule slice must include live positive/negative tests on the approved pinned scanner (currently Semgrep 1.79.0), unchanged planted-P1 selfcheck, the corresponding `deploy/validate_scanner.py` **rule samples**, and all affected rule counts and README coverage statements. Any other change to that deployment file: Needs owner.
