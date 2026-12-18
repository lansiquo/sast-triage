##### Dev setup
1. Use Python 3.11–3.14 (`.python-version` pins 3.12; CI runs all four).
2. Create a virtualenv, install the dependencies and run the checks:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   python -m pip install -r requirements.txt
   make check
   ```
3. Keep `make check` passing. CI runs it on every pull request and push to main, and also runs the
   GitHub Action against the self-check fixture. CI also gates the code with the released sast-triage
   (a pull request fails only on a new P1 it adds, a push to main on any P1 in a full scan) and builds
   and installs the package with `make package-check` on Python 3.12.

| Command | What it runs |
|---|---|
| `make test` | The offline regression suite, with outbound HTTP blocked |
| `make selfcheck` | A full scan of `tests/fixtures/project`; passes when its planted P1 fails the gate |
| `make check` | `make test`, then `make selfcheck` |
| `make package-check` | The package build below, as a test. Needs setuptools 77.0.3 or later; not part of `make check` |
| `make serve` | The webhook service on `http://127.0.0.1:8000`, reading `.env` |

`requirements.txt` pins Semgrep 1.79.0, as `requirements-cli.txt` does: newer Semgrep pins
`opentelemetry-api` below the version current FastAPI needs, and forcing it would also pull in `mcp` and
`opentelemetry-api` releases with known advisories.

##### Package build

`pyproject.toml` describes the command line as the package `sast-triage`. README
"Install as a package (local build)" has the commands; the details behind them:

- setuptools is the only build requirement. The build is offline (`--no-index`) and, with
  `--no-build-isolation`, uses the setuptools that is already installed, which must be 77.0.3 or later:
  it fails without it.
- The install of the wheel is offline too, so it succeeds only where Semgrep 1.79.0 and certifi are
  installed already.
- The version in the wheel's name comes from `pyproject.toml`, where it is written by hand: a release
  sets its final number, such as `2.6.0`, and between releases it is a development version such as
  `2.6.0.dev0`.
- The build leaves `build/` and `sast_triage.egg-info/` in the clone, and git ignores both.
- `make package-check` repeats the build from a development environment that has setuptools 77.0.3 or
  later: it builds the wheel offline from a copy of the checkout in a temporary folder, installs it into
  a fresh virtual environment, and checks that `sast-triage`, run from outside the checkout, scans
  `tests/fixtures/project` with exit status 1 and prints what `python scan_repo.py` prints.

##### Fuzz tests

`tests/test_parser_fuzz.py` runs in `make test`. It feeds seeded generated inputs to the command line's readers of input its user did not write: a supplied SARIF report, git's output, the scanner's output, the findings store, and the bytes of the scanned source files. It uses only the standard library's `random.Random` and needs no network.

- Each kind and class has at least 200 generated cases per run. In the wrong-type class every field of the valid SARIF report, scanner output and store (the columns of the current schema included) is replaced in turn by each of the other JSON or SQLite types, so those drivers run one case for each field and type if that is more than 200.
- A failing case, a limit case (just under, at and just over a declared limit) included, names its seed and number, as `seed=<seed> case=<N> [<label>]`. Replay it alone with `FUZZ_SEED=<seed> FUZZ_CASE=<N> python -m pytest tests/test_parser_fuzz.py -k <test name>`. `FUZZ_SEED=<number>` alone runs other cases. The default seed is `SEED` in the file. The store cases run on a fixed clock (`STORE_NOW`), so a seed and case give the same cases on any date.
- A case that takes longer than 10 seconds fails with its seed. An alarm interrupts a Python loop, a regular expression or a wait; `scan_repo.py`'s own `--timeout` replaces that alarm while it runs, so a watchdog thread and a check of the elapsed time after the case cover a case that goes through it.
- The gate-bypass property starts from inputs that fail the gate and requires that no generated mutation exits 0 unless it removes the finding itself, by a rule written in the test: no finding, or a finding that is not a new P1, or (for git's answers) a changed file whose line 4 the patch leaves as it was and whose base file holds the same covered text at the line the patch maps it to. Git's status letters are mutated to any value, unknown ones included. The test file shows that the property fails against stand-ins that let a bypass through.
- The inventory is a table, `INVENTORY` in the test file. It lists every function, method and lambda in every Python file `git ls-files` lists, except under the top folders `tests/` and `deploy/` (a dot-folder, `build/`, `dist/` and `node_modules/` count when a file in them is tracked). It is found by parsing the source: a nested function is `outer.<locals>.inner`, a lambda is named for what it is assigned to or `<lambda line N>`. Module-level code outside any function is not in the table. Each entry is one of four kinds. `fuzzed by <test name>`: that test exists, and a test checks that the generated cases call the function. `reads no untrusted input: <reason>`. `deferred to F-5.7 (...)`: the GitHub App's inputs, allowed only in `app.py`, `job_store.py`, `queue_maintenance.py`, `job_payload.py`, `worker.py`, `manage_jobs.py` and `analyzers/triage.py:changed_lines`. `not fuzzed, no planned item yet: <reason>`: a reader no roadmap item fuzzes (today `verify_docker_sandbox` and `_confirm_container_cleanup`). **Deferred and not-planned entries are NOT fuzzed yet and never count as safe.** The inventory test prints them as the list F-5.7 starts from. A function or lambda missing from the table, or an entry whose function is gone, fails the inventory test and names it. A second guard flags a function that calls or refers to a reading name (`READING_NAMES`: `open`, `Path.read_text`, `linecache.getline`, `fileinput.input`, `os.read`, `sqlite3.connect`, `subprocess.run`, `sys.stdin` and the like, found through aliases, assignments and `getattr` with a constant name). Such a function may not be marked `reads no untrusted input` unless it is in `NOT_INPUT_THOUGH_THEY_READ`, which holds: `scan_repo.py:folder_handle`, `staged`, `read_back` (the output files the person running the scan named), `scan_repo.py:has_other_name` (it walks the scanned repository only to compare file identities and can only refuse a write), `analyzers/semgrep_runner.py:_spaced_interpreter` and `_launcher_is_usable` (the installed scanner's launcher), and `check_lock.py:main` (the lock file the person running it names). When you add a function, add its entry; a function that reads git output, scanner output, a SARIF report, stored values or scanned source bytes needs a generated case that reaches it.
- The new tests need no raised process limit: `python -m pytest -q tests/test_parser_fuzz.py` passes under `ulimit -u 256`.

##### Layout

| Path | Contents |
|---|---|
| `app.py` | Webhook service and scan pipeline |
| `analyzers/` | Semgrep runner, triage and the optional SQLite finding store |
| `trusted_rules.py` | The 41 service-owned rules |
| `scan_repo.py` | Command-line scan of a whole repository, or of what changed since a git ref (`--base`) |
| `action.yml`, `requirements-cli.txt` | GitHub Action, and the scanner-only install it and the command line use |
| `pyproject.toml` | The command line as the package `sast-triage`, for a local build; not published to any index |
| `rules/` | Extra Semgrep rule packs for manual scans; the service does not load them |
| `worker.py`, `job_store.py` | Durable mode: SQLite queue and separate worker |
| `tests/` | Offline regression suite; `tests/fixtures/project` is the `make selfcheck` fixture, and `tests/package_check.py` runs only as `make package-check` |
| `deploy/` | Prepared deployment design, runbooks and evidence |
| `docs/branch-protection/` | Branch protection that makes the check required, for a repository that uses the App |
| `docs/decisions/` | Decision records, one numbered file per decision |
| `docs/go-live-checklist.md` | The evidence checklist for a durable-mode deployment; every row starts as `NOT_RUN` |
| `.github/workflows/ci.yml` | `make check` on Python 3.11–3.14, and the GitHub Action self-test |
