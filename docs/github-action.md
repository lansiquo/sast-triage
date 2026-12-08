# GitHub Action

The [README](../README.md#github-action) has the workflow steps, the inputs table and an example job that
uploads to code scanning. This page has the details behind them.

## Inputs

All five inputs are optional.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `base` | `""` | Git ref to compare with. Empty: the pull request's base branch, or a full scan on other events. `none`: always a full scan |
| `timeout` | `""` | Scanner time limit in seconds, a whole number of 1 or more, passed as `--timeout`. Any other value stops the step with exit status 2 before the scan. Empty: the default of 300 seconds |
| `sarif` | `""` | File to also write the findings to, passed as `--sarif`. A relative path is relative to the workspace. Empty: no SARIF file |
| `annotations` | `"false"` | `"true"` adds `--github-annotations`. `"false"` adds nothing. Any value other than `"true"` or `"false"`, an empty one included, stops the step with exit status 2 before the scan |

The checkout needs `fetch-depth: 0`, so the base branch's history is there to diff against.

## What the step does

- It fails when the gate fails, and it adds the summary to the job summary.
- It installs only the packages in `requirements-cli.lock`, each pinned by version and hash, with the
  runner's Python. See [Pinned dependencies](#pinned-dependencies).
- It uses no token and no other actions.
- Annotations need no added permission.
- It reads `PRSEC_SEMGREP_MIN_SEVERITY` from the workflow's environment. Leave it unset: findings below
  that severity are dropped before triage and can't fail the gate. See
  [Severity floor](github-app.md#severity-floor).

## Pin a version

Pin a release tag such as `@v2.6.5`, or a full commit SHA for the strictest supply-chain safety. Either
way, the step installs the packages that version's `requirements-cli.lock` pins.

A pull request that can edit the workflow can edit this step too. The
[GitHub App](github-app.md) runs outside the repository's workflows.

## Pinned dependencies

`requirements-cli.txt` lists what the scan needs: Semgrep 1.79.0 and certifi. `requirements-cli.lock` pins
every package those resolve to, Semgrep's own dependencies included, by exact version and by the sha256
hash of each of its files on PyPI. The step installs the lock with:

```sh
pip install --require-hashes --only-binary :all: -r requirements-cli.lock
```

- Before pip runs, the step's `check_lock.py` refuses the lock unless it has at least one requirement
  line and every requirement line is `name==version`, with an optional environment marker, followed by
  `--hash=sha256:` values, separated by spaces, and nothing else (no range, wildcard, second requirement,
  URL, path, `-e`, `-r`, `-c` or option), so the guarantee does not depend on the runner's pip version.
- A package with no hash, a hash that does not match, a version that is not pinned with `==`, or a
  dependency the lock does not list stops the install, and the step fails before any scan.
- `--only-binary :all:` installs wheels only, so no source package is built and no build tool is fetched.
- A new release of any of these packages is not installed until a reviewed change updates the lock.

The lock covers Python 3.11 to 3.14 on Linux runners, x86_64 and arm64: on Python 3.11 and 3.12 it
installs 31 packages, and on 3.13 and 3.14 it installs 30, because `ruamel.yaml.clib` is needed only
before 3.13. It also holds the hashes of the macOS wheels, but the Action is not tested on macOS. Windows
runners are not supported: the step runs the virtual environment's `bin/python`.

### Update the lock

Regenerate it with [uv](https://docs.astral.sh/uv/) after any change to `requirements-cli.txt`, and to take
a newer release of a dependency:

```sh
uv pip compile requirements-cli.txt --universal --python-version 3.11 --only-binary :all: \
  --generate-hashes --exclude-newer 2026-11-24T00:00:00Z -o requirements-cli.lock
```

- `--universal` resolves one lock for every Python version and platform, with markers on the lines that
  apply to only some of them.
- `--exclude-newer` makes the result reproducible: the same date gives the same lock. Set it to seven days
  before the update, so a release has been public for a week before the lock can pick it up. The first
  line of the lock records the command and date it was made with.
- Review the version changes in the diff, and check the new lock with an advisory audit such as
  `pip-audit -s osv --no-deps --disable-pip -r requirements-cli.lock`.
- `make test` checks that every lock line has a version and a hash and that the lock satisfies
  `requirements-cli.txt`, with Semgrep at 1.79.0. CI's Action self-test installs the lock for real.

## Upload the SARIF file to code scanning

The Action does not upload the SARIF file. To show the findings in GitHub code scanning, upload it in a
separate step of your own workflow, pinned to a full commit SHA. The job needs these permissions:

- `contents: read` for the checkout.
- `security-events: write` for the upload step.
- `actions: read` for the upload step, only in a private repository.

The README's example job never uploads a stale file:

- The `rm -rf sast-triage.sarif` step leaves nothing at the path. Anything already there is not this
  scan's result.
- The upload step's `if` is false when the scan step was skipped or the file is missing (`hashFiles` is
  then empty). It is true after a failed gate too.
- Use a path the repository does not use, since the `rm` step removes whatever is there.

Paths in the file are relative to `path`. Code scanning reads them from the repository root, which is the
default `path: .`.

The SARIF file's contents and the annotation format are in
[command-line.md](command-line.md#sarif-and-annotations).
