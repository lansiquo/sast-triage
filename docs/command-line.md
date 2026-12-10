# Command line

The [README](../README.md#command-line) has the setup. This page covers every option, the output files,
the files a scan skips, the package build and the exit codes.

## Setup

- Requires Python 3.11–3.14.
- `requirements-cli.txt` installs only Semgrep (pinned to the tested 1.79.0) and certifi.
- Set `SEMGREP_BIN` to use another Semgrep.
- Leave `PRSEC_SEMGREP_MIN_SEVERITY` unset. If set, findings below that severity are dropped before
  triage, so they are never reported and can't fail the gate: see
  [Severity floor](github-app.md#severity-floor).
- A scan needs no GitHub account, token or network.

## Options

```text
scan_repo.py DIRECTORY [--base REF] [--json] [--markdown FILE] [--sarif FILE] [--timeout SECONDS] [--github-annotations] [--store FILE --repository NAME]
scan_repo.py DIRECTORY --import-sarif FILE [--base REF --base-sarif FILE] [--json] [--markdown FILE] [--sarif FILE] [--github-annotations] [--store FILE --repository NAME]
scan_repo.py DIRECTORY --store FILE --repository NAME (--accept-risk FINDING --until DATE --reason TEXT --actor NAME | --revoke-risk FINDING --reason TEXT --actor NAME | --adopt-baseline RUN --actor NAME | --list-findings [--json])
```

| Option | Effect |
|---|---|
| none | A full scan: every supported file is scanned and every finding counts as new, also those an existing codebase already had |
| `--base REF` | Scans only the files changed since the merge base of `REF` and `HEAD`, and labels each finding as for a pull request: see [How triage works](triage.md) |
| `--json` | Prints the result as JSON instead of the report |
| `--markdown FILE` | Also writes the Markdown summary to `FILE`. It is written only when the scan issues a result (exit status 0 or 1): a scan that stops with exit status 2 creates no file and leaves an existing file with its old content, apart from the cases under [Exit codes](#exit-codes) |
| `--timeout SECONDS` | Limits each Semgrep run, and separately all the rest of the run's work, to `SECONDS`, a whole number of 1 or more (default: 300): see [Time limit](#time-limit) |
| `--sarif FILE` | Also writes the findings as a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) file |
| `--import-sarif FILE` | Triages the findings of a SARIF report instead of scanning: see [Imported reports](#imported-reports). Repeat it for several reports |
| `--base-sarif FILE` | With `--import-sarif` and `--base`, a report of the base version. Repeat it for several reports |
| `--store FILE`, `--repository NAME` | Also records the run and each finding's lifecycle (first seen, fixed, reintroduced) in the SQLite file `FILE`, under the repository name `NAME`; `DIRECTORY` must be the top folder of a git work tree. See [Finding store](store.md) |
| `--accept-risk FINDING --until DATE --reason TEXT --actor NAME` | Instead of scanning, records that `NAME` accepts the risk of stored finding `FINDING` until the start of `DATE` (UTC), for `TEXT`. `DATE` must be at most 365 days after now. Until then, runs of its scope report it as pre-existing. See [Accepted risk](store.md#accepted-risk) |
| `--revoke-risk FINDING --reason TEXT --actor NAME` | Instead of scanning, ends every active accepted risk of stored finding `FINDING`, recording who revoked it, when and why. The next run treats the finding as if it never had an accepted risk. See [Revoke an accepted risk](store.md#revoke-an-accepted-risk) |
| `--adopt-baseline RUN --actor NAME` | Instead of scanning, adopts complete run `RUN` as the baseline: later full scans report the findings it saw as pre-existing. See [Baseline](store.md#baseline) |
| `--list-findings` | Instead of scanning, lists each open stored finding with its age, due time and overdue status. See [Age and due time](store.md#age-and-due-time) |
| `--github-annotations` | Also prints, after the report, one GitHub Actions [workflow command](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) per finding, which GitHub shows as an annotation on the workflow run and on the pull request's files |

## SARIF and annotations

The SARIF file and the annotations follow the Check Run's levels:

- `error` (`::error`) for a new P1.
- `warning` (`::warning`) for a new P2.
- `note` (`::notice`) otherwise.

Apart from the errors under [Exit codes](#exit-codes), neither option changes the exit status or the rest
of the output.

**SARIF.** The file has one result per finding, in the same order as `--json`. Each result has the
finding's rule ID, path, lines, fingerprint, priority, new or pre-existing label and CWE, so GitHub code
scanning and other SARIF tools can read it. Each character of a path that a URI path does not allow as it
is, such as `%`, `?`, `#`, a space or a non-ASCII letter, is percent-encoded in the result's `uri`, so a
reader that decodes the URI once gets the file's own name, and `--import-sarif` reads the file back with the
same findings and priorities ([severity of imported reports](triage.md#severity)). It is written only when
the scan issues a result (exit status 0 or 1). A scan that stops with exit status 2 writes nothing and
leaves an existing file untouched.

**Annotations.** At most 200 commands are printed, P1 first. GitHub itself
[currently shows](https://github.com/actions/toolkit/blob/main/docs/problem-matchers.md#limitations) no
more than 10 errors, 10 warnings and 10 notices from one step, so the report above the commands stays the
full list. `scan_repo.py tests/fixtures/project --github-annotations` ends with one line for each of the
fixture's two findings. The first:

```text
::error file=tests/fixtures/project/server.js,line=2,endLine=2,title=[P1%2C new] eval() runs code built at runtime (possible code injection)::eval() runs code built at runtime (possible code injection)%0ARule: js-dangerous-eval, CWE-95
```

`file` is `DIRECTORY` (in the Action, the `path` input) joined with the finding's path. Run the command
from the repository root, or give an absolute `DIRECTORY`, so the annotations land on the files. Text is
escaped so that a file name can't add a command of its own;
[ARCHITECTURE.md](../ARCHITECTURE.md#security-controls) says how.

## Imported reports

`--import-sarif FILE` reads a SARIF 2.1.0 report from Semgrep (`semgrep --sarif`) or CodeQL and gives
its findings the same new or pre-existing labels, P1 to P3 priorities, gate and exit status as a scan.
Nothing is scanned; `--timeout` limits reading the reports and labelling their findings.

```bash
scan_repo.py . --import-sarif semgrep.sarif --import-sarif codeql.sarif                        # every finding is new
scan_repo.py . --import-sarif head.sarif --base origin/main --base-sarif base.sarif             # changes since main
```

- `DIRECTORY` is the checkout the report was made from. Each file a finding names must be a regular file
  there, not a symbolic link or reached through one, and at most 1 MiB, whether or not it changed since
  `--base`: a path that names no such file stops the import before unchanged files are left out.
- Without `--base`, every finding is new.
- With `--base`, `--base-sarif` is required: a report of the base version, best made at the merge base.
  Only findings in files changed since the merge base are triaged, as a scan only scans those; `--json`
  counts the others in `findings_left_out`. A finding on unchanged lines is pre-existing only if a base
  report has it with the same tool and rule, on the line the diff says it came from, covering the same
  text. The report's `partialFingerprints` values are never compared: sast-triage fingerprints the lines
  itself, from the checkout and from the merge base read with git.
- Each report is read whole or refused, with the rules and limits in
  [Imported SARIF reports](triage.md#imported-sarif-reports). Reports that name different repositories in
  `versionControlProvenance` are refused.
- `--json` adds `reports`, `base_reports` and `findings_left_out`, and gives `rules` as `null`.

## Time limit

`--timeout SECONDS` (default: 300) limits each Semgrep run. It also limits, together, all the rest of the
run's work: reading `--import-sarif` and `--base-sarif` reports, listing the files and the changes since
`--base`, reading base versions, fingerprinting and labelling the findings. Each git command it runs also
stops after 120 seconds. A run that takes longer than `--timeout` stops with exit status 2 and one line,
`error: the run took longer than --timeout SECONDS seconds, no result issued.`, and writes no file and
nothing to the store. The limit needs the interval timers of Linux and macOS. A `--timeout` that is not a
whole number of 1 or more, such as `0`, `-5` or `abc`, is a usage error: the run stops with exit status 2
before it scans anything.

## Skipped files

A full scan skips files in `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, `dist`, `build`, `coverage`,
`.venv`, `venv` and `__pycache__` folders, and minified `*.min.js`, `*.min.mjs` and `*.min.cjs` files.
It also skips Python packages under any folder name: every folder with a `pyvenv.cfg` file (a virtual
environment, such as `sast-venv`) and every `site-packages` or `dist-packages` folder, including the
directory you scan. In a git work tree this rule skips only untracked files: it never skips a tracked
file, so a committed `pyvenv.cfg` can't hide committed code. When nothing is left to
scan, the report says why and the gate passes, as it does when there are no files.

When the directory is in a git work tree, a full scan reads only the files that
`git ls-files --cached --others --exclude-standard` lists: tracked files, even if a `.gitignore` pattern
matches them, and untracked files git does not ignore. A folder git ignores, such as an untracked build
output, is not scanned; a submodule or nested repository is not either. If git fails, the scan stops with
exit status 2. Outside a work tree every other folder is read.

Every git command reads one repository: the work tree's whose top folder is the nearest of `DIRECTORY` and
the folders above it with a `.git` (a folder, or the `.git` file of a linked work tree or a submodule).
sast-triage finds that folder itself and names it to git with `--git-dir` and `--work-tree`, so files in the
scanned folders never become the repository git reads, whatever they hold, and `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_INDEX_FILE` and git's other variables that name a repository, index or object store are not passed on.
`--base` outside a work tree stops with exit status 2. No setting in the checkout's git config can start a
fetch or another program: an empty `GIT_ALLOW_PROTOCOL` allows no transport, `GIT_NO_LAZY_FETCH=1` also stops
a partial clone's lazy fetch where git reads it, and fsmonitor, external diff and text conversion are off.
Semgrep runs git in its own folder of copied files and in its installed package folder. sast-triage sets
`GIT_DIR` to the null device for Semgrep, so git looks in no folder for a repository and every git command
Semgrep runs finds none, whatever the path of those folders or of `TMPDIR`.

Symbolic links are never followed. A link with a Python, JavaScript or TypeScript file name (whatever it
leads to, or if it leads nowhere), a link to a folder, a link loop (a link that leads back to itself, which
might be a folder) and a file reached through a linked folder are skipped and named with the reason
`symbolic link`. A source file whose path can't be checked, such as one behind a link loop, in a folder that
can't be searched or with a name too long for the file system, is skipped and named with the reason
`cannot be checked` and the error. Whatever error the file system gives, the file is never read and never
left out without being named.

The report, the Markdown summary and `--json` (`skipped_paths`, each with a `reason`) name what these rules
left out, for example `Skipped: sast-venv/ (virtual environment), 3 paths git ignores.` The scanned
directory is named `./`, and a folder whose tracked files were scanned is marked `untracked files only`.

With `--base`, changed files in `vendor`, `dist`, `build` and `coverage` are scanned too, as the GitHub
App scans them. Changed files it still skips are listed. A changed Python, JavaScript or TypeScript file
that is a symbolic link, is reached through one or can't be checked (a link loop, a folder that can't be
searched, a name over the file system's limits, any other file-system error) is never skipped: the scan stops with exit status 2 and names it with the reason, as the GitHub App's check fails on it. A `--base` ref that names more than one ref, such as a
tag `origin/main` beside the remote-tracking branch `origin/main`, also stops the scan with exit status 2;
give the full name, such as `refs/remotes/origin/main`, which is what the GitHub Action passes for a pull
request. The project's git diff helpers are not used.

## Install as a package

The README's [package steps](../README.md#install-as-a-package-local-build) build and install a
`sast-triage` command. The package is not published to PyPI or to any other index, so
`pip install sast-triage` does not install this project.

- `sast-triage` takes the arguments of `python scan_repo.py`, prints the same report and exits with the
  same status. Its usage and error text name `sast-triage` instead of `scan_repo.py`.
- Only the first command downloads anything: setuptools, the build backend.
- The wheel holds only the command line, not the GitHub App or its worker.
- It installs its modules under the names `scan_repo`, `trusted_rules` and `analyzers`, so use a virtual
  environment of its own, as the README does.

[CONTRIBUTING.md](../CONTRIBUTING.md#package-build) covers the build and `make package-check`, which tests
it.

## Exit codes

| Code | `scan_repo.py`, `sast-triage` and the GitHub Action |
|---|---|
| 0 | The gate passes: no new P1 finding, or nothing to scan |
| 1 | The gate fails: at least one new P1 finding |
| 2 | Usage, git or scanner error, such as a missing directory, a `--timeout` that is not a whole number of 1 or more, `--github-annotations` with `--json`, a `--base` ref that is not a commit in the checkout, has no merge base with `HEAD` (the error says what to fetch) or names more than one ref, a changed source file that is a symbolic link or can't be checked (such as a name too long for the file system) with `--base`, a folder that can't be read, an incomplete scan, a run that takes longer than `--timeout`, a `--markdown`, `--sarif` or `--store` file that is a symbolic link, is reached through one in `DIRECTORY`, is not a regular file or has another name in `DIRECTORY` (a hard link), a `--markdown` or `--sarif` destination that can't be written or is the `--store` file, an input report, a file the run reads or the other output, a `--store` that can't be used or refuses a decision (see [Finding store](store.md#failures)), or with `--import-sarif`: a report that is not a regular file, is over 16 MiB or is malformed, reports that name different repositories, `--base` without `--base-sarif`, or a finding in a file that is missing, a symbolic link or over 1 MiB |

With exit status 2 no result is issued:

- No report or workflow command is printed.
- No `--markdown` or `--sarif` file is created, and an existing one keeps its old content.
- The Action adds no summary.

Before any work, a `--markdown` or `--sarif` file is refused, with exit status 2 and one line, when it is
the `--store` file, an `--import-sarif` or `--base-sarif` report, the other output, a file in `DIRECTORY`'s
`.git` folder or a Python, JavaScript or TypeScript file under `DIRECTORY`; with `--import-sarif`, also a
file a report names. Files are compared by their real paths and by identity (device and inode), so another
spelling or a hard link is the same file. Nothing is written and the store is unchanged.

The same check refuses a `--markdown`, `--sarif` or `--store` file that:

- is a symbolic link, whatever it leads to, and also when it leads nowhere: no file is created through it;
- is reached through a folder that is a symbolic link in `DIRECTORY`, the tree being scanned. A folder link
  outside `DIRECTORY`, such as `/tmp` on macOS, is the operator's own and is followed;
- is not a regular file, such as `/dev/stdout`, a named pipe or a device: the error says `not a regular file`;
- has another name in `DIRECTORY` (a hard link to a file there).

A `--store` whose SQLite journal name (the store's name with `-journal`, `-wal` or `-shm` added) is a
symbolic link is refused too. A new store is created with mode 0600, and SQLite gives its journal the
store's permissions.

Both files are written whole to a temporary file beside the destination, as named, then renamed onto that
name, so a write that fails partway, for example on a full disk, leaves the old file as it was and no
temporary file. The temporary has one name for each destination, so a run that is killed while writing
leaves at most one, and the next run to that destination removes it first. A new SARIF file has mode 0600,
and an existing one is replaced by one with mode 0600. A new Markdown file has mode 0666 less the umask,
and an existing one keeps its mode. The Markdown file is renamed into place first, then the SARIF file. If that rename fails, for example because the destination is another user's file in a sticky
folder such as `/tmp`, the Markdown file is removed if the scan created it, or its old content is written
back.

Each file is written only into the folder that was checked. Before any work, the run opens the
destination's folder one name at a time from `/`, each relative to the one before and never through a
link, and keeps that folder open until it ends. The temporary file is created, written, synced and renamed
onto the destination through that open folder, never by its path. Just before the rename, the run checks
again through the same open folder that the folder's path still leads to it without a link, and that the
destination is still the file it checked, or still absent. If not, it stops with exit status 2 and one
line, such as `error: --sarif FILE is in a folder that changed during the run, no result issued.`, and
writes nothing. What is not guaranteed: a folder swapped after that last check still gets the file, but in
the folder that was checked, not where its path now leads; and another program that can write in the
destination's folder can still change the file after the run. Writing through an open folder needs Linux
or macOS. Where it is not available, such as on Windows, a `--markdown`, `--sarif` or `--store` file is
refused before any work with exit status 2 and one line.

A destination that can't be written, such as one in a missing folder, a folder or a name that is too
long, stops the run with one line, `error: could not write the SARIF file FILE: REASON, no result issued.`
(or the Markdown file), and neither file is created or changed.

One case is not undone. If the scan can't read the existing Markdown file (no read permission), or
removing a new one or writing the old content back fails, the Markdown destination is left changed, and a
second `error:` line names it.
