# How triage works

sast-triage ranks each finding, labels it new or pre-existing, and fails the gate only on new P1
findings. The command line, the GitHub Action and the GitHub App all work this way.

## Priorities

| | Meaning | When new |
|---|---|---|
| **P1** | High or critical severity in runtime code | Fails the gate |
| **P2** | High or critical in test code, or medium in runtime code | Reported; a warning on the Check Run |
| **P3** | Everything else | Reported; a notice on the Check Run |

Rule severity ERROR is high and WARNING is medium. A rule that rates its own confidence or likelihood
`LOW` drops one level.

## New or pre-existing

A finding is new if it covers a line the pull request (or, from the command line, the changes since
`--base`) added or changed.

A finding on untouched lines is new too when the file didn't have it before. The base version of a
changed file is scanned too, so editing one line can't slip in a finding on another. Only files with a
finding on untouched lines need it, so most pull requests are scanned once.

Such a finding is pre-existing only if the base version had the same rule and line text on the line it
came from, found through the diff. Lines added above it move it, and it stays pre-existing. The same text
on another line of the base version is a different finding.

For example, changing `const cmd = 'ls'` to `'ls ' + req.query.dir` makes the untouched `exec(cmd)` below
it a new P1.

Pre-existing findings are still reported, as notices.

Edge cases:

- No diff for a file (too large or unreadable): every finding in it counts as new.
- Base version missing, over 1 MiB or not scannable: every finding in the file counts as new.
- Renamed with no changes: unchanged.
- Renamed or copied from test code to runtime code: every finding counts as new, since its priority went
  up.

A full scan, with no `--base`, has no diff, so every finding counts as new.

## Test code

Test code follows pytest, Django and JavaScript naming:

- Any language: a `test` or `tests` folder, or a `test_*` name.
- Python also: `*_test.py` or `tests.py`.
- JavaScript and TypeScript also: a `__tests__`, `spec`, `specs`, `e2e` or `cypress` folder, or a
  `*.test.*` or `*.spec.*` name.

`conftest.py` always counts as runtime code.

## Gate

The gate fails only when a finding is both new and P1. Scanner errors and partial results also fail it.
Only a complete scan can pass.

Findings below a severity floor set with `PRSEC_SEMGREP_MIN_SEVERITY` are dropped before triage, so they
never reach the gate. By default it drops nothing: see [Severity floor](github-app.md#severity-floor).

## Limits

The README's [Scope and limits](../README.md#scope-and-limits) say what triage can't see: rules match
within one file, new is judged file by file, and size limits fail closed.

## Imported SARIF reports

`analyzers/sarif_import.py` reads a SARIF 2.1.0 report from another scanner, such as Semgrep
(`semgrep --sarif`) or CodeQL, into the same findings the Semgrep scan produces, so they can be labelled,
ranked and gated the same way. Only the command line reads reports (`--import-sarif`, see
[Imported reports](command-line.md#imported-reports)); the GitHub Action and the GitHub App read none.
The command line, the GitHub App and imported reports all label findings through one function,
`analyzers/triage.py`'s `label()`.

A report is read whole or refused. Breaking any rule below makes it malformed, and a malformed report
yields no findings, never part of a list.

### What is read

- A result is a finding when its `kind` is `fail` or missing. `pass`, `review`, `open`, `notApplicable`
  and `informational` results are not findings; any other kind, or a `kind` that is not a string, such as
  `null` or a list, is malformed.
- Suppressed results still count, so a `nosemgrep` comment in the scanned code never hides a finding.
- Rule: `ruleId` (or `rule.id`; if both are given they must match), looked up by id in
  `tool.driver.rules` and `tool.extensions[].rules`. An id listed twice is malformed. When the run lists
  any rules, the id must name one of them, exactly. A rule index, `ruleIndex` or `rule.index` (`-1` means
  none), must be a whole number and name that same rule: in `tool.driver.rules`, or in the extension that
  `rule.toolComponent.index` gives. Two indexes that differ, an index that names another rule or none, and
  a `rule.toolComponent` without a valid extension index are malformed. Only a run that lists no rules may
  have results whose ids name none.
- Message: `message.text`, also used as the title.
- Location: the first entry of `locations`, and every entry must be a valid file location (below).
  Lines are `region.startLine` and `region.endLine`, or the start line when the end is missing. Both must
  be whole numbers, at least 1, with the end not before the start.
- CWE from the rule's tags: CodeQL's `external/cwe/cwe-079` and Semgrep's `CWE-79: ...` both become
  `CWE-79`; several are joined as `CWE-79, CWE-116`. OWASP from Semgrep's `OWASP-A03:2021 - ...` tags.
- `tool` is the run's `tool.driver.name`, and `fingerprint` is the result's `partialFingerprints` value
  (with several, the one under the first key in sorted order), or none.
- `fingerprint` never decides a label: the command line replaces it with sast-triage's own fingerprint
  of the lines the finding covers, so a base finding with the same `partialFingerprints` value on other
  lines does not make a new finding pre-existing.
- The repository is the runs' `versionControlProvenance` `repositoryUri`, compared without case, a
  trailing `/` or `.git`. Runs that name different repositories are malformed.
- A string holding an unpaired surrogate escape such as `\ud800` is malformed.
- Fixes, confidence and likelihood are not imported, so a rule's precision never lowers a priority.
- A run must have a `results` list; a missing one means the tool did not finish. A run whose `invocations`
  report `executionSuccessful` other than `true`, or a `toolExecutionNotifications` entry with level
  `error`, is a failed scan, and a failed scan is malformed. A notification's level must be `none`,
  `note`, `warning` or `error`, or missing (`warning`); any other value or type is malformed. A run with an
  empty `results` list has no findings.

### File locations

A location's `uri` must be a relative path inside the repository. It is percent-decoded exactly once, as
UTF-8, and every check below applies to the decoded path, so `%2e%2e/x.js` and `C%3A/x.js` are refused
like `../x.js` and `C:/x.js`. A `%` not followed by two hex digits, or bytes that are not UTF-8, are
malformed.

- No empty segment: no leading `/` (an absolute or `//host` path), no trailing `/`, no `a//b`.
- No segment that ends in `.` or a space, which refuses `.` and `..` and names such as `.. ` that Windows
  may trim into them.
- No colon, which refuses every scheme (`file:`, `https:`), Windows drive (`C:/x.js`), drive-relative
  path (`C:x.js`) and file stream.
- No backslash, which refuses Windows separators, rooted paths and UNC paths (`\\server\share`).
- No `?` or `#` as written in the `uri`, which would start a query or fragment. Percent-encoded, either is
  part of a name.
- No control, terminal escape or bidirectional formatting character.
- A `%` followed by two hex digits after decoding is part of the name, but the path must also pass these
  same checks as each further decode would read it, up to five forms in all, and have no such `%` left in
  the last. So a path encoded twice (`%252e%252e`) is refused rather than read as a name that a second
  decode would turn into `..`.
- `uriBaseId` is missing or `%SRCROOT%`, the repository root whatever path the report declares for it, or
  another name declared in the run's `originalUriBaseIds` with a relative `uri` ending in `/` that passes
  the same checks and is based on nothing or on `%SRCROOT%`. Any other value, `null` included, is malformed.

The path that is returned is relative, uses `/`, and stays inside the repository under POSIX and Windows
rules alike.

The rule id, message, tool name and fingerprint may not hold control, terminal escape or bidirectional
formatting characters either. Error messages name the run and result number and never repeat the report's
text.

### Severity

One table, in `analyzers/sarif_import.py`, gives each imported result a severity; the
[priorities](#priorities) above then apply as for any other finding.

A rule's `security-severity` property decides first. CodeQL writes it as a string such as `"7.8"`; a JSON
number works too. The thresholds follow GitHub's
[SARIF support for code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)
page:

| `security-severity` | Severity |
|---|---|
| 9.0 to 10.0 | CRITICAL |
| 7.0 to 8.9 | HIGH |
| 4.0 to 6.9 | MEDIUM |
| 0.1 to 3.9 | LOW |

A score between two rows, such as 3.95, takes the lower row. A score below 0.1, such as `0.0`, `0` or
`0.00`, means no security severity, as on GitHub: the level decides, exactly as when the property is
absent, so `0.0` on a rule at level `error` is HIGH. Anything else in `security-severity` (above 10, below
0, text that is not a number, `NaN`) is malformed.

Without a security severity, the result's `level` decides, or else the rule's
`defaultConfiguration.level`, or else `warning`, SARIF's default, which also applies to a result in a run
that lists no rules. Semgrep's SARIF puts its rule severity there: ERROR is `error`, WARNING is `warning`
and INFO is `note`, so an imported Semgrep finding gets the severity its own scan would give.

| Level | Severity |
|---|---|
| `error` | HIGH |
| `warning` | MEDIUM |
| `note` | LOW |
| `none` | LOW |

Any other level, including `ERROR` in capitals, `null`, a number or a list, is malformed. So a Semgrep
rule at level `error` and a CodeQL rule with `security-severity` 7.8 are both HIGH, and both are P1 in
runtime code.

sast-triage's own SARIF file (`--sarif`, a run whose `tool.driver.name` is `sast-triage`) keeps each
finding's priority in the result's `properties.priority`, and its level only says how to show the finding:
a pre-existing P1 is a `note`. Read back, that priority decides: P1 is HIGH in runtime code, P2 is HIGH in
test code and MEDIUM in runtime code, and P3 is LOW, so each finding gets the priority it was written
with. A missing priority, any other value, and a P1 in test code leave the level to decide as above.

### Limits

Reading takes time in proportion to the report's size. Going over a limit makes the report malformed.

| Limit | Value |
|---|---|
| Report size, in bytes | 16 MiB |
| Nesting of objects and arrays | 64 |
| Runs | 20 |
| Results, in all runs together | 100,000 |
| Rules, in all runs and tool components together | 10,000 |
| Characters in any string or object key | 65,536 |
| Digits in any integer | 15 |

The report must be UTF-8 without a byte order mark, and valid JSON without `NaN`, `Infinity`, numbers out
of range or an object that repeats a key.
