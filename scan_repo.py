"""Full-repository scan: every supported source file, the service-owned rules, the same triage and gate.

Without --base there is no diff, so every finding counts as new. With
--base REF, only the source files changed since REF are scanned, and a finding
is new when it covers a line they added or changed, or when the version of the
file before those changes did not have it, as for a pull request.
The scanned project is only read and parsed by Semgrep: never executed,
imported or installed, and its own Semgrep rules and ignore files are not used.

Exit status: 0 when the gate passes, 1 when it fails (a new P1 finding),
2 on a usage or scanner error (no result is issued).
"""
import os
os.environ['PRSEC_LOAD_DOTENV'] = '0'
import argparse
import errno
import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from analyzers.finding_store import (MAX_ACCEPT_DAYS, StoreError, accept_risk, adopt_baseline, open_findings,
                                     record_run, revoke_risk)
from analyzers.semgrep_runner import (NEW_LEGEND, SemgrepInvocationError, _annotation_level, _severity_floor,
                                      add_fingerprints, ascii_name, is_utf8_name, run_semgrep, summarize_findings,
                                      to_github_annotations)
from analyzers.sarif_import import MAX_BYTES as SARIF_MAX_BYTES, SarifImportError, load_report
from analyzers.triage import (NOT_IN_BASE, PRIORITY_ORDER, ChangedLines, added_lines, gate, is_source_path,
                              is_test_path, label)
from trusted_rules import OFFLINE_RULESET

# Dependencies, build output and VCS metadata. The runner never scans the
# virtualenv and cache folders either, so listing a file there would fail the scan.
EXCLUDED_DIRS = ('.git', 'node_modules', 'vendor', 'dist', 'build', 'coverage',
                 '.hg', '.svn', '.venv', 'venv', '__pycache__')
# Changed files (--base) are scanned in build, dist, vendor and coverage folders too, as the GitHub
# App scans them, so a change can't hide code there. Folders the scanner refuses, installed
# dependencies and minified files are still left out, and the changed files there are listed.
CHANGED_EXCLUDED_DIRS = ('.git', '.hg', '.svn', '.venv', 'venv', '__pycache__', 'node_modules')
# Installed Python packages under any folder name: a virtual environment is a folder with a pyvenv.cfg
# file, and pip installs into site-packages and dist-packages folders. A full scan leaves them out and lists them.
PACKAGE_DIRS = ('site-packages', 'dist-packages')
IGNORED = 'ignored by git'   # the reason given for a path a full scan in a git work tree leaves out
LINKED = 'symbolic link'   # the reason given for a source file or folder a full scan leaves out as a link
MINIFIED = re.compile(r'\.min\.[cm]?js$')
MAX_FILE_BYTES = 1024 * 1024   # the runner's per-file limit
RULE_COUNT = len(re.findall(r'^  - id: ', OFFLINE_RULESET, re.M))
PASS, FAIL, ERROR = 0, 1, 2


def scannable(path: str, excluded=EXCLUDED_DIRS, any_type=False) -> bool:
    """A supported source file (any file with any_type=True) outside the excluded folders, and not minified."""
    parts = path.split('/')
    return ((any_type or is_source_path(parts[-1])) and not MINIFIED.search(parts[-1])
            and not any(p in excluded for p in parts[:-1]))


class Unchecked(Exception):
    """A file-system call on a scanned or changed path failed. `reason` names the error; `missing` is True when
    the path does not exist (FileNotFoundError)."""

    def __init__(self, reason, missing=False):
        super().__init__(reason)
        self.reason, self.missing = reason, missing


def checked(call, *args):
    """Return call(*args), a file-system call on a scanned or changed path: the one way scan_repo.py makes one.

    Any OSError or RuntimeError (a name too long, a link loop, a folder that can't be searched, an I/O error)
    raises Unchecked, so no such path is ever read as an answer: the caller stops a --base scan with exit status 2
    or lists the path as skipped. Callers use os.stat and os.lstat, not pathlib's is_file(), is_dir() or
    is_symlink(), which return False for some of these errors.
    """
    try:
        return call(*args)
    except (OSError, RuntimeError) as error:
        raise Unchecked(f'cannot be checked: {getattr(error, "strerror", None) or error}',
                        isinstance(error, FileNotFoundError)) from error


def is_mode(path, test, follow=True) -> bool:
    """test(mode) for the file at `path` (os.stat, or os.lstat with follow=False); False when it does not exist.

    Any other error raises Unchecked (checked()).
    """
    try:
        return test(checked(os.stat if follow else os.lstat, path).st_mode)
    except Unchecked as error:
        if error.missing:
            return False
        raise


def unreadable_path(root: Path, path: str):
    """Why the file at `path` under `root` is not read as code, or None.

    Each part of the path is checked without following it: LINKED when one is a symbolic link, and the error's
    text when one can't be checked (a link loop, a name too long, a folder that can't be searched), so such a
    path never raises and is never read as an ordinary file. A missing part gives None: the file is gone.
    """
    file = root
    try:
        for part in path.split('/'):
            file = file / part
            if stat.S_ISLNK(checked(os.lstat, file).st_mode):
                return LINKED
    except Unchecked as error:
        return None if error.missing else error.reason
    return None


def is_work_tree_top(folder: Path) -> bool:
    """A git work tree's top folder, as git finds one: a .git file (a linked work tree or a submodule) or a .git
    folder with a HEAD. A .git that can't be checked raises Unchecked."""
    return is_mode(folder / '.git', stat.S_ISREG) or is_mode(folder / '.git' / 'HEAD', stat.S_ISREG)


def linked_folder(file: Path):
    """For a symbolic link: '/' when it leads to a folder, '' when it can't be followed (a link loop), else None.

    A link that leads to a folder or can't be followed is listed whatever its name; '/' marks a folder.
    """
    try:
        return '/' if is_mode(file, stat.S_ISDIR) else None
    except Unchecked:
        return ''


class DiffError(Exception):
    """git could not produce the diff against the base. `status` is git's exit status when it ran and failed."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def git(root: Path, *args: str, binary: bool = False, strict: bool = False):
    """Run git in the project without external diff drivers, text conversion or pagers.

    Returns its output as text, or as bytes with binary=True (for file contents and the -z list of names).
    With strict=True a warning fails like an error: git still exits 0 when it warns.
    """
    try:
        # The project's own git config must not run anything: no fsmonitor hook, no external diff.
        # --literal-pathspecs: a changed file's name is read as that name, never as pathspec magic or a glob.
        result = subprocess.run(['git', '--literal-pathspecs', '-C', str(root), '-c', 'core.quotepath=off',
                                 '-c', 'core.fsmonitor=', '-c', 'diff.external=', *args],
                                capture_output=True, text=not binary, timeout=120,
                                env={**os.environ, 'GIT_PAGER': 'cat', 'GIT_EXTERNAL_DIFF': ''})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DiffError(f'git failed: {error}') from error
    except UnicodeDecodeError as error:   # text output is decoded strictly, so it never reaches the scan garbled
        raise DiffError(f'git {args[0]} output is not valid UTF-8') from error
    stderr = result.stderr.decode('utf-8', 'replace') if binary else result.stderr
    if result.returncode != 0:
        raise DiffError(stderr.strip() or f'git {args[0]} failed', result.returncode)
    if strict and stderr.strip():
        raise DiffError(stderr.strip())
    return result.stdout


GIT_ESCAPES = {'\a': 'a', '\b': 'b', '\t': 't', '\n': 'n', '\v': 'v', '\f': 'f', '\r': 'r', '"': '"', '\\': '\\'}


def git_quoted(name: str) -> str:
    """`name` as git writes it in a patch header with core.quotepath off.

    In double quotes, C style, when it has a control character, a double quote or a backslash.
    """
    if not re.search(r'[\x00-\x1f"\\\x7f]', name):
        return name
    return '"' + re.sub(r'[\x00-\x1f"\\\x7f]',
                        lambda m: '\\' + GIT_ESCAPES.get(m[0], f'{ord(m[0]):03o}'), name) + '"'


def changes_since(root: Path, base: str, wanted=None):
    """Map each source file changed since `base` (and not deleted) to the lines it added or changed.

    With `wanted` (the files an imported report has findings in), only those files, whatever their type.

    Uses the merge base of `base` and HEAD, the way a pull request is compared,
    and the same rules as the pull request path: a rename with no edits changed
    nothing, a move from test code to runtime code counts as entirely new, and
    a diff that does not parse is unknown (None), so every finding in it is new.

    Also returns each file's path in the base (its old name after a rename;
    a file the changes added has none), and the changed source files that are
    not scanned because they are in a folder in CHANGED_EXCLUDED_DIRS or minified.
    """
    if base.startswith('-'):
        raise DiffError(f'invalid base: {base}')
    # Each lookup exits with status 1 when the history it needs is not in the checkout, most often
    # a shallow clone. Any other git failure keeps git's own message.
    try:
        git(root, 'rev-parse', '--verify', '--quiet', f'{base}^{{commit}}')
    except DiffError as error:
        if error.status != 1:
            raise
        raise DiffError(f'{base} is not a commit in this checkout. Check the ref name, or fetch the base branch '
                        'first (`git fetch`); in GitHub Actions, check out with `fetch-depth: 0`.') from error
    # A name that matches more than one ref (a tag named origin/main beside the branch) resolves by git's
    # order, not necessarily to the branch meant, so git's warning stops the scan.
    try:
        git(root, '-c', 'core.warnAmbiguousRefs=true', 'rev-parse', '--verify', f'{base}^{{commit}}', strict=True)
    except DiffError as error:
        raise DiffError(f'{error}\n{base} may not name the base meant: give the full ref name, for example '
                        'refs/remotes/origin/main.') from error
    try:
        git(root, 'merge-base', base, 'HEAD')
    except DiffError as error:
        if error.status != 1:
            raise
        raise DiffError(f'no merge base was found for {base} and HEAD. A shallow clone leaves out the history '
                        'they share: fetch it with `git fetch --unshallow`, or in GitHub Actions check out with '
                        '`fetch-depth: 0`.') from error
    spec = f'{base}...HEAD'
    # The -z list is bytes, not text: each name is taken exactly as git lists it, or the scan stops.
    listing = git(root, 'diff', '--relative', '--name-status', '-z', '-M', '--no-ext-diff', '--no-textconv', spec,
                  binary=True)
    try:
        fields = listing.decode('utf-8').split('\0')
    except UnicodeDecodeError:
        names = []
        for name in listing.split(b'\0'):
            try:
                name.decode('utf-8')
            except UnicodeDecodeError:
                names.append(ascii_name(name))
        raise DiffError('changed file names that are not valid UTF-8 cannot be scanned: ' + ', '.join(names)) from None
    changed = {}
    previous = {}
    skipped = []
    i = 0
    while i < len(fields) - 1:
        status = fields[i]
        if status.startswith(('R', 'C')):
            old, path = fields[i + 1], fields[i + 2]
            i += 3
        else:
            old, path = None, fields[i + 1]
            i += 2
        if status.startswith('D') or (wanted is not None and path not in wanted):
            continue
        if not scannable(path, CHANGED_EXCLUDED_DIRS, wanted is not None):
            if wanted is not None or is_source_path(path.split('/')[-1]):
                skipped.append(path)
            continue
        if not status.startswith('A'):
            previous[path] = old if old is not None else path
        if old is not None and is_test_path(old) and not is_test_path(path):
            changed[path] = None
            continue
        paths = [old, path] if old is not None else [path]
        patch = git(root, 'diff', '--relative', '-M', '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv',
                    '--dst-prefix=b/', spec, '--', *paths)
        hunks = patch.find('\n@@')
        # A rename's patch must name its new path: `+++ b/<path>` above its hunks, or `rename to <path>` when it
        # has none. Any other patch is not this file's diff, so its changes are unknown.
        if hunks != -1:
            named = f'+++ {git_quoted("b/" + path)}' + ('\t' if ' ' in path else '')   # git adds a tab after a space
        else:
            named = f'rename to {git_quoted(path)}'
        if status.startswith('R') and named not in (patch[:hunks] if hunks != -1 else patch).split('\n'):
            changed[path] = None
        elif hunks == -1:
            changed[path] = ChangedLines() if status.startswith('R') and 'Binary files' not in patch else None
        else:
            changed[path] = added_lines(patch[hunks + 1:])
    return changed, previous, sorted(skipped)


def stage_base(root: Path, base: str, olds, staging: Path):
    """Write the base version of each file in `olds` (base paths) into `staging`; return the ones written.

    The base version is the file at the merge base of `base` and HEAD, read from git. A file that is
    missing there, too large or unsafe to place is left out, so its findings count as new.
    """
    if not olds:
        return set()
    merge_base = git(root, 'merge-base', base, 'HEAD').strip()
    staged = set()
    for old in sorted(olds):
        try:
            target = checked((staging / old).resolve)
        except Unchecked:
            continue
        if not target.is_relative_to(staging) or target == staging:
            continue
        try:
            content = git(root, 'show', f'{merge_base}:./{old}', binary=True)
        except DiffError:
            continue
        if len(content) > MAX_FILE_BYTES:
            continue
        try:
            checked(target.parent.mkdir, 0o777, True, True)
            checked(target.write_bytes, content)
        except Unchecked:
            continue
        staged.add(old)
    return staged


def base_findings(root: Path, base: str, olds, config: str, timeout: int):
    """Scan the base version (stage_base()) of each source file in `olds` and return its findings, fingerprinted.

    Returns None when the base versions cannot be scanned at all. analyzers.triage.label() calls it.
    """
    with tempfile.TemporaryDirectory(prefix='prsec_scan_base_') as temporary:
        staging = Path(temporary).resolve()
        staged = stage_base(root, base, [old for old in olds if is_source_path(old)], staging)
        if not staged:
            return []
        try:
            return add_fingerprints(run_semgrep(sorted(staged), str(staging), config=config, timeout_s=timeout),
                                    str(staging))
        except (SemgrepInvocationError, ValueError, RuntimeError, OSError):
            return None


def imported_base(root: Path, base: str, olds, reported):
    """The base report's findings in the base version (stage_base()) of `olds`, fingerprinted from that version.

    The fingerprint is always sast-triage's own, of the lines each finding covers: a report's
    partialFingerprints never decide whether a finding was in the base.
    """
    with tempfile.TemporaryDirectory(prefix='prsec_import_base_') as temporary:
        staging = Path(temporary).resolve()
        staged = stage_base(root, base, olds, staging)
        return add_fingerprints([f for f in reported if f['path'] in staged], str(staging))


def environment(folder: Path):
    """Why a full scan leaves the folder out as installed Python packages, or None.

    A pyvenv.cfg that can't be checked never leaves the folder out: it is read, and a folder that can't be
    listed stops the scan, while each file in it is checked on its own.
    """
    try:
        if is_mode(folder / 'pyvenv.cfg', stat.S_ISREG):
            return 'virtual environment'
    except Unchecked:
        pass
    return 'installed Python packages' if folder.name in PACKAGE_DIRS else None


def printable(name: str) -> str:
    """A listed name as it is printed: in ASCII (ascii_name) when it is not valid UTF-8."""
    return name if is_utf8_name(name) else ascii_name(name)


def source_files(root: Path):
    """Repository-relative paths of every supported source file, sorted, and the paths left out, with why.

    In a git work tree (the folder or one above it has a .git) the files are the ones
    `git ls-files --cached --others --exclude-standard` lists: tracked files, even if an ignore pattern
    matches them, and untracked files git does not ignore. What git ignores is left out and listed. Outside a
    work tree every folder is read. Either way the EXCLUDED_DIRS folders, minified files and symbolic links are
    left out (a link with a source file name or to a folder, and a file reached through a link, are listed), and
    so are virtual environments and package folders (environment()), the scan root included; in a work tree only
    their untracked files are, so committed content can't hide committed code.
    Returns (files, [(path, reason)]). A folder that can't be listed raises OSError, a .git that can't be checked
    raises Unchecked, and a git failure raises DiffError.
    """
    def unreadable(error):
        raise error   # a folder that can't be listed must not be skipped silently

    found, skipped = [], set()
    if not any(is_work_tree_top(folder) for folder in (root, *root.parents)):
        reason = environment(root)
        if reason:   # the scan root itself: nothing in it is read
            return [], [('./', reason)]
        for directory, folders, files in os.walk(root, onerror=unreadable):   # does not follow linked folders
            kept = []
            for name in folders:
                folder = Path(directory, name)
                try:
                    reason = None if name in EXCLUDED_DIRS else LINKED if is_mode(folder, stat.S_ISLNK, follow=False) \
                        else environment(folder)
                except Unchecked as error:
                    reason = error.reason
                if reason:
                    skipped.add((printable(folder.relative_to(root).as_posix()) + '/', reason))
                elif name not in EXCLUDED_DIRS:
                    kept.append(name)
            folders[:] = kept
            for name in files:   # os.walk lists a link to a folder here when it can't follow it (a link loop)
                path = Path(directory, name)
                relative = path.relative_to(root).as_posix()
                reason = unreadable_path(root, relative)
                if not is_source_path(name) or MINIFIED.search(name):   # listed only if a link to a folder or a loop
                    mark = linked_folder(path) if reason == LINKED and name not in EXCLUDED_DIRS else None
                    if mark is not None:
                        skipped.add((printable(relative) + mark, reason))
                    continue
                try:
                    if not reason and is_mode(path, stat.S_ISREG):
                        found.append(relative)
                except Unchecked as error:
                    reason = error.reason
                if reason:
                    skipped.add((printable(relative), reason))
        return sorted(found), sorted(skipped)
    # The -z lists are bytes, so every name is read exactly as git lists it (os.fsdecode, as os.walk reads it).
    def names(listing):
        return {os.fsdecode(name).rstrip('/') for name in listing.split(b'\0') if name}

    tracked = names(git(root, 'ls-files', '--cached', '-z', binary=True))
    untracked = names(git(root, 'ls-files', '--others', '--exclude-standard', '-z', binary=True))
    ignored = git(root, 'ls-files', '--others', '--ignored', '--exclude-standard', '--directory',
                  '--no-empty-directory', '-z', binary=True)
    holding = {'/'.join(path.split('/')[:depth]) for path in tracked for depth in range(path.count('/') + 1)}
    reasons = {}   # folder ('' is the scan root) -> environment(folder)

    def why(folder):
        if folder not in reasons:
            reasons[folder] = environment(root / folder)
        return reasons[folder]

    for path in sorted(tracked | untracked):
        parts = path.split('/')
        if any(part in EXCLUDED_DIRS for part in parts[:-1]):
            continue
        # A tracked file is always read; an untracked one is left out in a virtual environment or package folder.
        folder = next((folder for folder in ('/'.join(parts[:depth]) for depth in range(len(parts))) if why(folder)),
                      None) if path in untracked else None
        if folder is not None:
            reason = why(folder) + (', untracked files only' if folder in holding else '')
            skipped.add((printable(folder) + '/' if folder else './', reason))
            continue
        file = root / path   # a tracked file may be gone, or replaced by a link or reached through one
        reason, mode = unreadable_path(root, path), 0
        try:
            mode = 0 if reason else checked(os.stat, file).st_mode
        except Unchecked as error:
            reason = None if error.missing else error.reason
        mark = linked_folder(file) if reason == LINKED else None
        if stat.S_ISDIR(mode):   # git lists a submodule or nested repository, not its files
            skipped.add((printable(path) + '/', 'separate git repository'))
        elif reason and (scannable(path) or mark is not None):
            skipped.add((printable(path) + (mark or ''), reason))
        elif scannable(path) and stat.S_ISREG(mode):
            found.append(path)
    inside = None   # the last ignored folder listed: git lists what is in it after it, and it stands for them
    for path in sorted(os.fsdecode(name) for name in ignored.split(b'\0') if name):
        if inside and path.startswith(inside):
            continue
        inside = path if path.endswith('/') else inside
        if not any(part in EXCLUDED_DIRS for part in path.split('/')[:-1]):
            skipped.add((printable(path), IGNORED))
    return found, sorted(skipped)


def skipped_paths(skipped, code=False):
    """The paths a full scan left out, on one line: `sast-venv/ (virtual environment), 3 paths git ignores`.

    Folders of installed packages and symbolic links are named, at most 10 with code=True (the Markdown summary,
    where each name is code, escaped as in skipped_note()); the paths git ignores are counted. --json lists them all.
    """
    folders = [(path, reason) for path, reason in skipped if reason != IGNORED]
    ignored = len(skipped) - len(folders)
    if code:
        named = ['`' + re.sub(r'[\x00-\x1f`|]', '?', path) + f'` ({reason})' for path, reason in folders[:10]]
        if len(folders) > 10:
            named.append(f'{len(folders) - 10} more folders')
    else:
        named = [f'{path} ({reason})' for path, reason in folders]
    if ignored:
        named.append(f'{ignored} path{"s" if ignored > 1 else ""} git ignores')
    return ', '.join(named)


# Control characters, and the two Unicode characters that end a line: all that can break a printed line.
LINE_BREAKING = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]')


def log_safe(text, lines=False, json_text=False):
    """Text that can hold file names of the scanned project, made safe to print where a CI runner reads it.

    GitHub Actions takes a workflow command from an output line that starts with `::name::`, and from
    `##[name]` anywhere in a line. So control characters, line breaks included, become `?` as in
    skipped_note(), and `##[` becomes `#?[`. Every line the scan prints starts with its own fixed text,
    so a name that cannot break the line cannot start one. Other text comes back unchanged.

    lines=True is for an error message of several lines (git's, the scanner's): its line feeds stay,
    and a line that would start with `::` starts with `?` instead.
    json_text=True is for JSON, which has escaped the control characters already: `##[` is written as
    `#\\u0023[`, which decodes to the same string.
    """
    if json_text:
        return text.replace('##[', '#\\u0023[')
    if lines:
        return '\n'.join('?' + line if line.lstrip().startswith('::') else line
                         for line in map(log_safe, text.split('\n')))
    return LINE_BREAKING.sub('?', text).replace('##[', '#?[')


def print_summary(title, findings, conclusion, base=None, baseline=None):
    """One line per triaged finding, then the Check Run's Markdown summary with the gate result."""
    print(f'\n{title}: {conclusion.upper()}')
    for f in findings:
        label = 'new' if f['new'] else 'pre-existing'
        note = '  (line unchanged; not in the base version)' if f.get('new_because') == NOT_IN_BASE else ''
        if f.get('accepted_risk'):
            note += f"  (accepted risk until {f['accepted_risk']['expires_at']})"
        if f.get('baseline_run'):
            note += f"  (in the baseline, run {f['baseline_run']})"
        print(log_safe(f"  [{f['priority']}, {label}] {f['path']}:{f['start_line']}  {f['rule_id']}{note}"))
    print(markdown([{**f, 'path': log_safe(f['path'])} for f in findings], base, baseline))


def markdown(findings, base=None, baseline=None):
    """The Check Run's Markdown summary, with the "new" legend worded for this kind of scan.

    With the store, a full scan against an adopted baseline words the legend for it, and findings with an
    active accepted risk are counted in one more sentence.
    """
    meaning = (f'New: on lines changed since {base}, or not in the file before those changes.' if base
               else f'New: not in the baseline adopted from run {baseline}.' if baseline
               else 'New: every finding in a full scan.')
    accepted = sum(1 for f in findings if f.get('accepted_risk'))
    if accepted:
        meaning += f' Accepted risk: {accepted} pre-existing until the accepted risk expires.'
    return summarize_findings(findings)[1].replace(NEW_LEGEND, meaning)


# Check Run annotation level (analyzers.semgrep_runner) -> SARIF result level.
SARIF_LEVEL = {'failure': 'error', 'warning': 'warning', 'notice': 'note'}


def sarif_document(findings):
    """A SARIF 2.1.0 document: one run of the service-owned rules, one result per triaged finding.

    The results mirror the --json findings in the same order; each reported rule id
    appears once in tool.driver.rules. The result level follows the Check Run
    annotations (new P1 is an error, new P2 a warning, everything else a note).
    """
    rule_ids = list(dict.fromkeys(f['rule_id'] for f in findings))
    results = []
    for f in findings:
        result = {
            'ruleId': f['rule_id'],
            'level': SARIF_LEVEL[_annotation_level(f)],
            'message': {'text': f.get('message') or f.get('title') or f['rule_id']},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': f['path']},
                'region': {'startLine': f['start_line'], 'endLine': f['end_line']}}}],
            'properties': {'priority': f['priority'], 'new': f['new'],
                           'new_because': f['new_because'], 'cwe': f.get('cwe')},
        }
        if f.get('fingerprint'):
            result['partialFingerprints'] = {'fingerprint': f['fingerprint']}
        results.append(result)
    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'sast-triage',
                                      'rules': [{'id': rule_id} for rule_id in rule_ids]}},
                  'results': results}],
    }


def stage_sarif(path: Path, document) -> Path:
    """Write the SARIF document to a temporary file in the destination's directory, and return it.

    The caller renames the complete file into place with os.replace, so a failed write leaves no
    partial artifact. Any OSError (a missing or unwritable directory, a destination that is a
    directory, or a name too long) propagates with the destination untouched, and the temporary is
    removed. Those destinations are refused here, before the --markdown file is written, so that a
    SARIF file that can't be written leaves no summary either.
    """
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
    except (FileNotFoundError, NotADirectoryError):
        pass   # creating the temporary file below reports a missing directory, or one that is a file
    text = json.dumps(document, indent=2) + '\n'
    handle = tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.sarif_', suffix='.tmp',
                                         delete=False, encoding='utf-8')
    temporary = Path(handle.name)
    try:
        with handle:
            handle.write(text)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return temporary


MAX_ANNOTATIONS = 200   # as on the GitHub App's Check Run
# Check Run annotation level (analyzers.semgrep_runner) -> GitHub Actions workflow command.
ANNOTATION_COMMAND = {'failure': 'error', 'warning': 'warning', 'notice': 'notice'}


def workflow_commands(findings, directory):
    """GitHub Actions workflow commands that annotate the findings: the Check Run's annotations, for a runner.

    One line per finding, for the first MAX_ANNOTATIONS findings in the order given (P1 first), each
    with the level and title of its Check Run annotation: `::error` for a new P1, `::warning` for a new
    P2, `::notice` otherwise. `file` is the scanned directory joined with the finding's path, which
    names the file from the workspace when the scan runs there, as the Action's does.

    Every value is escaped the way the runner unescapes it: `%` first, then carriage return and line
    feed, and in a property also `:` and `,`. So no value can end its line, end the properties or add
    one, and each line is exactly one command. log_safe() then treats the line like every other line.
    """
    def escaped(value, is_property=True):
        value = str(value).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        return value.replace(':', '%3A').replace(',', '%2C') if is_property else value

    commands = []
    shown = findings[:MAX_ANNOTATIONS]
    for f, annotation in zip(shown, to_github_annotations(shown)):
        properties = {'file': (directory / f['path']).as_posix(), 'line': annotation['start_line'],
                      'endLine': annotation['end_line'], 'title': annotation['title']}
        message = f"{annotation['message']}\nRule: {f['rule_id']}" + (f", {f['cwe']}" if f.get('cwe') else '')
        commands.append(log_safe(f"::{ANNOTATION_COMMAND[annotation['annotation_level']]} "
                                 + ','.join(f'{name}={escaped(value)}' for name, value in properties.items())
                                 + '::' + escaped(message, is_property=False)))
    return commands


def skipped_note(skipped):
    """For the Markdown summary: the changed files a --base scan left out, so none are skipped silently."""
    if not skipped:
        return ''
    shown = ', '.join('`' + re.sub(r'[\x00-\x1f`|]', '?', path) + '`' for path in skipped[:10])
    more = f' and {len(skipped) - 10} more' if len(skipped) > 10 else ''
    return f'\n\nSkipped changed files (dependency or tool folders, or minified): {shown}{more}.'


MAX_ACTOR, MAX_REASON = 100, 500   # characters in --actor and --reason
# The options that scan, which a store action (--accept-risk, --revoke-risk, --adopt-baseline, --list-findings)
# does not.
SCAN_OPTIONS = ('base', 'markdown', 'sarif', 'github_annotations', 'import_sarif', 'base_sarif')


def record_id(text):
    """A finding or run number of the store: digits only, at most 18 of them, so SQLite can hold it."""
    if not re.fullmatch(r'[1-9][0-9]{0,17}', text):
        raise argparse.ArgumentTypeError(f'not a finding or run number: {log_safe(text)[:40]}')
    return int(text)


def expiry(text):
    """--until DATE: an ISO date, YYYY-MM-DD. The record expires at the start of that day, 00:00 UTC."""
    try:
        if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', text):
            return datetime.strptime(text, '%Y-%m-%d').replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    raise argparse.ArgumentTypeError(f'not a date as YYYY-MM-DD: {log_safe(text)[:40]}')


def plain_text(text, limit):
    """True for non-blank text of at most `limit` characters with no control, format or line-ending character."""
    return (bool(text.strip()) and len(text) <= limit
            and not any(unicodedata.category(c)[0] == 'C' or unicodedata.category(c) in ('Zl', 'Zp') for c in text))


def arguments(argv):
    """The parsed command line, with `root` (the resolved project folder) and `action` added. Usage errors exit 2."""
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('directory', type=Path, help='project to scan')
    parser.add_argument('--json', action='store_true', help='print the triaged findings as JSON instead of the report')
    parser.add_argument('--base', metavar='REF',
                        help='scan only the files changed since this git ref (for example origin/main); '
                             'findings on lines they did not change are pre-existing')
    parser.add_argument('--markdown', type=Path, metavar='FILE', help='also write the Markdown summary to FILE')
    parser.add_argument('--sarif', type=Path, metavar='FILE',
                        help='also write the findings as a SARIF 2.1.0 file')
    parser.add_argument('--timeout', type=int, default=300, metavar='SECONDS',
                        help='scanner time limit (default: 300)')
    parser.add_argument('--github-annotations', action='store_true',
                        help='after the report, also print one GitHub Actions workflow command per finding '
                             '(at most 200), which GitHub shows as annotations; not with --json')
    parser.add_argument('--import-sarif', type=Path, action='append', metavar='FILE',
                        help='triage this SARIF 2.1.0 report (Semgrep, CodeQL) of DIRECTORY instead of scanning it; '
                             'repeat for several reports')
    parser.add_argument('--base-sarif', type=Path, action='append', metavar='FILE',
                        help='with --import-sarif and --base: a report of the base version; repeat for several')
    parser.add_argument('--store', metavar='FILE',
                        help='also record the run and each finding\'s lifecycle in this SQLite file; needs '
                             '--repository and DIRECTORY at the top of a git work tree')
    parser.add_argument('--repository', metavar='NAME', help='with --store: the name the findings are stored under')
    store_action_options(parser)
    args = parser.parse_args(argv)
    store_action_usage(parser, args)
    if args.github_annotations and args.json:
        parser.error('--github-annotations cannot be used with --json: the commands would not be JSON')
    if (args.store is None) != (args.repository is None):
        parser.error('--store and --repository are used together')
    if args.store == '':
        parser.error('--store needs a file name')
    if args.repository is not None and (not args.repository.strip() or LINE_BREAKING.search(args.repository)):
        parser.error('--repository needs a name without control characters')
    try:
        if not is_mode(args.directory, stat.S_ISDIR):
            parser.error(f'not a directory: {args.directory}')
        args.root = checked(args.directory.resolve)
        if args.store is not None and not is_work_tree_top(args.root):
            parser.error('--store needs DIRECTORY to be the top folder of a git work tree: stored paths are '
                         'relative to the repository root')
    except Unchecked as error:
        parser.error(f'{args.directory}: {error.reason}')
    if args.base == '':   # every check below reads an empty ref as "no --base", which would run a full scan
        parser.error('--base needs a git ref; leave out --base for a full scan')
    if args.base_sarif and not (args.import_sarif and args.base):
        parser.error('--base-sarif needs --import-sarif and --base')
    if args.import_sarif and args.base and not args.base_sarif:
        parser.error('--import-sarif with --base needs --base-sarif, the report of the base version')
    return args


def store_action_options(parser):
    """The store actions (F-4.3 to F-4.6): one decision recorded, or the findings listed, without a scan."""
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--accept-risk', type=record_id, metavar='FINDING',
                         help='with --store, --until, --reason and --actor: accept the risk of this stored finding '
                              'until the date, instead of scanning')
    actions.add_argument('--revoke-risk', type=record_id, metavar='FINDING',
                         help='with --store, --reason and --actor: end every active accepted risk of this stored '
                              'finding, instead of scanning')
    actions.add_argument('--adopt-baseline', type=record_id, metavar='RUN',
                         help='with --store and --actor: adopt this complete run as the baseline of full scans, '
                              'instead of scanning')
    actions.add_argument('--list-findings', action='store_true',
                         help="with --store: list the open findings with their age and due time, instead of scanning")
    parser.add_argument('--until', type=expiry, metavar='DATE',
                        help='with --accept-risk: the record expires at the start of this day (YYYY-MM-DD, UTC), '
                             f'at most {MAX_ACCEPT_DAYS} days after now')
    parser.add_argument('--reason', metavar='TEXT',
                        help=f'with --accept-risk or --revoke-risk: why (at most {MAX_REASON} characters)')
    parser.add_argument('--actor', metavar='NAME', help='with --accept-risk, --revoke-risk or --adopt-baseline: '
                                                         f'who decides (at most {MAX_ACTOR} characters)')


def store_action_usage(parser, args):
    """Usage errors of the store actions (F-4.3 to F-4.6), which record a decision or list findings without a scan."""
    def flag(name):
        return '--' + name.replace('_', '-')

    args.action = next((name for name in ('accept_risk', 'revoke_risk', 'adopt_baseline', 'list_findings')
                        if getattr(args, name)), None)
    needs = {'until': ('accept_risk',), 'reason': ('accept_risk', 'revoke_risk'),
             'actor': ('accept_risk', 'revoke_risk', 'adopt_baseline')}
    for option, actions in needs.items():
        if args.action in actions and getattr(args, option) is None:
            parser.error(f'{flag(args.action)} needs {flag(option)}')
        if args.action not in actions and getattr(args, option) is not None:
            parser.error(f'{flag(option)} is used only with {" or ".join(map(flag, actions))}')
    if args.action is None:
        return
    if args.store is None:
        parser.error(f'{flag(args.action)} needs --store and --repository')
    if any(getattr(args, option) for option in SCAN_OPTIONS) or (args.json and args.action != 'list_findings'):
        parser.error(f'{flag(args.action)} does not scan: leave out the scan options')
    if args.actor is not None and not plain_text(args.actor, MAX_ACTOR):
        parser.error(f'--actor needs a name of at most {MAX_ACTOR} characters, without control characters')
    if args.reason is not None and not plain_text(args.reason, MAX_REASON):
        parser.error(f'--reason needs a text of at most {MAX_REASON} characters, without control characters')


def unusable_files(root: Path, files, changed=True, reported=False):
    """The error that stops a scan of `files` (paths under `root`), or None.

    changed=True also refuses a file that is missing, is a symbolic link, is reached through one or
    can't be checked. Any file over the 1 MiB per-file limit is refused. reported=True words the errors
    for the files an imported report names.
    """
    sources, files_named = ('files the reports name',) * 2 if reported else ('changed source files', 'changed files')
    if changed:
        # A link's own text is not the code it leads to, so a changed source file that is a symbolic link,
        # is reached through one or can't be checked, stops the scan, as a link stops the GitHub App's check.
        unreadable, missing = [], []
        for p in sorted(files):
            problem = unreadable_path(root, p)
            try:
                if not problem and not is_mode(root / p, stat.S_ISREG):
                    missing.append(p)
            except Unchecked as error:   # a name too long, or a part of it that is: never a crash
                problem = error.reason
            if problem:
                unreadable.append(f'{p} ({problem})')
        if unreadable:
            return (f'error: {sources} are symbolic links, are reached through one or cannot be checked, '
                    'no result issued: ' + log_safe(', '.join(unreadable)))
        if missing:
            return f'error: {files_named} are missing from the working tree, no result issued: ' + log_safe(
                ', '.join(missing))
    # Semgrep lists a file with such a name as scanned without matching a rule against it.
    not_utf8 = [ascii_name(name) for name in files if not is_utf8_name(name)]
    if not_utf8:
        return 'error: file names that are not valid UTF-8 cannot be scanned, no result issued: ' + ', '.join(not_utf8)
    too_large = []
    for name in files:
        try:
            if checked(os.stat, root / name).st_size > MAX_FILE_BYTES:
                too_large.append(name)
        except Unchecked as error:   # the file changed after it was checked
            return f'error: source file {log_safe(name)} {error.reason}, no result issued.'
    if too_large:
        return 'error: over the 1 MiB per-file scan limit, no result issued: ' + log_safe(', '.join(too_large))
    return None


def scanned(args):
    """Scan the project with the service-owned rules and triage the findings.

    Returns the result for write_outputs() and print_report(), or ERROR.
    """
    root, previous, skipped, left_out = args.root, {}, [], []
    if args.base:
        try:
            changed, previous, skipped = changes_since(root, args.base)
        except DiffError as error:
            print(f'error: cannot diff against {args.base}, no result issued.\n{log_safe(str(error), lines=True)}',
                  file=sys.stderr)
            return ERROR
        files = sorted(changed)
    else:
        try:
            files, left_out = source_files(root)
        except (OSError, DiffError, Unchecked) as error:
            print(f'error: cannot list the project files, no result issued.\n{log_safe(str(error), lines=True)}',
                  file=sys.stderr)
            return ERROR
        changed = dict.fromkeys(files)   # no diff: every file's changes are unknown, so every finding is new
    problem = unusable_files(root, files, changed=bool(args.base))
    if problem:
        print(problem, file=sys.stderr)
        return ERROR
    findings = []
    if files:
        with tempfile.TemporaryDirectory(prefix='prsec_scan_repo_') as temporary:
            config = Path(temporary) / 'rules.yaml'
            config.write_text(OFFLINE_RULESET)
            try:
                findings = add_fingerprints(run_semgrep(files, str(root), config=str(config), timeout_s=args.timeout),
                                            str(root))
            except (SemgrepInvocationError, ValueError, RuntimeError, OSError) as error:
                print(f'error: scan incomplete, no result issued.\n{log_safe(str(error), lines=True)}',
                      file=sys.stderr)
                return ERROR

            def scan_base(olds):
                return base_findings(root, args.base, olds, str(config), args.timeout)

            # Only files with a finding on untouched lines need their base version.
            findings = labelled(args, findings, changed, previous, scan_base if args.base else None)
            if findings is None:
                return ERROR
    return {'findings': findings, 'files': files, 'skipped': skipped, 'left_out': left_out,
            'conclusion': gate(findings) if files else 'neutral'}


def labelled(args, findings, changed, previous, scan_base):
    """analyzers.triage.label(), the labelling path the GitHub App shares, or None when git can't read the base."""
    try:
        findings, base_scanned = label(findings, changed, previous, scan_base)
    except DiffError as error:
        print(f'error: cannot read the base versions from {args.base}, no result issued.\n'
              f'{log_safe(str(error), lines=True)}', file=sys.stderr)
        return None
    if not base_scanned:
        print('warning: the base versions of the changed files could not be scanned, '
              'so every finding counts as new.', file=sys.stderr)
    return findings


def read_report(path: Path):
    """load_report() of one report file named on the command line: a regular file of at most 16 MiB."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
        with open(descriptor, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise SarifImportError('not a regular file')
            data = handle.read(SARIF_MAX_BYTES + 1)
    except OSError as error:
        raise SarifImportError(f'cannot be read: {error.strerror or type(error).__name__}') from None
    return load_report(data)


def imported(args):
    """Triage the findings of the --import-sarif reports, against the --base-sarif reports with --base.

    Same labels, priorities and gate as a scan. With --base, only findings in files changed since the base
    are triaged, as a scan only scans those. Returns the result for write_outputs() and print_report(), with
    `not_changed`, the number of findings left out, or ERROR. Every report is read whole first: one bad report
    issues no result.
    """
    reports, repositories = {}, set()
    for flag, paths in (('head', args.import_sarif), ('base', args.base_sarif or [])):
        reports[flag] = []
        for path in paths:
            try:
                found, repository = read_report(path)
            except SarifImportError as error:
                print(f'error: cannot import {log_safe(str(path))}, no result issued: {error}', file=sys.stderr)
                return ERROR
            reports[flag] += found
            repositories.update([repository] if repository else [])
    if len(repositories) > 1:
        print('error: the reports name different repositories (versionControlProvenance), no result issued.',
              file=sys.stderr)
        return ERROR
    head, root, previous, skipped = reports['head'], args.root, {}, []
    named = {f['path'] for f in head}
    # The report's paths are read in the project: each must be a regular file there, as a scanned file must be,
    # changed or not, so a path that names no file is refused before --base leaves out the unchanged ones.
    problem = unusable_files(root, sorted(named), reported=True)
    if problem:
        print(problem, file=sys.stderr)
        return ERROR
    if args.base:
        try:
            changed, previous, skipped = changes_since(root, args.base, named)
        except DiffError as error:
            print(f'error: cannot diff against {args.base}, no result issued.\n{log_safe(str(error), lines=True)}',
                  file=sys.stderr)
            return ERROR
    else:
        changed = {f['path']: None for f in head}   # no diff: every finding is new
    findings = [f for f in head if f['path'] in changed]
    not_changed = len(head) - len(findings)   # with --base: in files not changed since the base, or skipped
    files = sorted({f['path'] for f in findings})

    def scan_base(olds):
        return imported_base(root, args.base, olds, reports['base'])

    # sast-triage's own fingerprint replaces each partialFingerprints value: only the covered lines' text matches.
    findings = labelled(args, add_fingerprints(findings, str(root)), changed, previous,
                        scan_base if args.base else None)
    if findings is None:
        return ERROR
    return {'findings': findings, 'files': files, 'skipped': skipped, 'left_out': [], 'not_changed': not_changed,
            'conclusion': gate(findings)}


# A full scan is complete for this scope: the same rules and severity floor. A finding seen under other rules is
# never marked fixed by it, since a changed or removed rule, not a fix, may be why it is gone.
SCAN_SCOPE = 'scan, rules ' + hashlib.sha256(OFFLINE_RULESET.encode()).hexdigest()[:16]


def store_scope(args):
    """The scope of this run in the store: imported reports, or the scan's rules and severity floor."""
    if args.import_sarif:
        return 'imported reports'
    floor = _severity_floor(os.getenv('PRSEC_SEMGREP_MIN_SEVERITY'))
    return f'{SCAN_SCOPE}, severity floor {floor or "none"}'


def stored(args, result):
    """Record the run in the --store before any output file is written. Returns ERROR when it can't be recorded.

    Only a full scan is a complete run, which can mark a finding it no longer sees fixed: a --base scan reads only the
    changed files, and sast-triage can't tell whether an imported report covered the whole repository.
    In the same transaction, the store's decisions are read; decided() relabels the findings with them.
    """
    scope, complete = store_scope(args), not (args.base or args.import_sarif)
    try:
        summary = record_run(args.store, args.repository, scope, complete, result['findings'],
                             [path for path, _ in result['left_out']], decide=True)
    except StoreError as error:
        print(f'error: cannot record the run in the store {log_safe(args.store)}, no result issued. '
              f'{log_safe(str(error))}', file=sys.stderr)
        return ERROR
    if summary['run'] is None:
        print('store: the same findings as the latest run of this scope, nothing recorded.', file=sys.stderr)
    else:
        print(f"store: run {summary['run']} recorded, {summary['seen']} findings: {summary['new']} first seen, "
              f"{summary['reintroduced']} reintroduced, {summary['fixed']} fixed"
              + (f", {summary['unidentified']} without a fingerprint not stored" if summary['unidentified'] else '')
              + '.', file=sys.stderr)
    decided(result, *summary['decisions'])
    return None


def decided(result, baseline, decided_findings):
    """Relabel as pre-existing each finding with an active accepted risk or in the adopted baseline, and re-gate.

    Each such finding keeps its priority and every output still lists it, with `accepted_risk` or `baseline_run`
    saying why. With no decision and no baseline, the result is unchanged.
    """
    if baseline is None and not decided_findings:
        return
    for f, decision in decided_findings:
        f.update(decision, new=False, new_because=None)
    findings = result['findings']
    # As analyzers.triage ranks them: P1 first, new before pre-existing, then by file and line.
    findings.sort(key=lambda f: (PRIORITY_ORDER[f['priority']], not f['new'], f['path'], f['start_line']))
    if result['conclusion'] != 'neutral':
        result['conclusion'] = gate(findings)
    result['baseline'] = baseline
    accepted = sum(1 for _, decision in decided_findings if 'accepted_risk' in decision)
    in_baseline = sum(1 for _, decision in decided_findings if 'baseline_run' in decision)
    print(f'store: counted as pre-existing: {accepted} with an active accepted risk'
          + (f', {in_baseline} in the baseline adopted from run {baseline}' if baseline else '') + '.', file=sys.stderr)


def store_action(args):
    """--accept-risk, --revoke-risk, --adopt-baseline or --list-findings: one change to the store, or a listing,
    without a scan."""
    try:
        if args.action == 'accept_risk':
            record = accept_risk(args.store, args.repository, args.accept_risk, args.actor, args.reason, args.until)
            print(f"store: record {record['record']}: the risk of finding {record['finding']} is accepted until "
                  f"{record['expires_at']}, in runs of its scope.")
        elif args.action == 'revoke_risk':
            revoked = revoke_risk(args.store, args.repository, args.revoke_risk, args.actor, args.reason)
            records = ', '.join(map(str, revoked['records']))
            print(f"store: record{'s' if len(revoked['records']) > 1 else ''} {records} revoked: the risk of finding "
                  f"{revoked['finding']} is no longer accepted.")
        elif args.action == 'adopt_baseline':
            adopted = adopt_baseline(args.store, args.repository, args.adopt_baseline, store_scope(args), args.actor)
            print(f"store: run {adopted['run']} ({adopted['findings']} findings) is the baseline of full scans "
                  'of this scope; only a finding it does not have is new.')
        else:
            print_findings(args, open_findings(args.store, args.repository))
    except StoreError as error:
        print(f'error: the store {log_safe(args.store)} is unchanged: {log_safe(str(error))}', file=sys.stderr)
        return ERROR
    return PASS


def print_findings(args, listed):
    """--list-findings: each open finding with its age, due time and overdue status, or the same as JSON."""
    if args.json:
        print(log_safe(json.dumps({'repository': args.repository, 'findings': listed}, indent=2), json_text=True))
        return
    print(log_safe(f'store: {len(listed)} open findings of {args.repository}.'))
    for f in listed:
        status = ', OVERDUE' if f['overdue'] else ''
        if f['accepted_risk_until']:
            status += f", accepted risk until {f['accepted_risk_until']}"
        print(log_safe(f"  #{f['id']} [{f['priority']}] {f['path']}:{f['start_line']}  {f['rule_id']}  "
                       f"age {f['age_days']} days, due {f['due_at']}{status}"))


def write_outputs(args, result):
    """Write the --sarif and --markdown files, as one result. Returns ERROR when they can't be written, else None.

    The SARIF file is staged first and renamed into place only once the Markdown file is written. If that rename
    fails, the Markdown file is removed if this scan created it, or gets back the bytes it held, so a destination
    that can't be written leaves the other one as it was.
    """
    findings, skipped, left_out = result['findings'], result['skipped'], result['left_out']
    staged, created, old_summary = None, False, None
    try:
        if args.sarif:
            try:
                staged = stage_sarif(args.sarif, sarif_document(findings))
            except OSError as error:
                print(f'error: could not write the SARIF file {args.sarif}, no result issued.\n{error}',
                      file=sys.stderr)
                return ERROR
        if args.markdown:
            created = not os.path.lexists(args.markdown)
            if staged and not created:
                try:
                    old_summary = args.markdown.read_bytes() if args.markdown.is_file() else None
                except OSError:
                    pass   # it can't be put back if the rename fails, and the error then says so
            try:
                note = f'\n\nSkipped: {skipped_paths(left_out, code=True)}.' if left_out else ''
                args.markdown.write_text(markdown(findings, args.base, result.get('baseline')) + skipped_note(skipped)
                                         + note + '\n')
            except OSError as error:
                print(f'error: could not write the Markdown file {args.markdown}, no result issued.\n{error}',
                      file=sys.stderr)
                return ERROR
        if staged:
            try:
                os.replace(staged, args.sarif)
            except OSError as error:
                print(f'error: could not write the SARIF file {args.sarif}, no result issued.\n{error}',
                      file=sys.stderr)
                if args.markdown:   # the summary is no result either
                    try:
                        if created:
                            args.markdown.unlink()
                        elif old_summary is None:
                            raise OSError('its old content was not read: it is unreadable or not a regular file')
                        else:
                            args.markdown.write_bytes(old_summary)
                    except OSError as reason:
                        print(f'error: the Markdown file {args.markdown} could not be put back as it was.\n{reason}',
                              file=sys.stderr)
                return ERROR
            staged = None
    finally:
        if staged:
            staged.unlink(missing_ok=True)
    return None


def print_report(args, result):
    """The console report, or the JSON document with --json."""
    findings, files, skipped, left_out = result['findings'], result['files'], result['skipped'], result['left_out']
    reports = [str(path) for path in args.import_sarif or []]
    if args.import_sarif:
        scan = f'imported reports, changes since {args.base}' if args.base else \
            'imported reports, full: every finding counts as new'
    elif result.get('baseline'):
        scan = f"full: a finding is new unless the baseline adopted from run {result['baseline']} has it"
    else:
        scan = f'changes since {args.base}' if args.base else 'full: every finding counts as new'
    if args.json:
        extra = {} if args.base else {'skipped_paths': [{'path': p, 'reason': r} for p, r in left_out]}
        if args.import_sarif:
            extra = {'reports': reports, 'base_reports': [str(path) for path in args.base_sarif or []],
                     'findings_left_out': result['not_changed']}
        print(log_safe(json.dumps({'directory': str(args.directory), 'scan': scan, 'base': args.base,
                                   'files_scanned': len(files), 'files': files,
                                   'rules': None if args.import_sarif else RULE_COUNT,
                                   'skipped_changed_files': skipped, **extra, 'conclusion': result['conclusion'],
                                   'counts': summarize_findings(findings)[0], 'findings': findings}, indent=2),
                       json_text=True))
        return
    if args.import_sarif:
        print(log_safe(f'sast-triage import of {len(reports)} SARIF report{"s" * (len(reports) > 1)} for '
                       f'{args.directory}, {scan}: {", ".join(reports)}'))
        if args.base:
            print('A finding is new when it covers a line changed since the base, or the base report does not have '
                  'it on the same lines; only a new P1 fails.')
            print(f'{len(files)} changed files with findings; {result["not_changed"]} findings in files not changed '
                  'since the base, or skipped, are left out.')
        title = f'Imported reports, changes since {args.base}' if args.base else 'Imported reports, full'
    elif args.base:
        print(f'sast-triage scan of {args.directory}, changes since {args.base}')
        print('A finding is new when it covers a line changed since the base, or was not in the file before; '
              'only a new P1 fails.')
        print(f'{len(files)} changed Python, JavaScript and TypeScript files, {RULE_COUNT} service-owned rules.')
        title = f'Changes since {args.base} ({len(files)} files)'
    else:
        print(f'sast-triage full scan of {args.directory}')
        print(f"Full scan: a finding is new unless the baseline adopted from run {result['baseline']} has it."
              if result.get('baseline') else 'Full scan: every finding counts as new (there is no diff).')
        print(f'{len(files)} Python, JavaScript and TypeScript files, {RULE_COUNT} service-owned rules.')
        title = f'Full scan ({len(files)} files)'
    if not args.import_sarif:
        print(f'Skipped: {", ".join(CHANGED_EXCLUDED_DIRS if args.base else EXCLUDED_DIRS)} folders and minified '
              '*.min.js files.')
    if skipped:
        print(log_safe(f'Skipped changed files: {", ".join(skipped)}'))
    if left_out:
        print(log_safe(f'Skipped: {skipped_paths(left_out)}.'))
    if files or args.import_sarif:
        print_summary(title, findings, result['conclusion'], args.base, result.get('baseline'))
    else:
        print('\nNo supported Python, JavaScript or TypeScript files to scan.')
    if args.github_annotations:
        for command in workflow_commands(findings, args.directory):
            print(command)


def main(argv=None):
    args = arguments(argv)
    if args.action:
        return store_action(args)
    result = imported(args) if args.import_sarif else scanned(args)
    if (result == ERROR or (args.store is not None and stored(args, result) == ERROR)
            or write_outputs(args, result) == ERROR):
        return ERROR
    print_report(args, result)
    return FAIL if result['conclusion'] == 'failure' else PASS


if __name__ == '__main__':
    sys.exit(main())
