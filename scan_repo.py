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
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from analyzers.finding_store import (MAX_ACCEPT_DAYS, StoreError, accept_risk, adopt_baseline, open_findings,
                                     record_run, revoke_risk)
from analyzers.semgrep_runner import (NEW_LEGEND, SemgrepInvocationError, _annotation_level, _severity_floor,
                                      _unknown_severity_floor, add_fingerprints, ascii_name, is_utf8_name, run_semgrep,
                                      summarize_findings, to_github_annotations)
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


def work_tree_top(root: Path):
    """The top folder of the git work tree `root` is in: the nearest of `root` and the folders above it that
    is_work_tree_top(), or None. A .git that can't be checked raises Unchecked.

    sast-triage finds it itself, not through git's discovery, which also takes a folder holding a bare
    repository's HEAD, objects and refs for a repository: files committed into a scanned folder can't become
    the repository git reads, since git never checks out a path named .git.
    """
    return next((folder for folder in (root, *root.parents) if is_work_tree_top(folder)), None)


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


class MalformedGit(DiffError):
    """git gave output that is not in the form it documents, so nothing can be read from it: a one-line refusal."""


def git_refusal(what, error):
    """The error a run that stops on `error` prints: one line for MalformedGit, else `what` then git's own lines."""
    if isinstance(error, MalformedGit):
        return f'error: {what}: {log_safe(str(error))}, no result issued.'
    return f'error: {what}, no result issued.\n{log_safe(str(error), lines=True)}'


# The environment variables that would make git read another repository, index or object store than the one
# git() names: git() leaves them out.
GIT_LOCATION = ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
                'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_IMPLICIT_WORK_TREE', 'GIT_NAMESPACE', 'GIT_SHALLOW_FILE',
                'GIT_GRAFT_FILE', 'GIT_PREFIX')


def git(root: Path, *args: str, binary: bool = False, strict: bool = False):
    """Run git in the repository of the work tree `root` is in, without external diff drivers, text conversion,
    pagers or transports.

    Returns its output as text, or as bytes with binary=True (for file contents and the -z list of names).
    With strict=True a warning fails like an error: git still exits 0 when it warns.
    """
    try:
        top = work_tree_top(root)
    except Unchecked as error:
        raise DiffError(f'cannot check for a .git folder: {error.reason}') from error
    if top is None:
        raise DiffError(f'not a git repository: no .git in {root} or a folder above it')
    # git reads only the repository named here, never one it would discover from `root` or one the environment
    # names (GIT_LOCATION).
    inherited = {name: value for name, value in os.environ.items() if name not in GIT_LOCATION}
    try:
        # The project's own git config must not run anything: no fsmonitor hook, no external diff, and no
        # transport (an empty GIT_ALLOW_PROTOCOL allows none), so no lazy fetch from a promisor remote can start
        # one, its ssh command or a remote helper; GIT_NO_LAZY_FETCH stops git 2.45 and later from trying.
        # --literal-pathspecs: a changed file's name is read as that name, never as pathspec magic or a glob.
        result = subprocess.run(['git', '--literal-pathspecs', f'--git-dir={top / ".git"}', f'--work-tree={top}',
                                 '-C', str(root), '-c', 'core.quotepath=off',
                                 '-c', 'core.fsmonitor=', '-c', 'diff.external=', *args],
                                capture_output=True, text=not binary, timeout=120,
                                env={**inherited, 'GIT_PAGER': 'cat', 'GIT_EXTERNAL_DIFF': '',
                                     'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1'})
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


def nul_fields(listing: bytes, command: str):
    """The fields of a -z listing from `git command`: every one ends in NUL and none is empty.

    Anything else (a listing cut short, an empty field) raises DiffError, so output git did not finish or garbled
    is never read as fewer changes or files than it lists.
    """
    if not listing:
        return []
    if not listing.endswith(b'\0') or listing.startswith(b'\0') or b'\0\0' in listing:
        raise MalformedGit(f'git {command} gave a malformed listing')
    return listing[:-1].split(b'\0')


# The statuses `git diff --name-status` gives without -B or unmerged paths: a rename or copy (R or C, with its
# similarity) lists the old path and then the new one, any other change one path.
CHANGE_STATUS = re.compile(r'[ADMT]|[RC][0-9]{3}')


def name_status(listing: bytes):
    """[(status, old path or None, path)] from `git diff --name-status -z`, parsed strictly (nul_fields()).

    An unknown status, or a listing that ends before a change's last path, raises DiffError: never read as a
    file that did not change.
    """
    fields = nul_fields(listing, 'diff --name-status')
    try:
        fields = [field.decode('utf-8') for field in fields]
    except UnicodeDecodeError:
        names = []
        for name in fields:
            try:
                name.decode('utf-8')
            except UnicodeDecodeError:
                names.append(ascii_name(name))
        raise DiffError('changed file names that are not valid UTF-8 cannot be scanned: ' + ', '.join(names)) from None
    changes, i = [], 0
    while i < len(fields):
        status = fields[i]
        paths = 2 if status[:1] in ('R', 'C') else 1
        if not CHANGE_STATUS.fullmatch(status) or i + paths >= len(fields):
            raise MalformedGit('git diff --name-status gave a malformed listing')
        changes.append((status, fields[i + 1] if paths == 2 else None, fields[i + paths]))
        i += paths + 1
    return changes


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
    changed = {}
    previous = {}
    skipped = []
    for status, old, path in name_status(listing):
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
    if not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', merge_base):   # SHA-1 or SHA-256: never `:path`, the index
        raise MalformedGit('git merge-base did not give one commit')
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
            with scanner_time():
                found = run_semgrep(sorted(staged), str(staging), config=config, timeout_s=timeout)
            return add_fingerprints(found, str(staging))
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
    if work_tree_top(root) is None:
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
        return {os.fsdecode(name).rstrip('/') for name in nul_fields(listing, 'ls-files')}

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
    for path in sorted(os.fsdecode(name) for name in nul_fields(ignored, 'ls-files')):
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
# Written as they are in a SARIF uri: RFC 3986's path characters except `:`, which in a first segment reads as a
# scheme. Every other character, `%`, `?`, `#`, a space and non-ASCII included, is percent-encoded, so decoding
# the uri once gives the path.
URI_PATH_SAFE = "/!$&'()*+,;=@"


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
                'artifactLocation': {'uri': quote(f['path'], safe=URI_PATH_SAFE)},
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


# Every output is written relative to a handle on its folder (Destination), which needs openat, fstatat, renameat and
# unlinkat, and O_DIRECTORY and O_NOFOLLOW. Linux and macOS have them. Windows has none, and there a --markdown,
# --sarif or --store file is refused (write_problem()); the pinned Semgrep does not run there natively anyway.
FOLDER_HANDLES = (hasattr(os, 'O_DIRECTORY') and hasattr(os, 'O_NOFOLLOW')
                  and all(getattr(os, call) in os.supports_dir_fd for call in ('open', 'stat', 'rename', 'unlink')))


class Refused(OSError):
    """A destination found, when the run writes it, to be one it may not write: its one-line refusal says why."""


class Destination:
    """A --markdown, --sarif or --store file as write_problem() checked it before any work.

    `folder` is the real path of its folder (no link in it), `handle` a handle on that folder, held open from the check
    to the end of the run (None when the folder did not exist), `name` the file's name in it, and `identity` the file's
    (device, inode) then, or None when there was no file. Every write goes through `handle`, never through a path.
    """

    def __init__(self, folder: Path, name: str, handle, identity=None):
        self.folder, self.name, self.handle, self.identity = folder, name, handle, identity

    def close(self):
        if self.handle is not None:
            os.close(self.handle)
            self.handle = None


def folder_handle(folder: Path) -> int:
    """A handle on the folder at the real path `folder`, opened one name at a time from the top, each relative to the
    last and with O_NOFOLLOW: a name that is a link, or not a folder, raises OSError, so a link swapped in anywhere on
    the way is never followed."""
    handle = os.open(folder.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in folder.parts[1:]:
            inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=handle)
            os.close(handle)
            handle = inner
    except BaseException:
        os.close(handle)
        raise
    return handle


def identity(info):
    """The (device, inode) of an os.stat result: which file it is, whatever its name."""
    return info.st_dev, info.st_ino


def entry(destination: Destination, name=None):
    """os.stat of `name` (the destination's own name by default) in the destination's folder, through its handle and
    without following a link, or None when there is no such name, or the name is too long to be one (creating the
    file then says so)."""
    try:
        return os.stat(name or destination.name, dir_fd=destination.handle, follow_symlinks=False)
    except OSError as error:
        if isinstance(error, FileNotFoundError) or error.errno == errno.ENAMETOOLONG:
            return None
        raise


def recheck(destination: Destination, expected, new=False):
    """Check `destination` again, through its handle, just before the run writes it; raise Refused unless it is as
    checked.

    Its folder's real path must still lead, without a link (folder_handle()), to the folder held open, and its name
    must be absent or the regular file `expected` (device and inode; None for absent). `new` also allows a regular file
    that appeared since (the store: SQLite then checks it is one).
    """
    if destination.handle is None:   # no folder when checked: opening it says why it can't be written, or it is new
        os.close(folder_handle(destination.folder))
        raise Refused('in a folder that changed during the run')
    try:
        handle = folder_handle(destination.folder)
    except OSError:
        raise Refused('in a folder that changed during the run') from None
    try:
        moved = identity(os.fstat(handle)) != identity(os.fstat(destination.handle))
    finally:
        os.close(handle)
    if moved:
        raise Refused('in a folder that changed during the run')
    info = entry(destination)
    if info is not None and stat.S_ISDIR(info.st_mode):
        raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), destination.name)
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise Refused('not a regular file')
    if (info and identity(info)) != expected and not (new and expected is None):
        raise Refused('a file that changed during the run')


def temporary_name(name: str, prefix: str) -> str:
    """The one temporary file name for the destination `name`: `prefix` and a digest of the name."""
    return f'{prefix}{hashlib.sha256(os.fsencode(name)).hexdigest()[:16]}.tmp'


def staged(destination: Destination, data: bytes, prefix: str, private: bool) -> str:
    """Write `data` to the temporary file for `destination` and return its name: the one writer of every file a run is
    asked for.

    The temporary is created, written and synced in the folder held open (Destination.handle), never through a path,
    and placed() renames it onto the destination in that folder, so a write that fails part-way, for example on a full
    disk, leaves the file as it was. A destination that is a link or not a regular file is Refused; a folder raises
    IsADirectoryError. The temporary has one name per destination (temporary_name()): a stale one, left by a run
    killed while writing, is removed first, and the new one is created only where no file or link has that name. A
    private file (SARIF) is mode 0600; any other new file is 0666 less the umask, and an existing one keeps its mode.
    Any other OSError (a missing or unwritable folder, a name too long) propagates with the destination untouched and
    the temporary removed.
    """
    if destination.handle is None:
        recheck(destination, None)   # raises: the folder is missing, or appeared after the check
    folder, info = destination.handle, entry(destination)
    if info is not None and stat.S_ISDIR(info.st_mode):
        raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), destination.name)
    if info is not None and not stat.S_ISREG(info.st_mode):   # a link, device or FIFO, such as /dev/stdout
        raise Refused('not a regular file')
    temporary = temporary_name(destination.name, prefix)
    try:
        os.unlink(temporary, dir_fd=folder)
    except FileNotFoundError:
        pass
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600 if private else 0o666,
                         dir_fd=folder)
    try:
        with open(descriptor, 'wb') as handle:
            handle.write(data)
            if info is not None and not private:
                os.chmod(handle.fileno(), stat.S_IMODE(info.st_mode))
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        discard(destination, temporary)
        raise
    return temporary


def placed(destination: Destination, temporary: str, expected):
    """Rename the temporary onto the destination, in the folder held open, once recheck() finds the destination is
    still the file `expected`; return the (device, inode) of the file now there."""
    recheck(destination, expected)
    written = identity(os.stat(temporary, dir_fd=destination.handle, follow_symlinks=False))
    os.replace(temporary, destination.name, src_dir_fd=destination.handle, dst_dir_fd=destination.handle)
    return written


def discard(destination: Destination, name: str):
    """Remove `name`, a temporary or a file this run created, from the destination's folder, if it is there."""
    try:
        os.unlink(name, dir_fd=destination.handle)
    except FileNotFoundError:
        pass


def same_file(path, other) -> bool:
    """Whether two paths name one file: the same real path (links and relative spellings resolved), or the same
    existing file (device and inode, so a hard link too)."""
    if os.path.realpath(path) == os.path.realpath(other):
        return True
    try:
        return os.path.samefile(path, other)
    except (OSError, ValueError):
        return False


def has_other_name(info, real: Path, root: Path) -> bool:
    """Whether the existing file `info` (os.stat result), at the real path `real`, has another name under `root`, a
    hard link to a file the run may read.

    A folder that can't be listed raises OSError: the link can't be ruled out."""
    if info is None or not stat.S_ISREG(info.st_mode) or info.st_nlink < 2:
        return False

    def stop(error):
        raise error

    for folder, _, names in os.walk(root, onerror=stop):
        for name in names:
            other = os.path.join(folder, name)
            if identity(os.lstat(other)) == identity(info) and os.path.realpath(other) != str(real):
                return True
    return False


def write_problem(path, root: Path, store=False):
    """(the Destination `path` names, why the run may not write it there or None).

    The folders on the way are followed as the system follows them, `..` included. A folder that is a symbolic link
    in `root` is refused, as it is in the tree the run scans; one outside it, such as /tmp on macOS, is the operator's
    and is followed. The real folder reached is then opened with folder_handle(), and the file is checked through that
    handle, which the Destination keeps: it is never a link, a FIFO, device or socket, or a file with another name in
    `root`. A folder is refused when the run writes it (staged()).
    """
    parts = Path(os.getcwd(), path).parts
    folder, linked = Path(parts[0]), False
    for part in parts[1:-1]:
        if part == '..':
            folder = folder.parent
            continue
        linked = linked or (folder.is_relative_to(root) and os.path.islink(folder / part))
        folder = Path(os.path.realpath(folder / part))
    destination = Destination(folder, parts[-1], None)
    if not FOLDER_HANDLES:
        return destination, 'a file this system cannot write through a folder handle'
    try:
        destination.handle = folder_handle(folder)
    except (FileNotFoundError, NotADirectoryError):   # no such folder: writing the file says so
        return destination, 'reached through a symbolic link in DIRECTORY' if linked else None
    except OSError as error:
        return destination, f"a file that can't be checked ({getattr(error, 'strerror', None) or error})"
    names = [parts[-1]] + [f'{parts[-1]}{suffix}' for suffix in ('-journal', '-wal', '-shm')] if store else [parts[-1]]
    try:
        infos = [entry(destination, name) for name in names]
        modes = [info.st_mode for info in infos if info is not None]
        if any(stat.S_ISLNK(mode) for mode in modes):
            return destination, 'not a regular file (a symbolic link)' + (
                ' or has one as its SQLite journal' if store else '')
        if any(not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) for mode in modes):
            return destination, 'not a regular file'
        if linked:
            return destination, 'reached through a symbolic link in DIRECTORY'
        if has_other_name(infos[0], folder / parts[-1], root):
            return destination, 'a file with another name in DIRECTORY (a hard link)'
    except OSError as error:
        return destination, f"a file that can't be checked ({getattr(error, 'strerror', None) or error})"
    destination.identity = infos[0] and identity(infos[0])
    return destination, None


def output_clash(args, read=()):
    """The error that stops the run when a file it writes may not be written, or None.

    main() checks before any work, and imported() again with `read`, the paths under DIRECTORY the reports name.
    No --store, --markdown or --sarif file may be one write_problem() refuses, or an --import-sarif or --base-sarif
    report. No --markdown or --sarif file may also be the --store file, the other output, a file in DIRECTORY's
    .git folder (git reads it) or a source file under DIRECTORY (a scan reads it). Files are compared by real path
    and by identity (device and inode). Each file's Destination is kept in args.destinations: main() closes them.
    """
    inputs = [(f'{flag} report', path) for flag, paths in (('an --import-sarif', args.import_sarif),
                                                           ('a --base-sarif', args.base_sarif)) for path in paths or []]
    inputs += [('a file the run reads', args.root / path) for path in read]
    writes = [('store', Path(args.store))] if args.store else []
    writes += [(name, path) for name, path in (('markdown', args.markdown), ('sarif', args.sarif)) if path]
    for name, path in writes:
        clash = None
        if name not in args.destinations:   # checked once; the handle is then held to the end of the run
            args.destinations[name], clash = write_problem(path, args.root, store=name == 'store')
        real = args.destinations[name].folder / args.destinations[name].name
        clash = clash or next((what for what, other in inputs if same_file(path, other)), None)
        if clash is None and name != 'store' and real.is_relative_to(args.root) and real != args.root:
            inside = real.relative_to(args.root)
            if '.git' in inside.parts or is_source_path(inside.name):
                clash = 'a file the run reads'
        if clash:
            return f'error: --{name} {log_safe(str(path))} is {clash}, no result issued.'
        inputs.append((f'the --{name} file', path))
    return None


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


def floor_note(args):
    """For the report and the Markdown summary: the PRSEC_SEMGREP_MIN_SEVERITY floor that dropped findings below it
    in a scan, or '' when there is none or it is LOW, the lowest severity, which drops nothing."""
    floor = None if args.import_sarif else _severity_floor(os.getenv('PRSEC_SEMGREP_MIN_SEVERITY'))
    return (f'Severity floor {floor} (PRSEC_SEMGREP_MIN_SEVERITY): findings below {floor} were dropped before triage, '
            'so they are not reported and cannot fail the gate.') if floor not in (None, 'LOW') else ''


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
                        help='time limit of each scanner run, and of the rest of the run\'s work (default: 300)')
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
    if args.timeout < 1:   # 0 or less would set no limit on the run's own work and cut Semgrep short
        parser.error(f"argument --timeout: must be a whole number of seconds, 1 or more: '{args.timeout}'")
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


class OutOfTime(BaseException):
    """The run's --timeout ran out (time_limit()). Not an Exception, so no handler of ordinary errors can turn it
    into a result: only main() catches it, and the run exits with status 2."""


@contextmanager
def time_limit(seconds):
    """Raise OutOfTime once `seconds` have passed, wherever the run is, except while Semgrep runs (scanner_time()).

    The run's own work is limited this way, whatever the input: reading reports, listing files and changes, reading
    base versions, fingerprinting and labelling. It needs interval timers and the main thread, as on Linux and macOS;
    without them, and with `seconds` 0 or less, nothing is limited.
    """
    if seconds <= 0 or not hasattr(signal, 'setitimer') or threading.current_thread() is not threading.main_thread():
        yield
        return

    def expired(signum, frame):
        raise OutOfTime

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def scanner_time():
    """Pause time_limit() while Semgrep runs: --timeout limits each Semgrep run on its own (run_semgrep())."""
    left = signal.setitimer(signal.ITIMER_REAL, 0)[0] if hasattr(signal, 'setitimer') else 0
    try:
        yield
    finally:
        if left:
            signal.setitimer(signal.ITIMER_REAL, left)


def scanned(args):
    """Scan the project with the service-owned rules and triage the findings.

    Returns the result for write_outputs() and print_report(), or ERROR.
    """
    root, previous, skipped, left_out = args.root, {}, [], []
    floor = os.getenv('PRSEC_SEMGREP_MIN_SEVERITY')
    if _unknown_severity_floor(floor):
        print(log_safe(f'warning: PRSEC_SEMGREP_MIN_SEVERITY={floor.strip()!r} is not a severity, so the floor falls '
                       'back to LOW and every finding is kept.'), file=sys.stderr)
    if args.base:
        try:
            changed, previous, skipped = changes_since(root, args.base)
        except DiffError as error:
            print(git_refusal(f'cannot diff against {args.base}', error), file=sys.stderr)
            return ERROR
        files = sorted(changed)
    else:
        try:
            files, left_out = source_files(root)
        except (OSError, DiffError, Unchecked) as error:
            print(git_refusal('cannot list the project files', error), file=sys.stderr)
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
                with scanner_time():
                    findings = run_semgrep(files, str(root), config=str(config), timeout_s=args.timeout)
                findings = add_fingerprints(findings, str(root))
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
        print(git_refusal(f'cannot read the base versions from {args.base}', error), file=sys.stderr)
        return None
    if not base_scanned:
        print('warning: the base versions of the changed files could not be scanned, '
              'so every finding counts as new.', file=sys.stderr)
    return findings


def read_report(path: Path):
    """load_report() of one report file named on the command line: a regular file of at most 16 MiB.

    A path that is not a regular file is refused before it is opened, and checked again once open.
    """
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):   # a FIFO, device or socket is never opened
            raise SarifImportError('not a regular file')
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
    problem = output_clash(args, sorted(named))   # the files the reports name are read: no output may be one
    if problem:
        print(problem, file=sys.stderr)
        return ERROR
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
            print(git_refusal(f'cannot diff against {args.base}', error), file=sys.stderr)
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


def store_changed(args):
    """The one-line refusal when the --store, or its folder, is not as checked before any work, or None.

    SQLite opens the store by its path, and its journal beside it, so the store can't be written through the folder
    handle the outputs are: recheck() runs just before SQLite opens it instead. A store created since is allowed (SQLite
    then checks it is a store); other errors are left to the store to report."""
    destination = args.destinations['store']
    try:
        recheck(destination, destination.identity, new=True)
    except Refused as error:
        return f'error: --store {log_safe(args.store)} is {error}, no result issued.'
    except OSError:
        pass
    return None


def stored(args, result):
    """Record the run in the --store before any output file is written. Returns ERROR when it can't be recorded.

    Only a full scan is a complete run, which can mark a finding it no longer sees fixed: a --base scan reads only the
    changed files, and sast-triage can't tell whether an imported report covered the whole repository.
    In the same transaction, the store's decisions are read; decided() relabels the findings with them.
    """
    problem = store_changed(args)
    if problem:
        print(problem, file=sys.stderr)
        return ERROR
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
    problem = store_changed(args)
    if problem:
        print(problem, file=sys.stderr)
        return ERROR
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


def output_error(args, kind, error):
    """Print the one line that says why the `kind` ('SARIF' or 'Markdown') file can't be written; return ERROR."""
    path = getattr(args, kind.lower())
    if isinstance(error, Refused):
        print(f'error: --{kind.lower()} {log_safe(str(path))} is {error}, no result issued.', file=sys.stderr)
    else:
        print(f"error: could not write the {kind} file {path}: {getattr(error, 'strerror', None) or error}, "
              'no result issued.', file=sys.stderr)
    return ERROR


def read_back(destination: Destination):
    """The bytes of the regular file at `destination`, read through its folder handle without following a link, so
    they can be written back; None when it can't be read (the error then says so)."""
    try:
        with open(os.open(destination.name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0),
                          dir_fd=destination.handle), 'rb') as handle:
            return handle.read() if stat.S_ISREG(os.fstat(handle.fileno()).st_mode) else None
    except OSError:
        return None


def write_outputs(args, result):
    """Write the --sarif and --markdown files, as one result. Returns ERROR when they can't be written, else None.

    Both are written to temporary files first (staged()), in the folders checked before any work. Then the Markdown
    file is renamed into place, and the SARIF file after it (placed()). If that rename fails, the Markdown file is
    removed if this scan created it, or gets back the bytes it held, so a destination that can't be written leaves the
    other one as it was. Every refusal and error is one line.
    """
    findings, skipped, left_out = result['findings'], result['skipped'], result['left_out']
    note = f'\n\nSkipped: {skipped_paths(left_out, code=True)}.' if left_out else ''
    floor = floor_note(args)
    note += f'\n\n{floor}' if floor else ''
    reports = [('SARIF', 'sarif', '.sarif_', lambda: json.dumps(sarif_document(findings), indent=2) + '\n'),
               ('Markdown', 'markdown', '.markdown_', lambda: markdown(findings, args.base, result.get('baseline'))
                + skipped_note(skipped) + note + '\n')]   # SARIF files are private (mode 0600), as they always were
    written = {}   # kind -> (temporary, destination)
    try:
        for kind, flag, prefix, text in reports:
            if getattr(args, flag):
                destination = args.destinations[flag]
                try:
                    written[kind] = (staged(destination, text().encode('utf-8'), prefix, kind == 'SARIF'), destination)
                except OSError as error:
                    return output_error(args, kind, error)
        created, old_summary = False, None
        if 'Markdown' in written:
            temporary, summary = written['Markdown']
            created = summary.identity is None
            if 'SARIF' in written and not created:
                old_summary = read_back(summary)
            try:
                ours = placed(summary, temporary, summary.identity)
            except OSError as error:
                return output_error(args, 'Markdown', error)
            written.pop('Markdown')
        if 'SARIF' in written:
            try:
                placed(written['SARIF'][1], written['SARIF'][0], written['SARIF'][1].identity)
            except OSError as error:
                output_error(args, 'SARIF', error)
                if args.markdown:   # the summary is no result either
                    try:
                        if created:
                            recheck(summary, ours)
                            discard(summary, summary.name)
                        elif old_summary is None:
                            raise OSError('its old content was not read: it is unreadable or not a regular file')
                        else:
                            written['Markdown'] = (staged(summary, old_summary, '.markdown_', False), summary)
                            placed(summary, written['Markdown'][0], ours)
                            written.pop('Markdown')
                    except OSError as reason:
                        print(f'error: the Markdown file {args.markdown} could not be put back as it was: '
                              f"{getattr(reason, 'strerror', None) or reason}", file=sys.stderr)
                return ERROR
            written.pop('SARIF')
    finally:
        for temporary, destination in written.values():
            discard(destination, temporary)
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
    floor = floor_note(args)
    if floor:
        print(floor)
    if files or args.import_sarif:
        print_summary(title, findings, result['conclusion'], args.base, result.get('baseline'))
    else:
        print('\nNo supported Python, JavaScript or TypeScript files to scan.')
    if args.github_annotations:
        for command in workflow_commands(findings, args.directory):
            print(command)


def main(argv=None):
    args = arguments(argv)
    args.destinations = {}   # 'store', 'markdown', 'sarif' -> Destination, each folder held open until the run ends
    try:
        return checked_run(args)
    finally:
        for destination in args.destinations.values():
            destination.close()


def checked_run(args):
    """main(), once arguments are read: check every file the run writes, then scan or import, record and write."""
    if args.action:
        problem = output_clash(args)
        if problem:
            print(problem, file=sys.stderr)
            return ERROR
        return store_action(args)
    try:
        with time_limit(args.timeout):
            problem = output_clash(args)
            if problem:
                print(problem, file=sys.stderr)
                return ERROR
            result = imported(args) if args.import_sarif else scanned(args)
    except OutOfTime:
        print(f'error: the run took longer than --timeout {args.timeout} seconds, no result issued.', file=sys.stderr)
        return ERROR
    if (result == ERROR or (args.store is not None and stored(args, result) == ERROR)
            or write_outputs(args, result) == ERROR):
        return ERROR
    print_report(args, result)
    return FAIL if result['conclusion'] == 'failure' else PASS


if __name__ == '__main__':
    sys.exit(main())
