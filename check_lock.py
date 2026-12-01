"""Refuse a pip lock file unless every requirement is `name==version`, an optional marker, and sha256 hashes.

The Action's install step runs this before pip, so what the lock may install does not depend on how the
runner's pip version reads a line: `pip install --require-hashes` alone accepts a hashed line with a range
such as `>=` on some pip versions. Standard library only; exit status 0 when the lock is accepted, 2 otherwise.
"""
import re
import sys

COMMENT = re.compile(r'(^|\s+)#.*$')
# A name, `==` and an exact public version (no `*`, no `===`), an optional environment marker, then hashes.
# The marker allows no `-`, `:`, `/`, `@`, `$` or `#`, so it can hold no URL, option, hash or variable.
LINE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
                  r'==[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?'
                  r'(?: ?; ?[A-Za-z0-9_.\'"<>=!~ ()]+?)?'
                  r'(?: +--hash=sha256:[0-9a-f]{64})+')


def logical_lines(text):
    """(line number, line) as pip's requirements parser joins them: a `\\` continues a line without a comment."""
    start, parts = None, []
    for number, line in enumerate(text.splitlines(), 1):
        if line.endswith('\\') and not COMMENT.search(line):
            start = start or number
            parts.append(line.strip('\\'))
            continue
        if parts:
            yield start, ''.join(parts) + (' ' + line if COMMENT.search(line) else line)
            start, parts = None, []
        else:
            yield number, line
    if parts:
        yield start, ''.join(parts)


def problems(text):
    """Each refused line as `line N: text`."""
    found = []
    for number, line in logical_lines(text):
        line = ' '.join(COMMENT.sub('', line).split())
        if line and not LINE.fullmatch(line):
            found.append(f'line {number}: {line[:200]}')
    return found


def main(argv):
    if len(argv) != 2:
        print('usage: check_lock.py LOCK_FILE', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as lock:
            found = problems(lock.read())
    except (OSError, UnicodeDecodeError) as error:
        found = [f'cannot read it ({type(error).__name__})']
    for problem in found:
        print(f'error: {argv[1]} {problem}: each requirement must be name==version with --hash=sha256 values '
              'and nothing else; nothing installed.', file=sys.stderr)
    return 2 if found else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
