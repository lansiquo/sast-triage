"""Refuse a pip lock file unless it has requirements and each is `name==version`, an optional marker and sha256 hashes.

The Action's install step runs this before pip, so what the lock may install does not depend on how the
runner's pip version reads a line: `pip install --require-hashes` alone accepts a hashed line with a range
such as `>=` on some pip versions. Standard library only; exit status 0 when the lock is accepted, 2 otherwise.
"""
import re
import sys

COMMENT = re.compile(r'(^|\s+)#.*$')
# An environment marker is comparisons of a marker variable with a quoted value, joined by `and` or `or`.
# The value allows no space, `-`, `:`, `/`, `@`, `$` or `#`, so the marker can hold no second requirement,
# URL, option, hash or variable.
COMPARISON = (r'(?:\( ?)*(?:python_version|python_full_version|os_name|sys_platform|platform_release'
              r'|platform_system|platform_version|platform_machine|platform_python_implementation'
              r'|implementation_name|implementation_version)'
              r'(?: ?(?:===|[=!<>~]=|[<>]) ?| (?:not )?in )(?:\'[A-Za-z0-9_.]*\'|"[A-Za-z0-9_.]*")(?: ?\))*')
# A name, `==` and an exact public version (no `*`, no `===`), an optional environment marker, then hashes.
LINE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
                  r'==[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?'
                  rf'(?: ?; ?{COMPARISON}(?: (?:and|or) {COMPARISON})*)?'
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
    """Each refused line as `line N: text`, or why the lock as a whole is refused."""
    found, requirements = [], 0
    for number, line in logical_lines(text):
        line = COMMENT.sub('', line)
        if line.strip():
            requirements += 1
            # pip splits a line's options at spaces only, so any other whitespace is refused, not normalised.
            if re.search(r'[^\S ]', line) or not LINE.fullmatch(' '.join(line.split())) \
                    or line.count('(') != line.count(')'):
                found.append(f'line {number}: {line.strip()[:200]!r}')
    return found if requirements else ['has no requirement lines']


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
