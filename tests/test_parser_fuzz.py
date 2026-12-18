"""Seeded generated-input tests for the command line's parsers of untrusted input (F-5.6).

Five kinds of input the command-line scan reads but its user did not write: a supplied SARIF report, git's
output, the scanner's output, the findings store, and the scanned source files' bytes. Each is fed generated
cases of four classes (malformed, wrong type, deeply nested, lookalike) plus the declared size limits, through
`scan_repo.main` (exit status 0, 1 or 2, no traceback) and, where a parser is named, directly (a value or its
own error). A gate-bypass property starts from inputs whose gate fails and requires that no mutation passes it
unless the mutation removes the finding itself, by a rule written in this file.

Replay one case: FUZZ_SEED=<seed> FUZZ_CASE=<number> python -m pytest tests/test_parser_fuzz.py -k <test>.
The generators are the standard library's random.Random, seeded from SEED below (CONTRIBUTING.md, "Fuzz tests").
"""
import ast
import contextlib
import hashlib
import copy
import io
import json
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import scan_repo
from analyzers import finding_store, semgrep_runner as runner, triage
from analyzers.sarif_import import MAX_BYTES, MAX_DEPTH, MAX_INTEGER_DIGITS, MAX_RULES, MAX_URI_DECODES, MAX_RESULTS, MAX_RUNS, \
    MAX_STRING, SarifImportError, load_report, load_sarif
from analyzers.semgrep_runner import SemgrepInvocationError
from conftest import Fuzz

SEED = 20261203
CASES = 200          # generated cases per input kind and class, in each run
ROOT = Path(__file__).resolve().parent.parent
EXIT = (0, 1, 2)

# ------------------------------------------------------------------ shared building blocks

HEAD_LINE = '    return eval(x)'     # the finding's line, line 4 of APP
APP = 'import os\n\ndef run(x):\n    return eval(x)\n\n\nprint(run("1"))\n'      # line 4 is the finding
LOOKALIKES = ['​', '‍', '⁠', '﻿', '‮', '⁦', '؜', 'е', 'а', 'ｅ',
              ' ', ' ', '́', '\x00', '\x1b', '\x85', ' ']
JSON_VALUES = {'null': None, 'true': True, 'false': False, 'integer': 7, 'negative': -1, 'huge': 10 ** 30,
               'float': 1.5, 'string': 'x', 'empty-string': '', 'blank': '   ', 'array': [], 'array-of-null': [None],
               'object': {}, 'object-with-key': {'a': 1}}


def other_type(rng, value):
    """A JSON value of a type other than `value`'s, chosen by `rng`."""
    kind = type(value)
    choices = [v for v in JSON_VALUES.values() if type(v) is not kind or (kind is bool and v is not value)]
    return copy.deepcopy(rng.choice(choices))


JSON_KINDS = {'null': [None], 'boolean': [True, False], 'integer': [0, 7, -1, 10 ** 30], 'float': [1.5, 0.0],
              'string': ['x', '', '   '], 'array': [[], [None], ['x']], 'object': [{}, {'a': 1}]}


def json_kind(value):
    return ('null' if value is None else 'boolean' if isinstance(value, bool) else 'integer' if isinstance(value, int)
            else 'float' if isinstance(value, float) else 'string' if isinstance(value, str)
            else 'array' if isinstance(value, list) else 'object')


def every_other_type(document):
    """[(path, kind)]: each field of `document`, in document order, once for every JSON type other than its own."""
    return [(path, kind) for path in node_paths(document) if path for kind in JSON_KINDS if kind != json_kind(at(document, path))]


def wrong_type_count(document, count):
    """How many cases a wrong-type driver runs: `count`, or every field with every other type if that is more."""
    return max(count, len(every_other_type(document))) if count >= CASES else count


def node_paths(value, prefix=()):
    """The path to every value in a JSON document, in document order."""
    yield prefix
    if isinstance(value, dict):
        for key, item in value.items():
            yield from node_paths(item, prefix + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from node_paths(item, prefix + (index,))


def at(document, path):
    for step in path:
        document = document[step]
    return document


def put(document, path, value):
    """`document` (a copy) with the value at `path` replaced; the whole document for an empty path."""
    if not path:
        return value
    document = copy.deepcopy(document)
    at(document, path[:-1])[path[-1]] = value
    return document


def sprinkle(rng, text):
    """`text` with one lookalike, invisible or bidirectional character inserted, replacing or case-changed."""
    mode = rng.randrange(5)
    index = rng.randrange(len(text) + 1)
    if mode == 0:
        return text[:index] + rng.choice(LOOKALIKES) + text[index:]
    if mode == 1:
        return text.upper() if rng.random() < .5 else text.swapcase()
    if mode == 2:
        return rng.choice([' ', '\t', '\n']) * rng.randrange(1, 3) + text
    if mode == 3:
        return text + rng.choice([' ', '\t', '\n', '​', ' '])
    return text.replace(text[index % len(text)], rng.choice(LOOKALIKES), 1) if text else rng.choice(LOOKALIKES)


def corrupt_bytes(rng, data):
    """`data` made malformed: truncated, invalid UTF-8, a stray character, or replaced by random bytes."""
    mode = rng.randrange(8)
    index = rng.randrange(len(data) + 1) if data else 0
    if mode == 0:
        return data[:index]
    if mode == 1:
        return data[:index] + rng.choice([b'\xff', b'\xc3\x28', b'\x80', b'\xed\xa0\x80', b'\xf0\x28\x8c\x28']) + data[index:]
    if mode == 2:
        return data[:index] + rng.choice([b'{', b'}', b'[', b']', b',', b'"', b'\\', b':', b'\x00', b'\xef\xbb\xbf']) + data[index:]
    if mode == 3:
        return data[:index] + data[index + rng.randrange(1, 9):]
    if mode == 4:
        return bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
    if mode == 5:
        return data + rng.choice([b'x', b'{}', b'\n[', b' 1', b'\x00'])
    if mode == 6:
        return rng.choice([b'', b' ', b'\n', b'null', b'[]', b'{}', b'""', b'0', b'NaN', b'-Infinity'])
    return b'\xef\xbb\xbf' + data


def cli(*argv):
    """scan_repo.main(argv) in this process: (exit status, stdout, stderr). Any exception other than SystemExit is a crash."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = scan_repo.main([str(a) for a in argv])
        except SystemExit as stop:
            code = stop.code
    assert code in EXIT, f'exit status {code!r}, not 0, 1 or 2'
    assert 'Traceback' not in err.getvalue(), 'a Python traceback on stderr'
    if code == 2:
        assert out.getvalue() == '', 'exit status 2 printed a result'
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def project(tmp_path):
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'app.py').write_text(APP)
    (root / 'other.py').write_text(APP.replace('run', 'go'))
    return root


def seeded():
    """The seeded cases of this run: SEED, or FUZZ_SEED; with FUZZ_CASE only that case number of each label."""
    only = os.environ.get('FUZZ_CASE')
    return Fuzz(int(os.environ.get('FUZZ_SEED') or SEED), int(only) if only else None)


@pytest.fixture
def fuzz():
    return seeded()


# ------------------------------------------------------------------ kind 1: a supplied SARIF report

def sarif_document():
    return {'version': '2.1.0', 'runs': [{
        'invocations': [{'executionSuccessful': True, 'toolExecutionNotifications': []}],
        'tool': {'driver': {'name': 'scanner', 'rules': [{'id': 'r.eval', 'defaultConfiguration': {'level': 'error'},
                                                         'properties': {'tags': ['CWE-95', 'OWASP-A03:2021']}}]}},
        'originalUriBaseIds': {'SRC': {'uri': 'src/'}},
        'versionControlProvenance': [{'repositoryUri': 'https://github.com/acme/web'}],
        'results': [{'ruleId': 'r.eval', 'ruleIndex': 0, 'level': 'error', 'message': {'text': 'eval of input'},
                     'partialFingerprints': {'k': 'v'},
                     'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'app.py', 'uriBaseId': '%SRCROOT%'},
                                                         'region': {'startLine': 4, 'endLine': 4}}}]}]}]}


def sarif_bytes(document):
    return json.dumps(document).encode()


def import_report(project, tmp_path, data, *more):
    """Run the CLI on `data` as the --import-sarif report: (exit status, stdout, stderr)."""
    report = tmp_path / 'report.sarif'
    report.write_bytes(data)
    return cli(project, '--import-sarif', report, '--json', *more)


def read_or_refused(data):
    """load_report(data), or None when the parser refuses it with its own error. load_sarif, which returns its findings
    only, must agree: the same findings, or the same refusal."""
    try:
        outcome = load_report(data)
    except SarifImportError:
        with pytest.raises(SarifImportError):
            load_sarif(data)
        return None
    assert load_sarif(data) == outcome[0]
    return outcome


def check_report(project, tmp_path, data):
    """The shared assertions for one report: the parser's own error or a value; a refusal is exit status 2."""
    outcome = read_or_refused(data)
    code, out, _ = import_report(project, tmp_path, data)
    if outcome is None:
        assert code == 2, f'a refused report gave exit status {code}'
    return outcome, code


def sarif_lookalike(rng, document):
    """The valid document, as bytes, with one key or value changed to a lookalike or a duplicate."""
    paths = [p for p in node_paths(document) if p]
    path = rng.choice(paths)
    mode = rng.randrange(4)
    if mode == 0:        # a key that differs by case, space or an invisible character
        parent = copy.deepcopy(document)
        container = at(parent, path[:-1])
        if isinstance(container, dict):
            key = path[-1]
            container[sprinkle(rng, key)] = container.pop(key)
        return sarif_bytes(parent)
    if mode == 1:        # a value that differs from a valid one by case, space or an invisible character
        value = at(document, path)
        return sarif_bytes(put(document, path, sprinkle(rng, value) if isinstance(value, str) else value))
    if mode == 2:        # a duplicated key, with the same or another value
        text = sarif_bytes(document).decode()
        keys = re.findall(r'"([A-Za-z$]+)": ', text)
        key = rng.choice(keys)
        extra = json.dumps(rng.choice(list(JSON_VALUES.values())))
        return text.replace(f'"{key}": ', f'"{key}": {extra}, "{key}": ', 1).encode()
    return sarif_bytes(put(document, path, sprinkle(rng, 'error')))  # an enum value's lookalike


def sarif_nested(rng):
    """(report bytes, depth): an unknown key, in a random object, holds arrays nested so that the document's
    deepest level is at, below or above MAX_DEPTH (or far past the json module's own recursion limit)."""
    document = sarif_document()
    # not partialFingerprints or originalUriBaseIds, whose every value must be of one type
    place = rng.choice([p for p in node_paths(document) if isinstance(at(document, p), dict)
                        and not (p and p[-1] in ('partialFingerprints', 'originalUriBaseIds'))])
    wanted = rng.choice([2, 10, MAX_DEPTH - 2, MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH, MAX_DEPTH + 1, MAX_DEPTH + 2,
                         MAX_DEPTH + 9, 500, 1500, 20000, 100000])
    levels = max(1, wanted - len(place) - 1)        # the object at `place` is at depth len(place) + 1
    text = sarif_bytes(put(document, place + ('x-deep',), '@@')).decode()
    return text.replace('"@@"', '[' * levels + ']' * levels).encode(), len(place) + 1 + levels


def sarif_limit_cases():
    """(name, bytes, accepted): each declared limit of the parser just under, at and just over."""
    def padded(count, make):
        return [make(i) for i in range(count)]

    def with_results(results):
        document = sarif_document()
        document['runs'][0]['results'] = results
        return sarif_bytes(document)

    cases = []
    base = sarif_bytes(sarif_document())
    for delta, ok in ((-1, True), (0, True), (1, False)):          # the report's size
        cases.append((f'bytes{delta:+d}', base + b' ' * (MAX_BYTES + delta - len(base)), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # runs
        document = sarif_document()
        document['runs'] = [dict(document['runs'][0], results=[]) for _ in range(MAX_RUNS + delta)]
        cases.append((f'runs{delta:+d}', sarif_bytes(document), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # results in all runs
        cases.append((f'results{delta:+d}', with_results([{'kind': 'pass'}] * (MAX_RESULTS + delta)), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # rules in all runs
        document = sarif_document()
        document['runs'][0]['tool']['driver']['rules'] = [{'id': f'r{i}'} for i in range(MAX_RULES + delta)]
        document['runs'][0]['results'] = []
        cases.append((f'rules{delta:+d}', sarif_bytes(document), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # characters in a string
        document = sarif_document()
        document['runs'][0]['results'][0]['message']['text'] = 'a' * (MAX_STRING + delta)
        cases.append((f'string{delta:+d}', sarif_bytes(document), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # digits in an integer
        document = sarif_document()
        document['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region']['startLine'] = 1
        text = sarif_bytes(document).decode().replace('"endLine": 4', '"endLine": ' + '1' + '0' * (MAX_INTEGER_DIGITS - 1 + delta))
        cases.append((f'integer{delta:+d}', text.encode(), ok))
    for delta, ok in ((-1, True), (0, True), (1, False)):          # nesting depth
        document = sarif_document()
        document['runs'][0]['properties'] = json.loads('[' * (MAX_DEPTH - 3 + delta) + ']' * (MAX_DEPTH - 3 + delta))
        cases.append((f'depth{delta:+d}', sarif_bytes(document), ok))
    return cases


NON_FAIL_KINDS = ('pass', 'review', 'open', 'notApplicable', 'informational')
KNOWN_LEVELS = ('error', 'warning', 'note', 'none')


def sarif_removes_finding(document):
    """True when `document` states, in values SARIF import documents as supported, no finding or one that is not
    a new P1: no result, a result kind other than fail, or a severity other than HIGH or CRITICAL.
    Total: any other shape, or any value this does not know, is not a removal."""
    try:
        run = document['runs'][0]
        if run['results'] == []:
            return True
        result = run['results'][0]
        if result.get('kind', 'fail') in NON_FAIL_KINDS:
            return True
        properties = run['tool']['driver']['rules'][0].get('properties', {})
        score = properties.get('security-severity')
        if isinstance(score, str) and re.fullmatch(r'[0-9]{1,2}(\.[0-9]{1,3})?', score):
            score = float(score)
        if type(score) in (int, float) and 0.1 <= score <= 10:
            return score < 7.0
        return result['level'] in ('warning', 'note', 'none')
    except (KeyError, IndexError, TypeError, AttributeError):
        return False


def expect_outcomes(fuzz, seen, wanted):
    """A property must reach what it is about: removals that pass the gate, failures it keeps, and refusals."""
    if fuzz.only is None:
        assert wanted <= seen, f'the generated cases never reached {sorted(wanted - seen)}; reached {sorted(seen)}'


def sarif_mutation(rng, document, number):
    """One mutation of the failing document, of the class `number` selects (each class gets its turn in order)."""
    classes = ('ids', 'paths', 'indexes-and-lines', 'levels', 'value-types', 'unknown-enums', 'invisible')
    kind = classes[number % len(classes)]
    result = ('runs', 0, 'results', 0)
    region = result + ('locations', 0, 'physicalLocation', 'region')
    artifact = result + ('locations', 0, 'physicalLocation', 'artifactLocation')
    rule = ('runs', 0, 'tool', 'driver', 'rules', 0)
    if kind == 'ids':
        target = rng.choice([result + ('ruleId',), rule + ('id',), result + ('rule',)])
        value = rng.choice(['', ' ', 'r.eval ', 'R.EVAL', 'r.other', 'r.eval​', 'rе.eval', 7, None, {'id': 'x'},
                            {'id': 'r.eval'}, 'a' * 70000])
        return put(document, target, value)
    if kind == 'paths':
        value = rng.choice(['other.py', 'missing.py', '../app.py', '/app.py', 'app.py#x', 'APP.PY', 'app.py ', ' app.py',
                            '%61pp.py', './app.py', 'a//b.py', 'app.py/', 'C:app.py', 'app.py\\', '', None, 7, ['app.py'],
                            'app.py​', 'app‮.py', 'file:///app.py', '%zz', '%c3%28', 'sub/../app.py'])
        return put(document, artifact + ('uri',), value)
    if kind == 'indexes-and-lines':
        target, value = rng.choice([
            (result + ('ruleIndex',), rng.choice([-1, -2, 1, 2 ** 40, 0.0, '0', None, True, [0]])),
            (region + ('startLine',), rng.choice([0, -1, 1, 4, 5, 7, 8, 9, 10 ** 12, 10 ** 16, 4.0, '4', None, True])),
            (region + ('endLine',), rng.choice([0, 3, 4, 5, 7, 100, 10 ** 12, 10 ** 16, 4.0, '4', None, True]))])
        return put(document, target, value)
    if kind == 'levels':
        if rng.random() < .5:
            return put(document, result + ('level',), rng.choice(KNOWN_LEVELS))
        score = rng.choice(['0.0', '0.1', '3.9', '4.0', '6.9', '7.0', '8.9', '9.0', '10.0', 0, 0.0, 5, 7, 9.5, 10, 10.1,
                            -1, '11', 'high', '', None, True, '7.0000', '1e1'])
        return put(document, rule + ('properties',), {'security-severity': score})
    if kind == 'value-types':
        path = rng.choice([p for p in node_paths(document) if p])
        return put(document, path, other_type(rng, at(document, path)))
    if kind == 'unknown-enums':
        target = rng.choice([result + ('level',), result + ('kind',), rule + ('defaultConfiguration', 'level')])
        value = rng.choice(['bogus', 'critical', 'ERROR', 'Error', 'warn', 'fatal', 'severe', 'high', 'fail ', '', '0', 'none '])
        return put(document, target, value)
    target = rng.choice([result + ('level',), result + ('kind',), result + ('ruleId',), artifact + ('uri',),
                         rule + ('id',), result + ('message', 'text')])
    value = at(document, target) if target in node_paths(document) else 'fail'
    return put(document, target, sprinkle(rng, value if isinstance(value, str) else 'fail'))


def boundaries(label, cases, check):
    """check(case) for each of the limit `cases`, as numbered seeded cases, so that a failure names its seed and case
    number (and FUZZ_CASE replays it) like every generated one. A boundary case may be large, so it gets 30 seconds."""
    base = seeded()
    Fuzz(base.seed, base.only, seconds=30).run(label, len(cases), lambda number, rng: check(cases[number]))


def sarif_gate_property(fuzz, project, tmp_path, count=2 * CASES, label='sarif gate'):
    """No generated mutation of a failing report passes the gate unless it removes the finding itself."""
    start = sarif_document()
    assert import_report(project, tmp_path, sarif_bytes(start))[0] == 1, 'the starting report must fail the gate'

    def case(number, rng):
        mutated = sarif_mutation(rng, start, number)
        data = sarif_bytes(mutated)
        code = import_report(project, tmp_path, data)[0]
        removed = sarif_removes_finding(mutated)
        seen.add((removed, code))
        assert code in (EXIT if removed else (1, 2)), \
            f'exit status {code} for a mutation that does not remove the finding: {data[:400]!r}'
    seen = set()
    fuzz.run(label, count, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1), (False, 2)})


def drive_sarif(fuzz, project, tmp_path, count=CASES):
    valid = sarif_document()
    data = sarif_bytes(valid)

    def malformed(number, rng):
        check_report(project, tmp_path, corrupt_bytes(rng, data))

    def wrong_type(number, rng):
        path, kind = replacements[number % len(replacements)]       # each field in turn, with each other type in turn
        check_report(project, tmp_path, sarif_bytes(put(valid, path, copy.deepcopy(rng.choice(JSON_KINDS[kind])))))

    def nested(number, rng):
        raw, depth = sarif_nested(rng)
        outcome, code = check_report(project, tmp_path, raw)
        assert (outcome is None) == (depth > MAX_DEPTH), f'depth {depth}, accepted: {outcome is not None}'

    def lookalike(number, rng):
        check_report(project, tmp_path, sarif_lookalike(rng, valid))

    fuzz.run('sarif malformed', count, malformed)
    replacements = every_other_type(valid)
    fuzz.run('sarif wrong-type', wrong_type_count(valid, count), wrong_type)
    fuzz.run('sarif nested', count, nested)
    fuzz.run('sarif lookalike', count, lookalike)


def test_sarif_report_generated_cases(fuzz, project, tmp_path):
    drive_sarif(fuzz, project, tmp_path)


def test_sarif_report_limits_at_just_under_at_and_just_over(project, tmp_path):
    def check(case):
        name, data, accepted = case
        assert (read_or_refused(data) is not None) == accepted, name
        code, out, _ = import_report(project, tmp_path, data)
        if not accepted:
            assert code == 2, f'{name}: exit status {code}'
        else:
            assert code in EXIT, name
    boundaries('sarif limits', sarif_limit_cases(), check)


def test_sarif_refusals_fail_closed_with_exit_status_2(fuzz, project, tmp_path):
    """A report the parser refuses is exit status 2 with no result, however it was made malformed."""
    data = sarif_bytes(sarif_document())

    def case(number, rng):
        refused = corrupt_bytes(rng, data)
        if read_or_refused(refused) is None:
            code, out, err = import_report(project, tmp_path, refused)
            assert (code, out) == (2, ''), f'exit status {code}'
    fuzz.run('sarif refusals', CASES, case)


def test_sarif_gate_bypass_property(fuzz, project, tmp_path):
    sarif_gate_property(fuzz, project, tmp_path)


# The uri of a result is percent-decoded once, and a path that still holds a `%` escape is checked again as each
# further decode reads it, for up to MAX_URI_DECODES forms (SARIF import, `_relative_path`).
def encoded(text, layers):
    """`text` with every character as a %XX escape, then escaped again so that `layers` decodes give `text` back."""
    text = ''.join(f'%{byte:02x}' for byte in text.encode())
    for _ in range(layers - 1):
        text = text.replace('%', '%25')
    return text


def report_at(uri, tool='scanner'):
    document = sarif_document()
    document['runs'][0]['tool']['driver']['name'] = tool
    document['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] = uri
    return sarif_bytes(document)


def test_sarif_uri_decode_depth_at_just_under_at_and_just_over(project, tmp_path):
    def check(layers):
        data = report_at(encoded('app.py', layers))
        accepted = layers <= MAX_URI_DECODES
        assert (read_or_refused(data) is not None) == accepted, f'{layers} layers'
        code = import_report(project, tmp_path, data)[0]
        # one layer is the file app.py (exit status 1: its finding fails the gate); more keep a `%` in the name of a file the
        # project does not have, which the scan does not take as a clean result
        assert code in ((1,) if layers == 1 else (1, 2) if accepted else (2,)), f'{layers} layers: exit status {code}'
    boundaries('sarif uri decode depth', list(range(1, MAX_URI_DECODES + 3)), check)


def test_sarif_uri_that_decodes_to_an_unsafe_path_at_any_depth_is_refused(fuzz, project, tmp_path):
    unsafe = ['..', '../app.py', 'a/../app.py', '/app.py', 'a//b.py', 'C:app.py', 'a\\b.py', 'app.py.', 'app.py ', '\x00',
              'app\u202e.py', '..\\app.py', '.']

    def case(number, rng):
        payload = rng.choice(unsafe)
        layers = rng.randint(1, MAX_URI_DECODES + 3)
        uri = encoded(payload, layers) if rng.random() < .7 else 'a%2f' * rng.randint(0, 2) + encoded(payload, layers)
        data = report_at(uri)
        assert read_or_refused(data) is None, f'{payload!r} at {layers} layers was read'
        assert import_report(project, tmp_path, data)[0] == 2
    fuzz.run('sarif uri decode', CASES, case)


def test_sarif_uri_query_and_fragment_are_refused_but_escaped_ones_are_part_of_a_name(project, tmp_path):
    (project / 'app?x.py').write_text(APP)
    (project / 'app#x.py').write_text(APP)

    def check(case):
        uri, accepted = case
        assert (read_or_refused(report_at(uri)) is not None) == accepted, uri
        assert import_report(project, tmp_path, report_at(uri))[0] in ((1,) if accepted else (2,)), uri
    boundaries('sarif uri query', [('app.py?x', False), ('app.py#x', False), ('app%3Fx.py', True), ('app%23x.py', True)], check)


# sast-triage's own SARIF: properties.priority decides the severity, through a table, for its own tool name only.
def own_report(tool='sast-triage', priority='P1', path='app.py', level='error'):
    document = sarif_document()
    run = document['runs'][0]
    run['tool']['driver']['name'] = tool
    result = run['results'][0]
    result['level'] = level
    result['properties'] = {'priority': priority}
    result['locations'][0]['physicalLocation']['artifactLocation']['uri'] = path
    return document


def test_a_priority_lowers_the_severity_only_for_the_own_tool_and_only_for_the_exact_values_the_table_has(fuzz, project, tmp_path):
    """The failing report stays failing unless the table itself lowers it: P2 or P3 in runtime code, P3 in test code."""
    names = ['sast-triage', 'sast-triage', 'sast-triage ', 'Sast-Triage', 'sast\u2011triage', 'sast-trіage', 'scanner', '']
    priorities = ['P1', 'P2', 'P3', 'p1', 'p2', 'P1 ', ' P2', 'P２', 'P4', 'P0', 'P', '', 'P1\u200b', None, 1, True, ['P2'], {'P2': 1}]
    paths = ['app.py', 'tests/app.py', 'test_app.py', 'src/app.py', 'Tests/app.py', 'app_test.py']

    def case(number, rng):
        tool, priority, path = rng.choice(names), rng.choice(priorities), rng.choice(paths)
        document = own_report(tool, priority, path)
        (project / path).parent.mkdir(exist_ok=True)
        (project / path).write_text(APP)
        data = sarif_bytes(document)
        test_code = triage.is_test_path(path)
        # HIGH in test code is P2 and does not fail the gate (analyzers/triage.py), so a test path is no bypass either
        lowered = test_code or tool == 'sast-triage' and priority in ('P2', 'P3')
        code = import_report(project, tmp_path, data)[0]
        assert code in (EXIT if lowered else (1, 2)), f'exit status {code} for {tool!r} {priority!r} {path!r}'
        seen.add((lowered, code))
    seen = set()
    fuzz.run('sarif own priority', 2 * CASES, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1)})


# ------------------------------------------------------------------ kind 2: the scanner's output

def scanner_document():
    return {'version': '1.79.0', 'errors': [], 'paths': {'scanned': ['app.py', 'other.py'], 'skipped': []},
            'results': [{'check_id': 'py-eval', 'path': 'app.py',
                         'start': {'line': 4, 'col': 12, 'offset': 40}, 'end': {'line': 4, 'col': 19, 'offset': 47},
                         'extra': {'message': 'eval of input', 'severity': 'ERROR', 'lines': 'return eval(x)',
                                   'fix': 'ast.literal_eval(x)',
                                   'metadata': {'cwe': ['CWE-95'], 'owasp': ['A03:2021'], 'confidence': 'HIGH',
                                                'likelihood': 'HIGH'}}}]}


@pytest.fixture
def scanner(project, tmp_path, monkeypatch):
    """serve(stdout, returncode) installs a fake scanner program that prints `stdout` and exits with `returncode`;
    scan() is then the CLI's full scan and direct() is run_semgrep itself, over the same two files."""
    out, program = tmp_path / 'scanner-out', tmp_path / 'bin' / 'semgrep'
    program.parent.mkdir()
    rules = tmp_path / 'rules.yaml'
    rules.write_text('rules: []\n')
    monkeypatch.setenv('SEMGREP_BIN', str(program))

    class Serve:
        def serve(self, stdout, returncode=1):
            out.write_bytes(stdout if isinstance(stdout, bytes) else stdout.encode())
            program.write_text(f"#!/bin/sh\ncat '{out}'\nexit {returncode}\n")
            program.chmod(0o755)
            return self

        def scan(self, *options):
            return cli(project, '--json', *options)

        def direct(self):
            return runner.run_semgrep(['app.py', 'other.py'], str(project), config=str(rules), timeout_s=20)

    return Serve()


def check_scanner(scanner, data, returncode):
    """A scan of the scanner's output: run_semgrep returns or raises SemgrepInvocationError; a refusal is exit 2."""
    scanner.serve(data, returncode)
    try:
        scanner.direct()
        refused = False
    except SemgrepInvocationError:
        refused = True
    code, out, _ = scanner.scan()
    if refused:
        assert code == 2, f'a refused scanner output gave exit status {code}'
    return refused, code


def scanner_lookalike(rng, document):
    text = json.dumps(document)
    mode = rng.randrange(3)
    if mode == 0:        # a key that differs by case, space or an invisible character
        key = rng.choice(re.findall(r'"([A-Za-z_]+)": ', text))
        return text.replace(f'"{key}": ', f'"{sprinkle(rng, key)}": ', 1).encode()
    if mode == 1:        # a duplicated key
        key = rng.choice(re.findall(r'"([A-Za-z_]+)": ', text))
        extra = json.dumps(rng.choice(list(JSON_VALUES.values())))
        return text.replace(f'"{key}": ', f'"{key}": {extra}, "{key}": ', 1).encode()
    paths = [p for p in node_paths(document) if p and isinstance(at(document, p), str)]
    path = rng.choice(paths)
    return json.dumps(put(document, path, sprinkle(rng, at(document, path)))).encode()


def drive_scanner(fuzz, scanner, count=CASES):
    valid = scanner_document()
    data = json.dumps(valid).encode()
    codes = (0, 1, 1, 1, 2, 3, 127, 255)

    def malformed(number, rng):
        check_scanner(scanner, corrupt_bytes(rng, data), rng.choice(codes))

    def wrong_type(number, rng):
        path, kind = replacements[number % len(replacements)]
        check_scanner(scanner, json.dumps(put(valid, path, copy.deepcopy(rng.choice(JSON_KINDS[kind])))), rng.choice(codes[:5]))

    def nested(number, rng):
        levels = rng.choice([1, 5, 10, 25, 50, 100])
        place = rng.choice(['results', 'extra', 'metadata', 'errors', 'paths', 'start'])
        text = json.dumps(valid).replace(f'"{place}": ', f'"{place}": {"[" * levels}{"]" * levels}, "x": ', 1)
        check_scanner(scanner, text, rng.choice(codes[:5]))

    def lookalike(number, rng):
        check_scanner(scanner, scanner_lookalike(rng, valid), rng.choice((0, 1, 1)))

    fuzz.run('scanner malformed', count, malformed)
    replacements = every_other_type(valid)
    fuzz.run('scanner wrong-type', wrong_type_count(valid, count), wrong_type)
    fuzz.run('scanner nested', count, nested)
    fuzz.run('scanner lookalike', count, lookalike)


def test_scanner_output_generated_cases(fuzz, scanner):
    drive_scanner(fuzz, scanner)


def test_scanner_output_limit_at_just_under_at_and_just_over(scanner):
    maximum = 8 * 1024 * 1024        # the bound _bounded_container_run keeps on stdout and stderr together
    data = json.dumps(scanner_document()).encode()
    def check(case):
        delta, accepted = case
        refused, code = check_scanner(scanner, data + b' ' * (maximum + delta - len(data)), 1)
        assert refused is not accepted, f'{delta:+d} bytes'
        assert code == (1 if accepted else 2), f'{delta:+d} bytes: exit status {code}'
    boundaries('scanner output limit', [(-1, True), (0, True), (1, False)], check)


LOWER_SEVERITIES = ('MEDIUM', 'LOW', 'INFO', 'WARNING', 'WARN')


def scanner_removes_finding(document, returncode):
    """True when `document` states, in values the scanner wrapper documents as supported, no finding or one that
    is not a new P1: an empty result list from a scanner that exited 0 and reported no errors, or a severity
    other than ERROR, HIGH, CRITICAL or BLOCKER, or a LOW confidence or likelihood. Total: anything else is not."""
    try:
        if document['results'] == [] and returncode == 0 and document['errors'] == []:
            return True
        extra = document['results'][0]['extra']
        metadata = extra.get('metadata') or {}
        severity = (metadata.get('severity') or extra.get('severity')).strip().upper()
        ratings = [str(metadata.get(key)).strip().upper() for key in ('confidence', 'likelihood')]
        return severity in LOWER_SEVERITIES or 'LOW' in ratings
    except (KeyError, IndexError, TypeError, AttributeError):
        return False


def scanner_mutation(rng, document, number):
    """(the mutated document, the scanner's exit status)."""
    classes = ('ids', 'paths', 'indexes-and-lines', 'levels', 'value-types', 'unknown-enums', 'invisible', 'envelope')
    kind = classes[number % len(classes)]
    result = ('results', 0)
    extra = result + ('extra',)
    metadata = extra + ('metadata',)
    code = 1
    if kind == 'ids':
        mutated = put(document, result + ('check_id',), rng.choice(['', ' ', 'py-eval ', 'PY-EVAL', 7, None, 'py-eval​']))
    elif kind == 'paths':
        mutated = put(document, result + ('path',), rng.choice([
            'other.py', 'missing.py', '../app.py', '/app.py', 'APP.PY', 'app.py ', ' app.py', './app.py', 'app.py/',
            'a//b.py', '', None, 7, ['app.py'], 'app.py​', 'sub/../app.py', 'app.py\\']))
    elif kind == 'indexes-and-lines':
        target = rng.choice([result + ('start', 'line'), result + ('end', 'line'), result + ('start',), result + ('end',)])
        mutated = put(document, target, rng.choice([0, -1, 1, 4, 5, 8, 10 ** 12, 10 ** 30, 4.0, '4', None, True, {}, []]))
    elif kind == 'levels':
        target = rng.choice([extra + ('severity',), metadata + ('severity',), metadata + ('confidence',),
                             metadata + ('likelihood',)])
        mutated = put(document, target, rng.choice(['ERROR', 'HIGH', 'CRITICAL', 'BLOCKER', 'WARNING', 'WARN', 'MEDIUM', 'LOW',
                                                    'INFO', 'error', ' error ', 'Info']))
    elif kind == 'value-types':
        path = rng.choice([p for p in node_paths(document) if p])
        mutated = put(document, path, other_type(rng, at(document, path)))
    elif kind == 'unknown-enums':
        target = rng.choice([extra + ('severity',), metadata + ('severity',)])
        mutated = put(document, target, rng.choice(['bogus', 'FATAL', 'SEVERE', '', ' ', 'ERRORS', 'critical!', '0', 'none']))
    elif kind == 'invisible':
        target = rng.choice([extra + ('severity',), result + ('path',), result + ('check_id',)])
        mutated = put(document, target, sprinkle(rng, at(document, target)))
    else:                # the envelope: results, errors, coverage and the exit status
        code = rng.choice([0, 1, 2, 3])
        mutated = rng.choice([put(document, ('results',), []), put(document, ('errors',), rng.choice([[], [{}], None, '', 0])),
                              put(document, ('paths',), rng.choice([{}, None, {'scanned': []}, {'scanned': ['app.py']}])),
                              document, {k: v for k, v in document.items() if k != 'results'}])
    return mutated, code


def scanner_gate_property(fuzz, scanner, count=2 * CASES, label='scanner gate'):
    start = scanner_document()
    assert scanner.serve(json.dumps(start), 1).scan()[0] == 1, 'the starting output must fail the gate'

    def case(number, rng):
        mutated, returncode = scanner_mutation(rng, start, number)
        scanner.serve(json.dumps(mutated), returncode)
        code = scanner.scan()[0]
        removed = scanner_removes_finding(mutated, returncode)
        seen.add((removed, code))
        assert code in (EXIT if removed else (1, 2)), f'exit status {code} for a mutation that does not remove the ' \
                                                      f'finding: {json.dumps(mutated)[:400]} (scanner exit {returncode})'
    seen = set()
    fuzz.run(label, count, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1), (False, 2)})


def test_scanner_output_gate_bypass_property(fuzz, scanner):
    scanner_gate_property(fuzz, scanner)


# ------------------------------------------------------------------ kind 3: git's output

HEAD_SHA = b'0123456789abcdef0123456789abcdef01234567\n'
PATCH_HEADER = ['diff --git a/app.py b/app.py', 'index 1111111..2222222 100644', '--- a/app.py', '+++ b/app.py']
LEXICAL = ['', ' ', '0', '-1', '1', '4', '5', '1.5', '1e3', '99999999999999999999', 'x', 'NaN', 'true', 'null', '[]', '{}',
           '\x00', '\n', 'a/b', '../x', '٤', '４', '\xff', '​4', '4​']


class FakeGit:
    """subprocess.run as scan_repo.git() calls it for git: each subcommand answers with the bytes below."""

    def __init__(self, listing=b'', patch='', base=b'', tracked=b'', untracked=b'', ignored=b'', codes=None, stderr=None,
                 raises=None):
        self.answers = {'name-status': listing, 'patch': patch, 'show': base, 'cached': tracked, 'others': untracked,
                        'ignored': ignored}
        self.codes, self.stderr, self.raises = codes or {}, stderr or {}, raises or {}

    def __call__(self, command, **options):
        assert command[0] == 'git', command
        args = command[command.index('diff.external=') + 1:]      # after git's own fixed options
        name = args[2] if args[0] == '-c' else args[0]
        key = {'diff': 'name-status' if '--name-status' in args else 'patch',
               'ls-files': 'ignored' if '--ignored' in args else 'others' if '--others' in args else 'cached'}.get(name, name)
        if key in self.raises:
            raise self.raises[key]
        answer = self.answers.get(key, HEAD_SHA)
        if isinstance(answer, list):
            answer = '\n'.join(answer).encode() + b'\n'
        if isinstance(answer, str):
            answer = answer.encode('utf-8', 'surrogateescape')
        stderr = self.stderr.get(key, '')
        if options.get('text'):       # as subprocess does: strict UTF-8, newlines translated
            answer = answer.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
        else:
            stderr = stderr.encode()
        return subprocess.CompletedProcess(command, self.codes.get(key, 0), answer, stderr)


def patch_text(hunks, header=PATCH_HEADER):
    """A unified diff: `hunks` is a list of (old start, old count, new start, new count, rows)."""
    lines = list(header)
    for old_start, old_count, new_start, new_count, rows in hunks:
        lines.append(f'@@ -{old_start},{old_count} +{new_start},{new_count} @@')
        lines += rows
    return '\n'.join(lines) + '\n'


def listing_bytes(entries):
    return b''.join(field.encode('utf-8', 'surrogateescape') + b'\0' for entry in entries for field in entry)


BASE_FAILING = APP.replace('eval(x)', 'eval(y)')       # the base version: line 4 differs
CHANGED_LINE_4 = patch_text([(4, 1, 4, 1, ['-    return eval(y)', '+    return eval(x)'])])
CHANGED_LINE_1 = patch_text([(1, 1, 1, 1, ['-import sys', '+import os'])])
BASE_UNCHANGED = APP.replace('import os', 'import sys')    # the base version: only line 1 differs


def git_scenarios():
    """Named starting states: (patch, base file, whether the gate fails). A changes line 4, the finding's line (new,
    exit status 1); B changes line 1 only, and the base report has the finding on the same text (pre-existing, exit 0)."""
    return {'A': (CHANGED_LINE_4, BASE_FAILING, 1), 'B': (CHANGED_LINE_1, BASE_UNCHANGED, 0)}


def base_report(scenario):
    document = sarif_document()
    document['runs'][0]['results'][0]['partialFingerprints'] = {'k': 'base'}
    return document


@pytest.fixture
def git_scan(project, tmp_path, monkeypatch):
    """run(git, scenario) is the CLI's --import-sarif --base scan with scan_repo's git calls answered by `git`."""
    (project / '.git').mkdir()                      # the work tree top scan_repo looks for before it runs git
    (project / '.git' / 'HEAD').write_text('ref: refs/heads/main\n')
    (tmp_path / 'head.sarif').write_bytes(sarif_bytes(sarif_document()))
    (tmp_path / 'base.sarif').write_bytes(sarif_bytes(base_report('B')))

    def run(git, *more):
        monkeypatch.setattr(scan_repo.subprocess, 'run', git)
        return cli(project, '--json', '--import-sarif', tmp_path / 'head.sarif', '--base-sarif', tmp_path / 'base.sarif',
                   '--base', 'origin/main', *more)

    return run


def strict_listing(listing):
    """The paths a `git diff --name-status -z` listing says changed and are not deleted, or None when the bytes are
    not that format: NUL-ended fields, a status of A, M, T or D and one path, or R or C with 3 digits and two."""
    if not listing.endswith(b'\0'):
        return None if listing else set()
    fields, changed, index = listing.split(b'\0')[:-1], set(), 0
    try:
        while index < len(fields):
            status = fields[index].decode()
            count = 2 if re.fullmatch(r'[RC][0-9]{3}', status) else 1 if re.fullmatch(r'[AMTD]', status) else None
            names = [name.decode() for name in fields[index + 1:index + 1 + count]] if count else []
            if not count or len(names) != count or not all(names):
                return None
            if status != 'D':
                changed.add(names[-1])
            index += 1 + count
    except UnicodeDecodeError:
        return None
    return changed


def strict_patch(patch):
    """(the new line numbers `patch` adds, {new line: old line} of the lines it leaves unchanged inside its hunks, and the
    list of (last new line of a hunk, old lines minus new lines of it)), or None when it is not a unified diff with exact
    hunk counts, in order, with the same offset between the old and new file at the start of each hunk: one header line,
    then hunks."""
    rows = patch.split('\n')
    if rows[-1] == '':
        rows.pop()
    first = next((i for i, row in enumerate(rows) if row.startswith('@@')), None)
    if not first:
        return None
    added, context, shifts, old, new, index = set(), {}, [], 1, 1, first
    while index < len(rows):
        match = re.fullmatch(r'@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@', rows[index])
        if not match:
            return None
        old_start, old_count, new_start, new_count = (int(x) if x is not None else 1 for x in match.groups())
        old_start, new_start = old_start + (old_count == 0), new_start + (new_count == 0)
        if new_start < new or old_start - new_start != old - new:
            return None
        old, new, index = old_start, new_start, index + 1
        shifts.append((new_start + new_count - 1, old_count - new_count))
        while old_count or new_count:
            row = rows[index] if index < len(rows) else None
            if row is None:
                return None
            if row.startswith('\\'):
                index += 1
                continue
            if row[:1] == '+' and new_count:
                added.add(new)
                new, new_count = new + 1, new_count - 1
            elif row[:1] == ' ' and old_count and new_count:
                context[new] = old
                old, new, old_count, new_count = old + 1, new + 1, old_count - 1, new_count - 1
            elif row[:1] == '-' and old_count:
                old, old_count = old + 1, old_count - 1
            else:
                return None
            index += 1
        while index < len(rows) and rows[index].startswith('\\'):
            index += 1
    return added, context, shifts


def strict_added(patch):
    """The new line numbers `patch` adds, or None when it is not a strict unified diff (strict_patch)."""
    parsed = strict_patch(patch)
    return None if parsed is None else parsed[0]


def strict_old_line(patch, line):
    """The line of the base file that the head file's `line` is, by a strict patch, when the patch leaves it unchanged;
    None when the patch adds it or is not a strict unified diff."""
    parsed = strict_patch(patch)
    if parsed is None or line in parsed[0]:
        return None
    added, context, shifts = parsed
    if line in context:
        return context[line]
    return line + sum(shift for last, shift in shifts if last < line)


def strict_names(listing):
    """The names (bytes: git's names are not always UTF-8) of a `git ls-files -z` listing, or None when it is not
    NUL-ended, non-empty names."""
    if not listing.endswith(b'\0'):
        return None if listing else set()
    names = listing.split(b'\0')[:-1]
    return None if not all(names) else set(names)


def git_removes_finding(listing, patch, base):
    """True when git's answers state, by the strict formats above, that app.py did not change, or that line 4 (head text
    `HEAD_LINE`) is one line the change leaves as it was, which the base file (strictly decoded) has with the same
    covered text at the line the patch maps it to: the finding is then pre-existing. A line the base file does not hold,
    holds differently, or cannot be decoded, is no removal."""
    changed = strict_listing(listing)
    if changed is not None and 'app.py' not in changed:
        return True
    old = strict_old_line(patch, 4) if isinstance(patch, str) else None
    try:
        rows = base.decode('utf-8').split('\n') if isinstance(base, bytes) and old else []
    except UnicodeDecodeError:
        return False
    return old is not None and 0 < old <= len(rows) and covered(rows[old - 1]) == covered(HEAD_LINE)


def lexical(rng):
    return rng.choice(LEXICAL)


def git_bundle(rng, scenario):
    """A valid answer set for `scenario`, as the structure the classes below change before it is rendered."""
    patch, base, _ = git_scenarios()[scenario]
    old, new = (4, 4) if scenario == 'A' else (1, 1)
    rows = ['-    return eval(y)', '+    return eval(x)'] if scenario == 'A' else ['-import sys', '+import os']
    return {'entries': [['M', 'app.py']], 'hunks': [[old, 1, new, 1, list(rows)]], 'header': list(PATCH_HEADER),
            'base': base.encode(), 'codes': {}, 'stderr': {}, 'raises': {}}


def render(bundle):
    return FakeGit(listing=listing_bytes(bundle['entries']), patch=patch_text(bundle['hunks'], bundle['header']),
                   base=bundle['base'], codes=bundle['codes'], stderr=bundle['stderr'], raises=bundle['raises'])


def mutate_bundle(rng, bundle, kind):
    """One change of the class `kind` to a valid answer set; a status may become any value, an unknown one included."""
    entry, hunk = rng.choice(bundle['entries']), rng.choice(bundle['hunks'])
    if kind == 'wrong-type':
        wrong_type_field(rng, bundle, entry, hunk)
    elif kind == 'nested':
        nested_answers(rng, bundle)
    elif kind == 'lookalike':
        lookalike_answers(rng, bundle, entry, hunk)
    else:
        failing_git(rng, bundle)
    return bundle


def wrong_type_field(rng, bundle, entry, hunk):
    """One field in turn, replaced by a value of another lexical type."""
    field = rng.choice(['status', 'path', 'old-start', 'old-count', 'new-start', 'new-count', 'row', 'header'])
    value = lexical(rng)
    if field in ('status', 'path'):
        entry[0 if field == 'status' else -1] = value
    elif field == 'row':
        row = rng.randrange(len(hunk[4]))
        hunk[4][row] = value + hunk[4][row][1:]
    elif field == 'header':
        bundle['header'][rng.randrange(len(bundle['header']))] = value
    else:
        hunk[['old-start', 'old-count', 'new-start', 'new-count'].index(field)] = value


def nested_answers(rng, bundle):
    """Very long paths, very many hunks, very many entries."""
    depth = rng.choice([1, 50, 500, 2000, 4000])
    mode = rng.randrange(3)
    if mode == 0:
        bundle['entries'].append(['A', '/'.join(['d'] * depth) + '/f.py'])
    elif mode == 1:
        bundle['hunks'] += [[10 + 3 * i, 1, 10 + 3 * i, 1, ['-a', '+b']] for i in range(depth)]
    else:
        bundle['entries'] += [['M', f'dir{i}/f{i}.py'] for i in range(depth)]


def lookalike_answers(rng, bundle, entry, hunk):
    """Names and numbers that differ from valid ones by case, space or invisible text; duplicated entries and hunks."""
    mode = rng.randrange(5)
    if mode == 0:
        entry[-1] = sprinkle(rng, entry[-1]).replace('\x00', '')      # a name never holds the listing's separator
    elif mode == 1:
        entry[0] = sprinkle(rng, entry[0])
    elif mode == 2:
        bundle['entries'].append(list(entry))
    elif mode == 3:
        bundle['hunks'].append(list(hunk))
    else:
        row = rng.randrange(len(hunk[4]))
        hunk[4][row] = rng.choice(['+', '-', ' ']) + sprinkle(rng, hunk[4][row][1:]) if rng.random() < .5 else \
            sprinkle(rng, hunk[4][row])


def failing_git(rng, bundle):
    """Git's own failure modes: a failing exit status, warnings on stderr, a timeout, a cut-short answer."""
    mode = rng.randrange(6)
    key = rng.choice(['name-status', 'patch', 'show', 'rev-parse', 'merge-base'])
    if mode == 0:
        bundle['codes'][key] = rng.choice([1, 2, 128, 255])
    elif mode == 1:
        bundle['stderr'][key] = rng.choice(['warning: refname is ambiguous', '\x1b[31mfatal\x1b[0m', 'x' * 100000])
    elif mode == 2:
        bundle['raises'][key] = rng.choice([subprocess.TimeoutExpired('git', 120), OSError('no git'), PermissionError('denied')])
    elif mode == 3:
        bundle['hunks'][0][4].pop()
    elif mode == 4:
        bundle['entries'][0].pop(rng.randrange(len(bundle['entries'][0])))
    else:
        bundle['header'] = []


def corrupt_git(rng, git, keys=('name-status', 'patch', 'show')):
    """The rendered answers with a byte-level corruption of the listing, the patch or the base file."""
    key = rng.choice(keys)
    data = corrupt_bytes(rng, git.answers[key] if isinstance(git.answers[key], bytes) else git.answers[key].encode())
    if key == 'name-status' and data and not data.endswith(b'\0'):
        data += b'\0'        # git writes a NUL after every field of a -z listing, the last one included
    git.answers[key] = data
    return git


def drive_git(fuzz, git_scan, count=CASES):
    def make(kind):
        def case(number, rng):
            scenario = rng.choice('AB')
            bundle = git_bundle(rng, scenario)
            git = render(mutate_bundle(rng, bundle, kind))
            if kind == 'malformed' and rng.random() < .5:
                git = corrupt_git(rng, git)
            git_scan(git)
        return case

    for kind in ('malformed', 'wrong-type', 'nested', 'lookalike'):
        fuzz.run(f'git {kind}', count, make(kind))
    # the parsers called directly: a value or a DiffError
    fuzz.run('git direct', count, lambda number, rng: direct_git(rng))


def direct_git(rng):
    """changes_since(), stage_base() and added_lines() fed generated answers: a value, or DiffError only."""
    bundle = mutate_bundle(rng, git_bundle(rng, rng.choice('AB')), rng.choice(['malformed', 'wrong-type', 'nested', 'lookalike']))
    git = render(bundle)
    with contextlib.ExitStack() as stack:
        stack.enter_context(pytest.MonkeyPatch.context()).setattr(scan_repo.subprocess, 'run', git)
        try:
            scan_repo.changes_since(Path('/'), 'origin/main', {'app.py'})
        except scan_repo.DiffError:
            pass
        triage.added_lines(git.answers['patch'])


def test_git_output_generated_cases(fuzz, git_scan):
    drive_git(fuzz, git_scan)


def test_a_patch_that_does_not_parse_leaves_every_finding_in_the_file_new(fuzz, git_scan):
    """The refusal of the patch parser is toward 'new': an unparsable patch of a changed file never passes the gate."""
    def case(number, rng):
        bundle = git_bundle(rng, 'B')       # the finding is on an unchanged line: pre-existing when the patch parses
        assert git_scan(render(bundle))[0] == 0
        patch = patch_text(bundle['hunks'], bundle['header'])
        broken = rng.choice([patch[:rng.randrange(1, len(patch) - 1)] if len(patch) > 3 else 'x', patch.replace('@@ -1,1', '@@ -9,9', 1),
                             patch + '+extra\n', patch.replace('+import os', 'import os'), patch.replace('@@ -1,1 +1,1 @@', 'junk')])
        git = render(bundle)
        git.answers['patch'] = broken
        if strict_added(broken) is None:
            assert git_scan(git)[0] == 1, f'an unparsable patch: {broken!r}'
    fuzz.run('git unparsable patch', CASES, case)


def test_a_base_in_a_folder_that_is_no_git_work_tree_is_refused_with_exit_status_2(git_scan, project):
    shutil.rmtree(project / '.git')
    assert git_scan(render(git_bundle(Fuzz(SEED).rng('no work tree', 0), 'B')))[0] == 2


def test_the_base_file_size_limit_at_just_under_at_and_just_over(git_scan):
    """stage_base() leaves out a base file over MAX_FILE_BYTES, so its finding counts as new (exit status 1)."""
    pad = lambda size: (BASE_UNCHANGED.encode() + b'#' * (size - len(BASE_UNCHANGED.encode())))
    def check(case):
        delta, expected = case
        git = render(git_bundle(None, 'B'))
        git.answers['show'] = pad(scan_repo.MAX_FILE_BYTES + delta)
        assert git_scan(git)[0] == expected, f'{delta:+d} bytes'
    boundaries('base file size limit', [(-1, 0), (0, 0), (1, 1)], check)


def git_gate_property(fuzz, git_scan, count=2 * CASES, label='git gate'):
    assert git_scan(render(git_bundle(None, 'A')))[0] == 1, 'the starting answers must fail the gate'

    def case(number, rng):
        bundle = git_bundle(rng, 'A')
        kind = ('wrong-type', 'lookalike', 'malformed', 'nested')[number % 4]
        git = render(mutate_bundle(rng, bundle, kind))
        if rng.random() < .3:
            git = corrupt_git(rng, git, ('patch', 'show'))
        code = git_scan(git)[0]
        removed = git_removes_finding(git.answers['name-status'], git.answers['patch'], git.answers['show'])
        seen.add((removed, code))
        assert code in (EXIT if removed else (1, 2)), \
            f'exit status {code} for answers that do not remove the finding: {git.answers["name-status"]!r} {git.answers["patch"]!r}'
    seen = set()
    fuzz.run(label, count, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1), (False, 2)})


def test_git_output_gate_bypass_property(fuzz, git_scan):
    git_gate_property(fuzz, git_scan)


# ------------------------------------------------------------------ kind 4: the findings store

ADOPT = 3        # the index of `--adopt-baseline` in Store.actions below
STORE_NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)      # the clock of every store case
STORE_ARGS = ('--store', None, '--repository', 'acme/web')
REASON = ('--reason', 'checked', '--actor', 'alice')


@pytest.fixture
def stored(tmp_path, monkeypatch):
    """A store of one imported run whose only finding has had its risk accepted and then revoked, and the command
    lines that use it. fresh() copies the pristine file for each case."""
    project = tmp_path / 'work-tree'
    project.mkdir()
    (project / 'app.py').write_text(APP)
    (project / '.git').mkdir()
    (project / '.git' / 'HEAD').write_text('ref: refs/heads/main\n')
    report = tmp_path / 'stored-report.sarif'
    report.write_bytes(sarif_bytes(sarif_document()))
    nothing = sarif_document()                    # the same report with no result: the finding it had is then fixed
    nothing['runs'][0]['results'] = []
    empty_report = tmp_path / 'stored-empty-report.sarif'
    empty_report.write_bytes(sarif_bytes(nothing))
    pristine = tmp_path / 'pristine.db'
    monkeypatch.setattr(finding_store, 'utc_now', lambda: STORE_NOW)      # every stored time, and so every case, repeats
    until = (STORE_NOW + timedelta(days=30)).strftime('%Y-%m-%d')
    scan_args = (project, '--import-sarif', report, '--json')
    assert cli(*scan_args, '--store', pristine, '--repository', 'acme/web')[0] == 1
    assert cli(project, '--store', pristine, '--repository', 'acme/web', '--accept-risk', '1', '--until', until, *REASON)[0] == 0
    assert cli(project, '--store', pristine, '--repository', 'acme/web', '--revoke-risk', '1', *REASON)[0] == 0
    with closing(sqlite3.connect(pristine)) as db:       # a baseline row too, so that its columns hold values to damage
        db.execute('INSERT INTO baselines (repository, scope, run_id, actor, adopted_at) VALUES (?, ?, ?, ?, ?)',
                   ('acme/web', 'imported reports', 1, 'carol', finding_store.stamp(STORE_NOW)))
        db.commit()
    with closing(sqlite3.connect(pristine)) as db:
        empty = [t for t in finding_store.STORED_COLUMNS if db.execute(f'SELECT count(*) FROM {t}').fetchone()[0] == 0]
    assert not empty, f'the starting store has no row in {empty}: there is nothing to damage there'

    class Store:
        path = tmp_path / 'case.db'
        actions = [scan_args, (project, '--list-findings'), (project, '--list-findings', '--json'),
                   (project, '--adopt-baseline', '1', '--actor', 'bob'),
                   (project, '--accept-risk', '1', '--until', until, *REASON), (project, '--revoke-risk', '1', *REASON),
                   (project, '--import-sarif', empty_report, '--json')]

        def fresh(self):
            for suffix in ('', '-wal', '-shm', '-journal'):
                Path(f'{self.path}{suffix}').unlink(missing_ok=True)
            shutil.copyfile(pristine, self.path)
            return self.path

        def run(self, action=0):
            return cli(*self.actions[action], '--store', self.path, '--repository', 'acme/web')

    return Store()


def damaged(store, mutate):
    """Run mutate(db) on a fresh copy of the store, through a connection without the table constraints."""
    path = store.fresh()
    with closing(sqlite3.connect(path)) as db:
        mutate(db)
        db.commit()
    return path


def check_store(store, action=None, rng=None):
    """One command on the store in its current state: exit status 0, 1 or 2, a refusal (2) leaves the file unchanged,
    and open_findings() returns or raises StoreError only."""
    action = rng.randrange(len(store.actions)) if action is None else action
    before = store.path.read_bytes() if store.path.exists() else None
    code, out, err = store.run(action)
    if code == 2:
        assert store.path.read_bytes() == before, 'a refused command changed the store'
    try:
        finding_store.open_findings(str(store.path), 'acme/web')
    except finding_store.StoreError:
        pass
    try:
        finding_store.decisions(str(store.path), 'acme/web', 'imported reports', True, [])
    except finding_store.StoreError:
        pass
    return code


SQLITE_TYPES = {'null': [None], 'integer': [0, 1, -1, 10 ** 18], 'real': [1.5, 0.0, -2.5], 'text': ['text', '', ' '],
                'blob': [b'blob', b'']}


def damage_in_memory(path, table, column, value):
    """Set `column` of every row of `table` to `value`, whatever its SQLite type. The table is rebuilt with no declared
    column types and no constraints (a column with a declared type converts an integer or a real set into it to text), so
    the value is stored as given: store_typeof() reads it back. The store is a scratch copy that no case needs to survive
    a crash, so nothing is synced, and no product code runs while it is being damaged."""
    with closing(sqlite3.connect(path)) as db:
        db.execute('PRAGMA synchronous = OFF')
        db.execute('PRAGMA journal_mode = MEMORY')
        names = ', '.join(f'"{row[1]}"' for row in db.execute(f'PRAGMA table_info({table})'))
        db.execute(f'CREATE TABLE damaged ({names})')
        db.execute(f'INSERT INTO damaged SELECT * FROM {table}')
        db.execute(f'DROP TABLE {table}')
        db.execute(f'ALTER TABLE damaged RENAME TO {table}')
        db.execute(f'UPDATE {table} SET "{column}" = ?', (value,))
        db.commit()


def store_typeof(path, table, column):
    """The SQLite type name of each value of `column` in the store at `path`."""
    with closing(sqlite3.connect(path)) as db:
        return {row[0] for row in db.execute(f'SELECT typeof("{column}") FROM {table}')}


def store_columns():
    """[(table, column)]: every column the store checks, those of the current schema included (ADDED_COLUMNS)."""
    tables = {table: dict(fields) for table, fields in finding_store.STORED_COLUMNS.items()}
    for added_to, added in finding_store.ADDED_COLUMNS.values():
        tables[added_to].update(added)
    return [(table, column) for table, fields in tables.items() for column in fields]


def store_replacements():
    return [(table, column, sqlite_type) for table, column in store_columns() for sqlite_type in SQLITE_TYPES]


def mutate_store(rng, store, kind, number):
    """A fresh store with one change of the class `kind`; returns its path."""
    columns = store_columns()
    table, column = columns[number % len(columns)]
    if kind == 'malformed':
        path = store.fresh()
        data = bytearray(path.read_bytes())
        mode = rng.randrange(6)
        if mode == 0:
            data = data[:rng.choice([0, 1, 16, 99, 100, 512, 4096, rng.randrange(len(data))])]
        elif mode == 1:
            for _ in range(rng.randrange(1, 6)):
                data[rng.randrange(min(len(data), 200) if rng.random() < .5 else len(data))] = rng.randrange(256)
        elif mode == 2:
            data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))
        elif mode == 3:
            data = bytearray(rng.choice([b'SQLite format 3\x00' + bytes(rng.randrange(256) for _ in range(200)),
                                         b'not a database\n', bytes(4096), b'\xff' * 100]))
        elif mode == 4:
            start = rng.randrange(len(data))
            data[start:start + rng.randrange(1, 600)] = bytes(rng.randrange(600))
        else:
            data[rng.randrange(len(data)):rng.randrange(len(data))] = b''
        path.write_bytes(bytes(data))
        return path
    if kind == 'wrong-type':           # each field in turn, with each SQLite type in turn
        table, column, sqlite_type = store_replacements()[number % len(store_replacements())]
        value = rng.choice(SQLITE_TYPES[sqlite_type])
        path = store.fresh()
        damage_in_memory(path, table, column, value)
        assert store_typeof(path, table, column) == {sqlite_type}, f'{table}.{column} was not stored as {sqlite_type}'
        return path
    if kind == 'nested':
        depth = rng.choice([1, 10, 100, 1000, 10000, 100000])
        path = store.fresh()
        text = rng.choice(['[', '{"a":', '(', '"']) * depth
        text_columns = [(t, c) for t, fields in finding_store.STORED_COLUMNS.items() for c, k in fields.items()
                        if k.rstrip('?') in ('text', 'empty-text')]
        table, column = text_columns[number % len(text_columns)]
        damage_in_memory(path, table, column, text)
        return path
    path = store.fresh()               # lookalike: a value that differs from a valid one by case, space or invisible text
    with closing(sqlite3.connect(path)) as db:
        values = [row[0] for row in db.execute(f'SELECT {column} FROM {table}')]
    if not values or not isinstance(values[0], str):
        values = ['open', 'fixed', 'P1', 'HIGH', '2026-12-01T00:00:00Z', 'a' * 64, 'x']
    damage_in_memory(path, table, column, sprinkle(rng, str(rng.choice(values))))
    return path


def drive_store(fuzz, store, count=CASES):
    def make(kind):
        def case(number, rng):
            mutate_store(rng, store, kind, number)
            check_store(store, rng=rng)
            if number % 4 == 0:
                check_store(store, action=ADOPT)       # every fourth damaged state also meets the baseline check
        return case

    for kind in ('malformed', 'wrong-type', 'nested', 'lookalike'):
        fuzz.run(f'store {kind}', max(count, len(store_replacements())) if kind == 'wrong-type' and count >= CASES else count,
                 make(kind))


def test_store_generated_cases(fuzz, stored):
    drive_store(fuzz, stored)


def test_every_wrong_type_store_replacement_is_stored_as_that_type(stored, capsys):
    """Each of the replacements of the wrong-type class puts a value of the SQLite type it names in the column: the
    stored typeof() is read back for every one."""
    rng = random.Random(SEED)
    replacements = store_replacements()
    not_stored = []
    for table, column, sqlite_type in replacements:
        path = stored.fresh()
        damage_in_memory(path, table, column, rng.choice(SQLITE_TYPES[sqlite_type]))
        if store_typeof(path, table, column) != {sqlite_type}:
            not_stored.append((table, column, sqlite_type))
    with capsys.disabled():
        print(f'\nstore wrong-type replacements: {len(replacements)}; not stored as that type: {len(not_stored)}')
    assert not_stored == []


def test_store_declared_limits_at_just_under_at_and_just_over(stored):
    """The schema version and the largest whole number a stored count or id may hold, just under, at and over."""
    version = finding_store.SCHEMA_VERSION

    def count(db, value):
        db.execute('CREATE TABLE r AS SELECT * FROM runs')
        db.execute('DROP TABLE runs')
        db.execute('ALTER TABLE r RENAME TO runs')
        db.execute('UPDATE runs SET unidentified = ?', (value,) if value < 2 ** 63 else (float(value),))

    def check(case):
        kind, value, accepted = case
        damaged(stored, (lambda db: db.execute(f'PRAGMA user_version = {value}')) if kind == 'version' else
                (lambda db: count(db, value)))
        code = check_store(stored, 1)
        assert (code == 0) == accepted, f'stored {kind} {value}: exit status {code}'
    boundaries('store limits', [('version', version + d, d == 0) for d in (-1, 0, 1)] +
               [('count', v, ok) for v, ok in ((2 ** 63 - 3, True), (2 ** 63 - 2, True), (2 ** 63 - 1, False), (2 ** 63, False))],
               check)


def store_states_decision(path, now):
    """True when the store, read here with plain SQL, holds an accepted risk that is active at `now`: not revoked
    (no time, actor or reason of a revocation) and expiring after `now`."""
    try:
        with closing(sqlite3.connect(path)) as db:
            return db.execute(
                "SELECT 1 FROM accepted_risks a JOIN findings f ON f.id = a.finding_id WHERE typeof(a.expires_at) = 'text' "
                'AND a.expires_at > ? AND a.revoked_at IS NULL AND a.revoked_by IS NULL AND a.revoked_reason IS NULL '
                'AND a.scope = f.scope', (finding_store.stamp(now),)).fetchone() is not None
    except (sqlite3.Error, UnicodeDecodeError):         # a store that can't be read states no decision
        return False


def store_gate_property(fuzz, store, count=CASES + CASES // 2, label='store gate'):
    store.fresh()
    assert store.run(0)[0] == 1, 'the starting store must fail the gate'

    def case(number, rng):
        if number % 5 == 4:           # the changes that DO state a decision: the revocation undone, the expiry extended
            path = store.fresh()
            with closing(sqlite3.connect(path)) as db:
                db.execute('PRAGMA ignore_check_constraints = ON')
                db.execute(rng.choice(['UPDATE accepted_risks SET revoked_at = NULL, revoked_by = NULL, revoked_reason = NULL',
                                       'UPDATE accepted_risks SET revoked_at = NULL',
                                       "UPDATE accepted_risks SET revoked_by = NULL, expires_at = '2999-01-01T00:00:00Z'",
                                       "UPDATE accepted_risks SET revoked_at = NULL, revoked_by = NULL, revoked_reason = NULL, expires_at = '2000-01-01T00:00:00Z'"]))
                db.commit()
        else:
            mutate_store(rng, store, ('wrong-type', 'lookalike', 'malformed', 'nested')[number % 4], number)
        decides = store_states_decision(store.path, STORE_NOW)
        code = store.run(0)[0]
        seen.add((decides, code))
        assert code in (EXIT if decides else (1, 2)), f'exit status {code} for a store that states no decision'
    seen = set()
    fuzz.run(label, count, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1), (False, 2)})


def test_store_gate_bypass_property(fuzz, stored):
    store_gate_property(fuzz, stored)


# ------------------------------------------------------------------ kind 5: the scanned source files' bytes

def covered(text):
    """The text of a finding's lines as add_fingerprints() compares it: invalid UTF-8 replaced, whitespace collapsed."""
    return re.sub(r'\s+', ' ', text.replace('\r', '').strip())


@pytest.fixture
def source(project, tmp_path):
    """check(bytes) writes app.py with those bytes and imports a report whose finding is on line 4."""
    report, base = tmp_path / 'source-report.sarif', tmp_path / 'source-base.sarif'
    report.write_bytes(sarif_bytes(sarif_document()))
    base.write_bytes(sarif_bytes(base_report('B')))
    finding = {'path': 'app.py', 'start_line': 4, 'end_line': 4}

    class Source:
        root, report_file, base_file = project, report, base

        def direct(self):
            return semgrep_runner_fingerprint([dict(finding)], str(project))[0]['fingerprint']

        def clear(self):
            target = project / 'app.py'
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            elif os.path.lexists(target):
                target.unlink()
            return target

        def put(self, data):
            self.clear().write_bytes(data)

        def scan(self):
            return cli(project, '--json', '--import-sarif', report)

    return Source()


def semgrep_runner_fingerprint(findings, root):
    return runner.add_fingerprints(findings, root)


def line4(rng, kind):
    """The bytes of a source file whose line 4 is the finding's, in the class `kind`."""
    head, tail = 'import os\n\ndef run(x):\n', '\n\n\nprint(run("1"))\n'
    text = '    return eval(x)'
    if kind == 'malformed':
        text = rng.choice([text + '\xff', '\x00' + text, text.replace('eval', 'ev\x00al'), text * 4000, '',
                           text + '\r', text + ' ', text.replace(' ', '\x1f'), text + '\ud800'])
        data = (head + text + tail).encode('utf-8', 'surrogatepass')
        return rng.choice([data, data[:rng.randrange(len(data) + 1)], data + b'\xe2\x82', b'\xef\xbb\xbf' + data,
                           data.replace(b'\n', rng.choice([b'\r\n', b'\r', b'\x00']))])
    if kind == 'nested':
        depth = rng.choice([10, 1000, 100000])
        return (head + '    return ' + '(' * depth + 'x' + ')' * depth + tail).encode()
    return (head + sprinkle(rng, text) + tail).encode('utf-8', 'surrogatepass')


def source_bytes_case(source, kind):
    """A case for a source file whose bytes are generated: the scan still fails on its finding (exit status 1)."""
    def case(number, rng):
        source.put(line4(rng, kind))
        fingerprint = source.direct()
        assert fingerprint is None or re.fullmatch('[0-9a-f]{16}', fingerprint)
        code = source.scan()[0]
        assert code == 1, f'a readable source file under the limit changed the exit status to {code}'
    return case


def source_file_kind_case(source, number, rng):
    """What is at the path is not a regular file's bytes: refused (exit status 2), or an empty or unreadable file."""
    target = source.clear()
    mode = rng.choice(['directory', 'symlink', 'loop', 'fifo', 'missing', 'unreadable', 'empty'])
    if mode == 'directory':
        target.mkdir()
    elif mode == 'symlink':
        target.symlink_to('other.py')
    elif mode == 'loop':
        target.symlink_to('app.py')
    elif mode == 'fifo':
        os.mkfifo(target)
    elif mode == 'unreadable':
        target.write_bytes(APP.encode())
        target.chmod(0)
    elif mode == 'empty':
        target.write_bytes(b'')
    if mode != 'fifo':                      # the scan refuses a pipe before it reads (exit status 2, below)
        fingerprint = source.direct()       # read as add_fingerprints() reads: a value, never an exception
        assert fingerprint is None or re.fullmatch('[0-9a-f]{16}', fingerprint)
    code = source.scan()[0]
    # an empty or an unreadable file is still a regular file the report names: its finding has no fingerprint
    assert code == (1 if mode in ('empty', 'unreadable') else 2), f'a {mode} at the path gave exit status {code}'
    if mode == 'unreadable':
        target.chmod(0o644)


def source_deep_path_case(source, number, rng):
    """A report naming a file many folders down that is not there: refused (exit status 2)."""
    parts = rng.choice([1, 20, 200, 1000])
    document = sarif_document()
    document['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] = \
        '/'.join(['d'] * parts) + '/app.py'
    source.report_file.write_bytes(sarif_bytes(document))
    code = source.scan()[0]
    source.report_file.write_bytes(sarif_bytes(sarif_document()))
    assert code == 2, f'a report naming a missing file {parts} folders down gave exit status {code}'


def source_lookalike_case(source, number, rng):
    """The covered text and a variant of it have one fingerprint exactly when they are the same after whitespace collapses."""
    original = '    return eval(x)'
    variant = rng.choice([sprinkle(rng, original), original.replace(' ', rng.choice([' ', '\t', '\u2003', '\u00a0', '  ']), 1),
                          original + rng.choice([' ', '\t', '\r', '\x0c', '\u3000']), original.upper(), original[::-1]])
    source.put(APP.encode())
    first = source.direct()
    source.put(APP.replace(original, variant).encode('utf-8', 'surrogatepass'))
    second = source.direct()
    text = APP.replace(original, variant).split('\n')[3]
    same = covered(text.encode('utf-8', 'surrogatepass').decode('utf-8', 'replace')) == covered(original)
    assert (first == second) == same, f'{variant!r}: fingerprints {first} and {second}'


def drive_source(fuzz, source, count=CASES):
    fuzz.run('source malformed', count, source_bytes_case(source, 'malformed'))
    fuzz.run('source wrong-type', count, lambda number, rng: source_file_kind_case(source, number, rng))

    def nested(number, rng):
        source_bytes_case(source, 'nested')(number, rng)
        source_deep_path_case(source, number, rng)

    fuzz.run('source nested', count, nested)
    fuzz.run('source lookalike', count, lambda number, rng: source_lookalike_case(source, number, rng))


def test_source_bytes_generated_cases(fuzz, source):
    drive_source(fuzz, source)


def test_source_file_size_limit_at_just_under_at_and_just_over(source):
    """A source file over the 1 MiB per-file limit is refused (exit status 2); a file at the limit is read."""
    def check(case):
        delta, expected = case
        source.put(APP.encode() + b'#' * (scan_repo.MAX_FILE_BYTES + delta - len(APP)))
        assert source.scan()[0] == expected, f'{delta:+d} bytes'
    boundaries('source file size limit', [(-1, 1), (0, 1), (1, 2)], check)


def test_source_text_that_differs_only_in_whitespace_is_the_same_finding_and_anything_else_is_not(fuzz, source):
    """Gate property for the bytes: a finding on an unchanged line is pre-existing only when its covered text, whitespace
    collapsed, is the base version's. Anything else is new (exit status 1) or refused (2)."""
    fuzz_property_source(fuzz, source)


def fuzz_property_source(fuzz, source, count=2 * CASES, label='source gate'):
    base = '    return eval(y)'

    def case(number, rng):
        original = '    return eval(x)'
        target = base if rng.random() < .5 else original
        head_line = rng.choice([sprinkle(rng, target), target.replace(' ', rng.choice(['\t', ' ', '  ', ' ']), 1),
                                target + rng.choice(['\xff', '\x00', '​', ' ']), target.replace('eval', 'eвal')])
        data = APP.replace(original, head_line).encode('utf-8', 'surrogatepass')
        source.put(data)
        code = source_base_scan(source)
        same = covered(head_line.encode('utf-8', 'surrogatepass').decode('utf-8', 'replace')) == covered(base)
        seen.add((same, code))
        assert code in (EXIT if same else (1, 2)), \
            f'exit status {code} for a head line that differs from the base line {base!r}: {head_line!r}'
    seen = set()
    fuzz.run(label, count, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1)})


def source_base_scan(source):
    """The imported --base scan whose finding is on line 4, unchanged since the base version, which has `eval(y)` there."""
    root = source.root
    (root / '.git').mkdir(exist_ok=True)
    (root / '.git' / 'HEAD').write_text('ref: refs/heads/main\n')
    git = FakeGit(listing=listing_bytes([['M', 'app.py']]), patch=CHANGED_LINE_1, base=BASE_FAILING.encode())
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scan_repo.subprocess, 'run', git)
        return cli(root, '--json', '--import-sarif', source.report_file, '--base-sarif', source.base_file, '--base',
                   'origin/main')[0]


# ------------------------------------------------------------------ kind 3, continued: git's file listing

@pytest.fixture
def listing_scan(project, scanner, monkeypatch):
    """run(git) is the CLI's full scan of a git work tree, with `git ls-files` answered by `git` and the scanner
    reporting a new P1 in app.py."""
    scanner.serve(json.dumps(scanner_document()), 1)

    def run(git, *options):
        (project / '.git').mkdir(exist_ok=True)
        (project / '.git' / 'HEAD').write_text('ref: refs/heads/main\n')
        monkeypatch.setattr(scan_repo.subprocess, 'run', git)
        return scanner.scan(*options)

    return run


def listing_git(tracked=('app.py', 'other.py'), untracked=(), ignored=(), **options):
    return FakeGit(tracked=listing_bytes([[name] for name in tracked]), untracked=listing_bytes([[name] for name in untracked]),
                   ignored=listing_bytes([[name] for name in ignored]), **options)


def mutate_listing(rng, kind, git, gate=False):
    """`git` (a valid file listing) with one change of the class `kind`. With `gate`, a listing stays NUL-ended
    names, as git writes them."""
    key = rng.choice(['cached', 'others', 'ignored'])
    names = git.answers['cached'].split(b'\0')[:-1]
    if kind == 'malformed':
        mode = rng.randrange(3)
        if mode == 0:
            git.codes[key] = rng.choice([1, 2, 128])
        elif mode == 1:
            git.raises[key] = rng.choice([subprocess.TimeoutExpired('git', 120), OSError('no git')])
        else:
            data = corrupt_bytes(rng, git.answers[key])
            git.answers[key] = data + b'\0' if gate and data and not data.endswith(b'\0') else data
    elif kind == 'wrong-type':
        value = lexical(rng).encode('utf-8', 'surrogateescape')
        value = value if not gate or value.strip(b'\0') else b'x'
        names[rng.randrange(len(names))] = value
        git.answers['cached'] = b''.join(name + b'\0' for name in names)
    elif kind == 'nested':
        depth = rng.choice([1, 100, 1000, 4000])
        extra = ['/'.join(['d'] * depth) + '/f.py'] if rng.random() < .5 else [f'dir{i}/f{i}.py' for i in range(depth)]
        git.answers[key] += b''.join(name.encode() + b'\0' for name in extra)
    else:
        # a file name never holds a NUL: it is the listing's separator
        names = [sprinkle(rng, name.decode()).replace('\x00', '').encode() if rng.random() < .5 else name for name in names]
        names += [rng.choice(names)] if rng.random() < .3 else []
        git.answers['cached'] = b''.join(name + b'\0' for name in names)
    return git


def drive_scanned_base(fuzz, listing_scan, count=CASES):
    """A --base scan whose scanner scans the base versions too (base_findings): the finding is on a line the change leaves
    alone, so its base version is read from the generated `git show` answer and scanned."""
    def case(number, rng):
        git = render(mutate_bundle(rng, git_bundle(rng, 'B'), ('malformed', 'wrong-type', 'nested', 'lookalike')[number % 4]))
        git.answers['cached'] = listing_bytes([['app.py'], ['other.py']])
        listing_scan(git, '--base', 'origin/main')
    fuzz.run('git scanned base', count, case)


def test_git_output_scanned_base_generated_cases(fuzz, listing_scan):
    drive_scanned_base(fuzz, listing_scan)


def drive_tree_shapes(fuzz, scanner, tmp_path, count=CASES // 4):
    """Full scans of folders (no git) holding links to a folder, to a file, to themselves, to nothing and to somewhere
    outside, and a folder that can't be listed: a result, or exit status 2, never a crash."""
    scanner.serve(json.dumps(scanner_document()), 1)

    def case(number, rng):
        root = tmp_path / f'tree-{number}'
        (root / 'sub').mkdir(parents=True)
        (root / 'app.py').write_text(APP)
        (root / 'sub' / 'other.py').write_text(APP)
        (root / 'env').mkdir()
        (root / 'env' / 'pyvenv.cfg').write_text('home = /usr/bin\n')         # installed packages: a folder a scan leaves out
        (root / 'env' / 'lib.py').write_text(APP)
        for index in range(0 if number % 4 == 0 else rng.randrange(1, 5)):       # every fourth tree has no link
            target = rng.choice(['sub', 'app.py', f'link-{index}', 'missing', '/tmp', '..', 'sub/other.py'])
            (root / f'link-{index}').symlink_to(target)
        locked = number % 4 and rng.random() < .3
        if locked:
            (root / 'sub').chmod(0)
        try:
            cli(root, *(['--json'] if number % 2 else []))       # the console report names the folders a scan left out
        finally:
            (root / 'sub').chmod(0o755)
    fuzz.run('tree shapes', count, case)


def test_tree_shapes_generated_cases(fuzz, scanner, tmp_path):
    drive_tree_shapes(fuzz, scanner, tmp_path)


def drive_fixed(fuzz, scanner, listing_scan, tmp_path, count=CASES // 4):
    """A full scan that finds a result is recorded in a store; the stored row is then changed (a lookalike path, a value of
    another type) and a full scan that finds nothing runs on it: it marks the finding fixed or refuses the store."""
    def case(number, rng):
        store = tmp_path / f'fixed-{number}.db'
        scanner.serve(json.dumps(scanner_document()), 1)
        code, _, err = listing_scan(listing_git(), '--store', store, '--repository', 'acme/web')
        assert code == 1, err
        column = rng.choice(['path', 'status', 'last_seen_run', 'scope'])
        value = sprinkle(rng, 'app.py') if column == 'path' and rng.random() < .5 else rng.choice(
            [v for values in SQLITE_TYPES.values() for v in values])
        if number % 4:         # every fourth case leaves the stored row as it was: the finding is fixed
            damage_in_memory(store, 'findings', column, value)
        scanner.serve(json.dumps({**scanner_document(), 'results': []}), 0)
        listing_scan(listing_git(), '--store', store, '--repository', 'acme/web')
    fuzz.run('store fixed', count, case)


def test_store_fixed_generated_cases(fuzz, scanner, listing_scan, tmp_path):
    drive_fixed(fuzz, scanner, listing_scan, tmp_path)


def test_git_file_listing_generated_cases(fuzz, listing_scan):
    def make(kind):
        def case(number, rng):
            listing_scan(mutate_listing(rng, kind, listing_git()))
        return case

    for kind in ('malformed', 'wrong-type', 'nested', 'lookalike'):
        fuzz.run(f'git listing {kind}', CASES, make(kind))


def test_git_file_listing_gate_bypass_property(fuzz, listing_scan):
    assert listing_scan(listing_git())[0] == 1, 'the starting listing must fail the gate'

    def case(number, rng):
        git = mutate_listing(rng, ('wrong-type', 'lookalike', 'malformed', 'nested')[number % 4], listing_git(), gate=True)
        code = listing_scan(git)[0]
        named = [strict_names(git.answers[key]) for key in ('cached', 'others')]
        removed = git.raises == {} and git.codes == {} and None not in named and all(b'app.py' not in n for n in named)
        seen.add((removed, code))
        assert code in (EXIT if removed else (1, 2)), f'exit status {code} for listings that do not remove the finding: {git.answers}'
    seen = set()
    fuzz.run('git listing gate', 2 * CASES, case)
    expect_outcomes(fuzz, seen, {(True, 0), (False, 1), (False, 2)})


# ------------------------------------------------------------------ the properties detect a bypass; cases replay

def ignoring_unknown_levels(real):
    """A test-only stand-in for load_report that drops a result whose level is not one SARIF defines, instead of refusing."""
    def load(data):
        try:
            document = json.loads(data)
        except ValueError:
            return real(data)
        runs = document.get('runs') if isinstance(document, dict) else None
        for run in runs if isinstance(runs, list) else []:      # anything else goes to the real check
            if isinstance(run, dict) and isinstance(run.get('results'), list):
                run['results'] = [r for r in run['results']
                                  if not (isinstance(r, dict) and 'level' in r and r['level'] not in KNOWN_LEVELS)]
        return real(json.dumps(document).encode())
    return load


def test_the_sarif_property_fails_against_a_stand_in_that_ignores_a_result_with_an_unknown_level(fuzz, project, tmp_path, monkeypatch):
    monkeypatch.setattr(scan_repo, 'load_report', ignoring_unknown_levels(load_report))
    with pytest.raises(AssertionError, match=r'seed=\d+ case=\d+ \[sarif gate\]: exit status 0 for a mutation'):
        sarif_gate_property(fuzz, project, tmp_path)


def test_the_scanner_property_fails_against_a_stand_in_that_ignores_a_result_with_an_unknown_severity(fuzz, scanner, monkeypatch):
    real = runner._validate_results
    allowed = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'BLOCKER', 'ERROR', 'WARNING', 'WARN', 'INFO'}

    def unknown_severity(result):
        extra = result.get('extra') if isinstance(result, dict) else {}
        return isinstance(result, dict) and str((extra if isinstance(extra, dict) else {}).get('severity')).strip().upper() not in allowed

    def dropping(results, cmd):
        if isinstance(results, list):      # anything else, and every result that is not an object, goes to the real check
            results[:] = [r for r in results if not unknown_severity(r)]
        real(results, cmd)
    monkeypatch.setattr(runner, '_validate_results', dropping)
    with pytest.raises(AssertionError, match=r'seed=\d+ case=\d+ \[scanner gate\]: exit status 0 for a mutation'):
        scanner_gate_property(fuzz, scanner)


def test_the_git_property_fails_against_a_stand_in_that_drops_a_file_whose_changes_are_unknown(fuzz, git_scan, monkeypatch):
    real = scan_repo.changes_since

    def dropping(root, base, wanted=None):
        changed, previous, skipped = real(root, base, wanted)
        return {path: lines for path, lines in changed.items() if lines is not None}, previous, skipped
    monkeypatch.setattr(scan_repo, 'changes_since', dropping)
    with pytest.raises(AssertionError, match=r'seed=\d+ case=\d+ \[git gate\]: exit status 0 for answers'):
        git_gate_property(fuzz, git_scan)


def test_a_failure_names_its_seed_and_case_and_one_seed_and_case_replay_it(fuzz, project, tmp_path, monkeypatch):
    monkeypatch.setattr(scan_repo, 'load_report', ignoring_unknown_levels(load_report))
    with pytest.raises(AssertionError) as first:
        sarif_gate_property(Fuzz(SEED), project, tmp_path)
    seed, case = map(int, re.search(r'seed=(\d+) case=(\d+)', str(first.value)).groups())
    assert seed == SEED
    with pytest.raises(AssertionError) as again:       # FUZZ_SEED=<seed> FUZZ_CASE=<case> runs just that case
        sarif_gate_property(Fuzz(seed, only=case), project, tmp_path)
    assert str(again.value) == str(first.value)


def test_fuzz_seed_and_fuzz_case_in_the_environment_select_the_seed_and_the_one_case(monkeypatch):
    monkeypatch.delenv('FUZZ_SEED', raising=False)
    monkeypatch.delenv('FUZZ_CASE', raising=False)
    assert (seeded().seed, seeded().only) == (SEED, None)
    monkeypatch.setenv('FUZZ_SEED', '42')
    monkeypatch.setenv('FUZZ_CASE', '3')
    ran = []
    fuzz = seeded()
    fuzz.run('replay', 10, lambda number, rng: ran.append(number))
    assert (fuzz.seed, ran) == (42, [3])


def test_one_seed_produces_the_same_cases_twice_and_another_seed_other_cases():
    def cases(seed):
        fuzz, made = Fuzz(seed), []
        fuzz.run('replay', 40, lambda number, rng: made.append((rng.random(), sarif_bytes(sarif_mutation(rng, sarif_document(), number)),
                                                              git_bundle(rng, 'A')['hunks'], corrupt_bytes(rng, b'{"runs": []}'))))
        return made

    assert cases(SEED) == cases(SEED)
    assert cases(SEED) != cases(SEED + 1)


def test_a_case_that_hangs_or_crashes_fails_the_test_with_its_seed():
    def hang(number, rng):
        if number == 2:
            while True:
                pass
        if number == 3:         # a regular expression that backtracks without end
            nested_quantifier = re.compile('(' + 'a+' + ')+$')      # built here: the pattern is the point of the case
            nested_quantifier.match('a' * 60 + 'b')

    with pytest.raises(AssertionError, match=r'seed=7 case=2 \[hang\]: hang: no result within 1 seconds'):
        Fuzz(7, seconds=1).run('hang', 5, hang)
    with pytest.raises(AssertionError, match=r'seed=7 case=3 \[hang\]: hang: no result within 1 seconds'):
        Fuzz(7, only=3, seconds=1).run('hang', 5, hang)

    def crash(number, rng):
        raise KeyError('x')

    with pytest.raises(AssertionError, match=r'seed=7 case=0 \[crash\]: crash: KeyError'):
        Fuzz(7).run('crash', 5, crash)


# ------------------------------------------------------------------ the inventory

# Every function and method defined outside tests/ and deploy/ (a function inside another too, named
# `Class.method` or `outer.<locals>.inner`) has one entry in INVENTORY, found by parsing the source, never by
# matching call names. An entry says one of three things:
#   'fuzzed by <test>'                     the generated cases of that test (it exists in this file) reach the function;
#                                          test_inventory_every_fuzzed_function_is_reached_by_the_generated_cases checks it
#   'reads no untrusted input: <reason>'   the reason is one line; a function the search rule below flags as a reader may
#                                          not be marked so, except those in NOT_INPUT_THOUGH_THEY_READ
#   'deferred to F-5.7 (...): <reason>'    reads a webhook body, a GitHub answer or a stored queue value: the GitHub App's
#                                          inputs, which F-5.7 owns (F-5.6 Out of scope); allowed only in the modules F57_MODULES
#   'not fuzzed, no planned item yet: <r>' reads something no roadmap item fuzzes
#   A deferred or not-planned entry is NOT fuzzed yet and never counts as safe: the reader guard below applies only to
#   'reads no untrusted input'. F-5.7 starts from the list the inventory test prints of both kinds.
# A function missing from the table, or an entry whose function is gone, fails the inventory test with its name.
F57 = 'deferred to F-5.7 (the GitHub App, NOT fuzzed yet): '
NOT_PLANNED = 'not fuzzed, no planned item yet: '
# The only modules (and one function) a deferral may name: the ones F-5.7 covers, as ROADMAP.md words it.
F57_MODULES = {'app.py', 'job_store.py', 'queue_maintenance.py', 'job_payload.py', 'worker.py', 'manage_jobs.py'}
F57_FUNCTIONS = {'analyzers/triage.py:changed_lines'}
INVENTORY = {
    'analyzers/finding_store.py': {
        'utc_now': 'reads no untrusted input: returns the clock, which nothing outside the process sets',
        'stamp': 'fuzzed by test_store_generated_cases',
        'parsed': 'fuzzed by test_store_generated_cases',
        'identify': 'fuzzed by test_store_generated_cases',
        'identify.<locals>.<lambda line 166>': 'reads no untrusted input: the sort key of identify (fuzzed by test_store_generated_cases): two line numbers of a finding the parser already accepted',
        'latest_values': 'fuzzed by test_store_generated_cases',
        'shielded': 'fuzzed by test_store_fixed_generated_cases',
        'record_run': 'fuzzed by test_store_generated_cases',
        '_transaction': 'fuzzed by test_store_generated_cases',
        '_check': 'fuzzed by test_store_generated_cases',
        '_migrate': 'fuzzed by test_store_generated_cases',
        '_stored_value': 'fuzzed by test_store_generated_cases',
        '_read_store': 'fuzzed by test_store_generated_cases',
        '_record': 'fuzzed by test_store_generated_cases',
        '_mark_fixed': 'fuzzed by test_store_fixed_generated_cases',
        '_event': 'fuzzed by test_store_fixed_generated_cases',
        '_saw': 'fuzzed by test_store_fixed_generated_cases',
        'accept_risk': 'fuzzed by test_store_generated_cases',
        'revoke_risk': 'fuzzed by test_store_generated_cases',
        'adopt_baseline': 'fuzzed by test_store_generated_cases',
        '_adoptable': 'fuzzed by test_store_generated_cases',
        'decisions': 'fuzzed by test_store_generated_cases',
        '_decide': 'fuzzed by test_store_generated_cases',
        'open_findings': 'fuzzed by test_store_generated_cases',
    },
    'analyzers/sarif_import.py': {
        'load_sarif': 'fuzzed by test_sarif_report_generated_cases',
        'load_report': 'fuzzed by test_sarif_report_generated_cases',
        'same_repository': 'fuzzed by test_sarif_report_generated_cases',
        '_parse': 'fuzzed by test_sarif_report_generated_cases',
        '_object': 'fuzzed by test_sarif_report_generated_cases',
        '_constant': 'fuzzed by test_sarif_report_generated_cases',
        '_integer': 'fuzzed by test_sarif_report_generated_cases',
        '_float': 'fuzzed by test_sarif_report_generated_cases',
        '_check_depth_and_strings': 'fuzzed by test_sarif_report_generated_cases',
        '_read_run': 'fuzzed by test_sarif_report_generated_cases',
        '_repositories': 'fuzzed by test_sarif_report_generated_cases',
        '_check_invocations': 'fuzzed by test_sarif_report_generated_cases',
        '_rules': 'fuzzed by test_sarif_report_generated_cases',
        '_uri_bases': 'fuzzed by test_sarif_report_generated_cases',
        '_read_result': 'fuzzed by test_sarif_report_generated_cases',
        '_read_result.<locals>.<lambda line 313>': 'reads no untrusted input: turns a CWE number _joined already took from a parsed report into text; _read_result is fuzzed by test_sarif_generated_cases',
        '_rule': 'fuzzed by test_sarif_report_generated_cases',
        '_location': 'fuzzed by test_sarif_report_generated_cases',
        '_relative_path': 'fuzzed by test_sarif_report_generated_cases',
        '_severity': 'fuzzed by test_sarif_report_generated_cases',
        '_tags': 'fuzzed by test_sarif_report_generated_cases',
        '_joined': 'fuzzed by test_sarif_report_generated_cases',
        '_fingerprint': 'fuzzed by test_sarif_report_generated_cases',
        '_known': 'fuzzed by test_sarif_report_generated_cases',
        '_object_at': 'fuzzed by test_sarif_report_generated_cases',
        '_text': 'fuzzed by test_sarif_report_generated_cases',
    },
    'analyzers/semgrep_runner.py': {
        'add_fingerprints': 'fuzzed by test_source_bytes_generated_cases',
        '_rows': 'fuzzed by test_source_bytes_generated_cases',
        '_status_line': 'reads no untrusted input: words one line of the summary from findings the parsers have already refused or accepted; reads nothing from outside the process',
        'is_utf8_name': 'fuzzed by test_scanner_output_generated_cases',
        'ascii_name': 'fuzzed by test_scanner_output_generated_cases',
        'ascii_name.<locals>.<lambda line 106>': 'reads no untrusted input: writes one matched byte of a name as \\xNN; ascii_name is fuzzed by test_scanner_output_generated_cases and this reads nothing but that byte',
        'SemgrepInvocationError.__str__': 'fuzzed by test_scanner_output_generated_cases',
        'run_semgrep': 'fuzzed by test_scanner_output_generated_cases',
        'to_github_annotations': 'reads no untrusted input: turns triaged findings into annotation dicts; reads nothing from outside the process (the output escaping is tested in tests/test_scan_repo.py)',
        'summarize_findings': 'fuzzed by test_scanner_output_generated_cases',
        '_confirm_container_cleanup': "not fuzzed, no planned item yet: asks docker about the deployment worker's own container",
        '_bounded_container_run': 'fuzzed by test_scanner_output_generated_cases',
        '_bounded_container_run.<locals>.drain': 'fuzzed by test_scanner_output_generated_cases',
        'verify_docker_sandbox': "not fuzzed, no planned item yet: reads docker's answers for the deployment worker (F-5.7 lists it under Not covered as the operator's own daemon, so no roadmap item fuzzes it)",
        'docker_scan_command': 'reads no untrusted input: builds the docker command line from two environment variables the operator sets and refuses any other value',
        '_spaced_interpreter': 'reads no untrusted input: reads the installed scanner launcher, which the person who runs the scan installed (F-5.6, Out of scope)',
        '_launcher_is_usable': 'reads no untrusted input: reads the installed scanner launcher, which the person who runs the scan installed (F-5.6, Out of scope)',
        '_ensure_semgrep_available': 'fuzzed by test_scanner_output_generated_cases',
        '_local_ruleset': 'fuzzed by test_scanner_output_generated_cases',
        '_parse_json_or_raise': 'fuzzed by test_scanner_output_generated_cases',
        '_unique_keys': 'fuzzed by test_scanner_output_generated_cases',
        '_validate_results': 'fuzzed by test_scanner_output_generated_cases',
        '_validate_results.<locals>.invalid': 'fuzzed by test_scanner_output_generated_cases',
        '_normalize_results': 'fuzzed by test_scanner_output_generated_cases',
        '_rule_rating': 'fuzzed by test_scanner_output_generated_cases',
        '_rel_to_repo_root': 'fuzzed by test_scanner_output_generated_cases',
        '_normalize_severity': 'fuzzed by test_scanner_output_generated_cases',
        '_severity_floor': 'reads no untrusted input: the --severity-floor option, written by the person who runs the scan (F-5.6, Out of scope)',
        '_unknown_severity_floor': 'fuzzed by test_scanner_output_generated_cases',
        '_annotation_level': 'reads no untrusted input: maps a triaged finding to a level; reads nothing from outside the process',
        '_sev_order': 'reads no untrusted input: looks up a severity in a fixed table for the --severity-floor option, written by the person who runs the scan',
        '_chunk': 'reads no untrusted input: splits a list the caller built into slices; reads nothing from outside the process',
        '_fmt_semgrep_error': 'fuzzed by test_scanner_output_generated_cases',
    },
    'analyzers/triage.py': {
        'is_source_path': 'fuzzed by test_git_output_generated_cases',
        'ChangedLines.__init__': 'fuzzed by test_git_output_generated_cases',
        'ChangedLines.base_line': 'fuzzed by test_git_output_generated_cases',
        'added_lines': 'fuzzed by test_git_output_generated_cases',
        'changed_lines': "deferred to F-5.7 (the GitHub App, NOT fuzzed yet): reads one entry of GitHub's changed-files list (named in F-5.7)",
        'is_test_path': 'fuzzed by test_git_output_generated_cases',
        'severity_rank': 'reads no untrusted input: looks a severity string up in a fixed table; the parsers refuse an unknown severity before it gets here (test_scanner_output_gate_bypass_property, test_sarif_gate_bypass_property)',
        'priority': 'fuzzed by test_git_output_generated_cases',
        'baseline_counts': 'fuzzed by test_git_output_generated_cases',
        'needs_base': 'fuzzed by test_git_output_generated_cases',
        'sorted_lines': 'fuzzed by test_git_output_generated_cases',
        'touches': 'fuzzed by test_git_output_generated_cases',
        'triage': 'fuzzed by test_git_output_generated_cases',
        'triage.<locals>.<lambda line 292>': 'reads no untrusted input: the sort key of triage: a priority, a flag, a path and a line of findings already ranked',
        'triage.<locals>.<lambda line 270>': 'reads no untrusted input: the sort key of triage: a path and three fields of findings the parsers already accepted',
        'label': 'fuzzed by test_git_output_generated_cases',
        'most_severe_per_flaw': 'fuzzed by test_git_output_generated_cases',
        'most_severe_per_flaw.<locals>.key': 'fuzzed by test_git_output_generated_cases',
        'gate': 'fuzzed by test_git_output_generated_cases',
    },
    'app.py': {
        '_hmac_sig': F57 + 'webhook bodies and GitHub answers',
        '_bearer': F57 + 'webhook bodies and GitHub answers',
        '_ca_bundle': F57 + 'a start-up environment variable naming a CA bundle (F-5.7 Not covered), not a webhook body',
        '_read_private_key': F57 + 'the private key file the operator names (F-5.7 Not covered), not a webhook body',
        '_create_app_jwt': F57 + 'webhook bodies and GitHub answers',
        'GitHubRateLimitError.__init__': F57 + 'webhook bodies and GitHub answers',
        '_raise_for_rate_limit': F57 + 'webhook bodies and GitHub answers',
        '_gh_request': F57 + 'webhook bodies and GitHub answers',
        '_post_json': F57 + 'webhook bodies and GitHub answers',
        '_patch_json': F57 + 'webhook bodies and GitHub answers',
        '_get_json': F57 + 'webhook bodies and GitHub answers',
        '_get_installation_token': F57 + 'webhook bodies and GitHub answers',
        '_create_check_in_progress': F57 + 'webhook bodies and GitHub answers',
        'create_check_in_progress_with_fallback': F57 + 'webhook bodies and GitHub answers',
        'complete_check_run': F57 + 'webhook bodies and GitHub answers',
        'ChangedFiles.__init__': F57 + 'webhook bodies and GitHub answers',
        'list_changed_files': F57 + 'webhook bodies and GitHub answers',
        'fetch_files': F57 + 'webhook bodies and GitHub answers',
        '_file_contents': F57 + 'webhook bodies and GitHub answers',
        'merge_base_sha': F57 + 'webhook bodies and GitHub answers',
        'base_version_findings': F57 + 'webhook bodies and GitHub answers',
        'run_semgrep_pipeline': F57 + 'webhook bodies and GitHub answers',
        'run_semgrep_pipeline.<locals>._stale': F57 + 'webhook bodies and GitHub answers',
        'run_semgrep_pipeline.<locals>._safe_complete': F57 + 'webhook bodies and GitHub answers',
        'run_semgrep_pipeline.<locals>.scan_base': F57 + 'webhook bodies and GitHub answers',
        '_run_reserved_scan': F57 + 'webhook bodies and GitHub answers',
        'rerequest_scan_jobs': F57 + 'webhook bodies and GitHub answers',
        'run_local_rerequest': F57 + 'webhook bodies and GitHub answers',
        'handle_rerequest': F57 + 'webhook bodies and GitHub answers',
        'health': F57 + 'webhook bodies and GitHub answers',
        'ready': F57 + 'webhook bodies and GitHub answers',
        'webhook': F57 + 'webhook bodies and GitHub answers',
    },
    'check_lock.py': {
        'logical_lines': "reads no untrusted input: reads this project's own lock file (F-5.6, Out of scope)",
        'problems': "reads no untrusted input: reads this project's own lock file (F-5.6, Out of scope)",
        'main': "reads no untrusted input: reads this project's own lock file (F-5.6, Out of scope)",
    },
    'job_payload.py': {
        'identifier': F57 + 'job fields taken from a webhook',
        'sha': F57 + 'job fields taken from a webhook',
        'branch': F57 + 'job fields taken from a webhook',
        'pr_job': F57 + 'job fields taken from a webhook',
    },
    'job_store.py': {
        'JobStore.__init__': F57 + 'stored queue values',
        'JobStore.connect': F57 + 'stored queue values',
        'JobStore.enqueue': F57 + 'stored queue values',
        'JobStore.expand': F57 + 'stored queue values',
        'JobStore.quarantine_legacy': F57 + 'stored queue values',
        'JobStore.recover': F57 + 'stored queue values',
        'JobStore.claim': F57 + 'stored queue values',
        'JobStore.set_check': F57 + 'stored queue values',
        'JobStore.finish': F57 + 'stored queue values',
        'JobStore.retry': F57 + 'stored queue values',
        'JobStore.fail': F57 + 'stored queue values',
        'JobStore.requeue_failed': F57 + 'stored queue values',
        'JobStore.status': F57 + 'stored queue values',
        'JobStore.heartbeat': F57 + 'stored queue values',
        'JobStore.ready': F57 + 'stored queue values',
    },
    'manage_jobs.py': {
        'main': F57 + 'the operator command for the durable queue',
    },
    'queue_maintenance.py': {
        'readonly': F57 + 'the durable queue file that maintenance inspects',
        'inspect_connection': F57 + 'the durable queue file that maintenance inspects',
        'inspect_queue': F57 + 'the durable queue file that maintenance inspects',
        'snapshot': F57 + 'the durable queue file that maintenance inspects',
        'snapshot.<locals>.progress': F57 + 'the durable queue file that maintenance inspects',
        'main': F57 + 'the durable queue file that maintenance inspects',
    },
    'scan_repo.py': {
        'scannable': 'fuzzed by test_git_file_listing_generated_cases',
        'Unchecked.__init__': 'fuzzed by test_git_file_listing_generated_cases',
        'checked': 'fuzzed by test_git_file_listing_generated_cases',
        'is_mode': 'fuzzed by test_git_file_listing_generated_cases',
        'unreadable_path': 'fuzzed by test_git_file_listing_generated_cases',
        'is_work_tree_top': 'fuzzed by test_git_output_generated_cases',
        'work_tree_top': 'fuzzed by test_git_output_generated_cases',
        'linked_folder': 'fuzzed by test_tree_shapes_generated_cases',
        'DiffError.__init__': 'fuzzed by test_git_output_generated_cases',
        'git_refusal': 'fuzzed by test_git_output_generated_cases',
        'git': 'fuzzed by test_git_output_generated_cases',
        'nul_fields': 'fuzzed by test_git_output_generated_cases',
        'name_status': 'fuzzed by test_git_output_generated_cases',
        'git_quoted': 'fuzzed by test_git_output_generated_cases',
        'git_quoted.<locals>.<lambda line 273>': 'reads no untrusted input: quotes one matched character of a name for git; git_quoted is fuzzed by test_git_output_generated_cases and this reads only that character',
        'changes_since': 'fuzzed by test_git_output_generated_cases',
        'stage_base': 'fuzzed by test_git_output_generated_cases',
        'base_findings': 'fuzzed by test_git_output_scanned_base_generated_cases',
        'imported_base': 'fuzzed by test_git_output_generated_cases',
        'environment': 'fuzzed by test_git_file_listing_generated_cases',
        'printable': 'fuzzed by test_scanner_output_generated_cases',
        'source_files': 'fuzzed by test_git_file_listing_generated_cases',
        'source_files.<locals>.unreadable': 'fuzzed by test_tree_shapes_generated_cases',
        'source_files.<locals>.names': 'fuzzed by test_git_file_listing_generated_cases',
        'source_files.<locals>.why': 'fuzzed by test_git_file_listing_generated_cases',
        'skipped_paths': 'fuzzed by test_git_file_listing_generated_cases',
        'log_safe': 'fuzzed by test_scanner_output_generated_cases',
        'print_summary': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'markdown': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'sarif_document': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'Destination.__init__': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'Destination.close': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'folder_handle': 'reads no untrusted input: opens the folder of an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'identity': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'entry': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'recheck': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'temporary_name': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'staged': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'placed': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'discard': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'same_file': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'has_other_name': 'reads no untrusted input: walks the scanned repository (args.root), not an output file, to list names and compare the device and inode of each (lstat) with the output file named; it reads no file content and uses a name only as a path to lstat; its answer can only refuse the write (True, or an OSError that write_problem turns into a refusal), never lower a rank, skip a finding or pass a scan; the refusals are tested in tests/test_scan_repo.py',
        'has_other_name.<locals>.stop': 'reads no untrusted input: the error callback of that listing',
        'write_problem': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'output_clash': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'workflow_commands': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'workflow_commands.<locals>.escaped': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'skipped_note': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'floor_note': 'reads no untrusted input: words a note about the --severity-floor option, written by the person who runs the scan',
        'record_id': 'reads no untrusted input: --accept-risk and --revoke-risk numbers, written by the person who runs the scan (options are out of F-5.6)',
        'expiry': 'reads no untrusted input: --until, written by the person who runs the scan (options are out of F-5.6)',
        'plain_text': 'fuzzed by test_scanner_output_generated_cases',
        'arguments': 'reads no untrusted input: command-line options, written by the person who runs the scan (F-5.6, Out of scope)',
        'store_action_options': 'reads no untrusted input: command-line options, written by the person who runs the scan (F-5.6, Out of scope)',
        'store_action_usage': 'reads no untrusted input: command-line options, written by the person who runs the scan (F-5.6, Out of scope)',
        'store_action_usage.<locals>.flag': 'reads no untrusted input: command-line options, written by the person who runs the scan (F-5.6, Out of scope)',
        'unusable_files': 'fuzzed by test_git_file_listing_generated_cases',
        'time_limit': 'reads no untrusted input: sets a timer; reads nothing',
        'time_limit.<locals>.expired': 'reads no untrusted input: sets a timer; reads nothing',
        'scanner_time': 'reads no untrusted input: sets a timer; reads nothing',
        'scanned': 'fuzzed by test_scanner_output_generated_cases',
        'scanned.<locals>.scan_base': 'fuzzed by test_git_output_scanned_base_generated_cases',
        'labelled': 'fuzzed by test_scanner_output_generated_cases',
        'read_report': 'fuzzed by test_sarif_report_generated_cases',
        'imported': 'fuzzed by test_sarif_report_generated_cases',
        'imported.<locals>.scan_base': 'fuzzed by test_sarif_report_generated_cases',
        'store_scope': 'fuzzed by test_store_generated_cases',
        'store_changed': 'fuzzed by test_store_generated_cases',
        'stored': 'fuzzed by test_store_generated_cases',
        'decided': 'fuzzed by test_store_generated_cases',
        'decided.<locals>.<lambda line 1391>': 'reads no untrusted input: the sort key of decided: fields of findings the parsers already accepted',
        'store_action': 'fuzzed by test_store_generated_cases',
        'print_findings': 'fuzzed by test_scanner_output_generated_cases',
        'output_error': 'reads no untrusted input: formats findings the parsers already accepted into output, and reads nothing from outside the process; its escaping of untrusted text is tested in tests/test_scan_repo.py',
        'read_back': 'reads no untrusted input: reads the --markdown file the person running the scan named, to put it back after an error: an output they chose, not input to the scan',
        'write_outputs': 'reads no untrusted input: handles an output file the person running the scan named: an output they chose, not input to the scan (options are out of F-5.6)',
        'write_outputs.<locals>.<lambda line 1479>': 'reads no untrusted input: builds the Markdown text from findings the parsers already accepted, for a file the person running the scan named',
        'write_outputs.<locals>.<lambda line 1478>': 'reads no untrusted input: builds the SARIF text from findings the parsers already accepted, for a file the person running the scan named',
        'print_report': 'fuzzed by test_scanner_output_generated_cases',
        'main': 'fuzzed by test_sarif_report_generated_cases',
        'checked_run': 'fuzzed by test_git_output_generated_cases',
    },
    'trusted_rules.py': {},
    'worker.py': {
        'find_existing_check': F57 + 'GitHub answers and stored queue values',
        'expand_base_push': F57 + 'GitHub answers and stored queue values',
        'process_job': F57 + 'GitHub answers and stored queue values',
        'run': F57 + 'GitHub answers and stored queue values',
    },
}

# The search rule: a function is flagged as a reader when its code calls or refers to a reading name, by whatever route it
# was reached: dotted (`io.open`, `Path.read_text`, `linecache.getline`), through an import alias, through an assignment
# (`reader = path.read_bytes`), by `getattr(obj, 'read')` with a constant name, or as a bare name passed along
# (`map(open, names)`, `partial(open, mode='rb')`). It is a second guard on top of the table, not the inventory: a flagged
# function may not be marked 'reads no untrusted input'. READING_NAMES maps each name to the module roots it counts for
# (None: any object, as a method).
READING_NAMES = {name: None for name in (
    'open', 'fdopen', 'urlopen', 'urlretrieve', 'Popen', 'communicate', 'execute', 'executemany', 'executescript',
    'cursor', 'read', 'readline', 'readlines', 'readinto', 'read_bytes', 'read_text', 'iterdir', 'rglob', 'glob',
    'scandir', 'git', 'fromfile', 'recv', 'recvfrom', 'mmap', 'getsource', 'readfp', 'read_file', 'read_string', 'popen',
    'getline', 'getlines', 'FileIO', 'pread', 'preadv', 'readv', 'namelist', 'extractall', 'ZipFile', 'TarFile')}
READING_NAMES.update({name: {'subprocess', 'os'} for name in ('run', 'call', 'check_output', 'check_call', 'getoutput',
                                                              'getstatusoutput', 'system')})
READING_NAMES.update({name: {'json', 'pickle', 'marshal', 'yaml', 'tomllib', 'plistlib'} for name in ('load', 'loads')})
READING_NAMES.update({'connect': {'sqlite3', 'socket'}, 'input': {'', 'fileinput'}, 'walk': {'os'}, 'fwalk': {'os'},
                      'listdir': {'os'}, 'copyfile': {'shutil'}, 'copyfileobj': {'shutil'}, 'copy': {'shutil'},
                      'copy2': {'shutil'}, 'unpack_archive': {'shutil'}, 'import_module': {'importlib'},
                      'exec_module': None})
STREAM_NAMES = {'sys.stdin', 'sys.__stdin__'}
READING_MODULES = {'linecache', 'fileinput'}          # any name from these modules reads a file
BARE_READERS = {'open', 'fdopen', 'popen', 'Popen', 'FileIO'}      # a bare reference counts: it is handed on to be called
NOT_THE_INVENTORY = {'tests', 'deploy'}       # the two top folders the inventory leaves out
# Flagged by the search rule, and yet reading nothing a scan's input is: the output files the person running the scan named
# and the installed scanner's launcher (F-5.6 Out of scope).
NOT_INPUT_THOUGH_THEY_READ = {
    'scan_repo.py:folder_handle', 'scan_repo.py:staged', 'scan_repo.py:has_other_name', 'scan_repo.py:read_back',
    'analyzers/semgrep_runner.py:_spaced_interpreter', 'analyzers/semgrep_runner.py:_launcher_is_usable',
    'check_lock.py:main',
}
FUNCTION_KINDS = (ast.FunctionDef, ast.AsyncFunctionDef)


def functions_of(tree):
    """{qualified name: node} for every function and lambda of a module: methods at any depth as `Class.method`, a function
    inside another as `outer.<locals>.inner`, whatever block (`if`, `try`, `with`, `for`) it is written in. A lambda is named
    for the name it is assigned to (`x = lambda ...`, `x = staticmethod(lambda ...)`), else `<lambda line N>`. A second
    function of the same qualified name is kept as `name#2`, so that a table never hides it."""
    assigned = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value = node.value
            if isinstance(value, ast.Call) and value.args:
                value = value.args[0]
            if isinstance(value, ast.Lambda):
                assigned[id(value)] = node.targets[0].id
    found = {}

    def add(name, node):
        while name in found:
            name += '#2'
        found[name] = node

    def walk(parent, prefix):
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, FUNCTION_KINDS + (ast.Lambda,)):
                name = getattr(node, 'name', None) or assigned.get(id(node)) or f'<lambda line {node.lineno}>'
                add(prefix + name, node)
                walk(node, f'{prefix}{name}.<locals>.')
            elif isinstance(node, ast.ClassDef):
                walk(node, prefix + node.name + '.')
            else:
                walk(node, prefix)

    walk(tree, '')
    return found


def aliases_of(tree):
    """{local name: the dotted name it stands for} for the imports of a module and its simple assignments of a dotted name
    (`read = os.read`), so that a call through an alias is seen by its real name."""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update({(a.asname or a.name).split('.')[0]: a.name if a.asname else a.name.split('.')[0] for a in node.names})
        elif isinstance(node, ast.ImportFrom):
            names.update({a.asname or a.name: f'{node.module or ""}.{a.name}' for a in node.names})
        elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.Name, ast.Attribute)):
            dotted = dotted_name(node.value)
            names.update({t.id: dotted for t in node.targets if isinstance(t, ast.Name) and dotted})
    return names


def dotted_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else '?')      # '?': the result of a call or a subscript
    return '.'.join(reversed(parts)) if len(parts) > 1 or isinstance(node, ast.Name) else ''


def reads_input(node, aliases):
    """Whether the function `node` calls or refers to a reading name (READING_NAMES) or `sys.stdin`."""
    for inner in ast.walk(node):
        if isinstance(inner, ast.Call) and dotted_name(inner.func) == 'getattr':
            names = [a.value for a in inner.args[1:2] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            names = [f'.{name}' for name in names]       # any object's attribute of that name
        elif isinstance(inner, (ast.Call, ast.Attribute, ast.Name)):
            names = [dotted_name(inner.func if isinstance(inner, ast.Call) else inner)]
        else:
            continue
        for name in filter(None, names):
            first, _, rest = name.partition('.')
            real = (f'{aliases[first]}.{rest}'.rstrip('.') if first in aliases else name)
            root, _, last = real.rpartition('.')
            roots = READING_NAMES.get(last, False)
            if real in STREAM_NAMES or real.split('.')[0] in READING_MODULES or \
                    (roots is None and (root or isinstance(inner, ast.Call) or last in BARE_READERS)) or \
                    (roots and root.split('.')[0] in roots) or (roots and not root and '' in roots):
                return True
    return False


def inventory_files(root=ROOT):
    """Every Python file `git ls-files` lists under `root`, except under the top folders tests/ and deploy/. No other folder is
    skipped: a dot-folder, build/, dist/ and node_modules/ count when a file in them is tracked."""
    listed = subprocess.run(['git', '-C', str(root), 'ls-files', '-z', '--', '*.py'], capture_output=True, check=True).stdout
    for name in sorted(os.fsdecode(n) for n in listed.split(b'\0') if n):
        if name.split('/')[0] not in NOT_THE_INVENTORY and (Path(root) / name).is_file():
            yield Path(root) / name, name


def parsed_functions(root=ROOT):
    """{'folder/file.py:Qualified.name': (node, whether the search rule flags it)} for every function under `root`."""
    found = {}
    for path, relative in inventory_files(root):
        tree = ast.parse(path.read_text())
        aliases = aliases_of(tree)
        for name, node in functions_of(tree).items():
            found[f'{relative}:{name}'] = (node, reads_input(node, aliases))
    return found


def table_entries(table=None):
    return {f'{module}:{name}': claim for module, names in (table or INVENTORY).items() for name, claim in names.items()}


def inventory_problems(root=ROOT, table=None):
    """What is wrong with the table for the source under `root`, one line each; [] when it is right."""
    entries, functions = table_entries(table), parsed_functions(root)
    test_names = {n.name for n in ast.walk(ast.parse(Path(__file__).read_text())) if isinstance(n, FUNCTION_KINDS)}
    problems = [f'{name}: defined, and not in the table' for name in sorted(functions.keys() - entries.keys())]
    problems += [f'{name}: in the table, and no such function' for name in sorted(entries.keys() - functions.keys())]
    for name, claim in sorted(entries.items()):
        if name not in functions:
            continue
        if claim.startswith('fuzzed by '):
            if not claim[10:].startswith('test_') or claim[10:] not in test_names:
                problems.append(f'{name}: {claim!r} names no test in this file')
        elif claim.startswith(('reads no untrusted input: ', F57, NOT_PLANNED)):
            reason = claim.split(': ', 1)[1]
            if len(reason.strip()) < 10 or '\n' in claim:
                problems.append(f'{name}: the reason is missing or is not one line')
            elif claim.startswith(F57) and name.partition(':')[0] not in F57_MODULES and name not in F57_FUNCTIONS:
                problems.append(f'{name}: deferred to F-5.7, and F-5.7 does not cover this module or function')
            elif functions[name][1] and claim.startswith('reads') and name not in NOT_INPUT_THOUGH_THEY_READ:
                problems.append(f'{name}: reads (by the search rule) and is marked as reading no untrusted input')
        else:
            problems.append(f'{name}: the entry is not "fuzzed by <test>", "reads no untrusted input: <reason>" the F-5.7 deferral or "not fuzzed, no planned item yet: <reason>"')
    return problems


def copy_source(destination):
    """A scratch git repository under `destination` holding a copy of every module the inventory covers; returns it."""
    for path, relative in inventory_files():
        (destination / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination / relative)
    subprocess.run(['git', '-C', str(destination), 'init', '-q'], check=True)
    subprocess.run(['git', '-C', str(destination), 'add', '-A'], check=True)
    return destination


def plant_file(root, relative, text):
    """Write a new file into the scratch repository and track it (`git add`)."""
    (root / relative).parent.mkdir(parents=True, exist_ok=True)
    (root / relative).write_text(text)
    subprocess.run(['git', '-C', str(root), 'add', '--', relative], check=True)


KINDS = ('fuzzed by', 'reads no untrusted input', 'deferred to F-5.7', 'not fuzzed, no planned item yet')


def test_inventory_every_function_and_lambda_outside_tests_and_deploy_is_in_the_table_exactly_once_and_deferred_and_not_planned_entries_are_NOT_fuzzed_yet(capsys):
    assert inventory_problems() == []
    entries = table_entries()
    assert len(entries) == sum(len(names) for names in INVENTORY.values()), 'a function is listed twice'
    counts = {kind: sum(claim.startswith(kind) for claim in entries.values()) for kind in KINDS}
    assert sum(counts.values()) == len(entries) == len(parsed_functions())
    not_fuzzed = sorted(n for n, claim in entries.items() if claim.startswith(KINDS[2:]))
    with capsys.disabled():
        print(f'\ninventory: {len(entries)} functions; ' + '; '.join(f'{kind}: {count}' for kind, count in counts.items()))
        print('NOT fuzzed yet (deferred or not planned), where F-5.7 starts:\n  ' + '\n  '.join(not_fuzzed))


def test_inventory_every_function_the_previous_report_named_as_a_reader_is_fuzzed_by_a_test_that_exists():
    named = ['scan_repo.py:read_report', 'analyzers/sarif_import.py:load_report', 'analyzers/triage.py:added_lines',
             'analyzers/semgrep_runner.py:_validate_results', 'analyzers/semgrep_runner.py:_normalize_results',
             'scan_repo.py:git', 'scan_repo.py:changes_since', 'scan_repo.py:stage_base', 'scan_repo.py:source_files',
             'analyzers/sarif_import.py:_parse', 'analyzers/semgrep_runner.py:_bounded_container_run',
             'analyzers/semgrep_runner.py:_parse_json_or_raise', 'analyzers/semgrep_runner.py:run_semgrep',
             'analyzers/semgrep_runner.py:add_fingerprints', 'analyzers/semgrep_runner.py:_rows',
             'analyzers/finding_store.py:_transaction', 'analyzers/finding_store.py:_check',
             'analyzers/finding_store.py:_read_store', 'analyzers/finding_store.py:_record',
             'analyzers/finding_store.py:_decide', 'analyzers/finding_store.py:accept_risk',
             'analyzers/finding_store.py:revoke_risk', 'analyzers/finding_store.py:adopt_baseline',
             'analyzers/finding_store.py:open_findings', 'analyzers/finding_store.py:_adoptable',
             'analyzers/finding_store.py:_mark_fixed', 'analyzers/finding_store.py:decisions']
    entries = table_entries()
    assert [n for n in named if not entries.get(n, '').startswith('fuzzed by test_')] == []
    # every function the search rule flags is fuzzed, deferred, or on the short list of output and launcher readers
    flagged = {n for n, (_, flag) in parsed_functions().items() if flag}
    assert sorted(n for n in flagged if entries[n].startswith('reads no untrusted input')
                  and n not in NOT_INPUT_THOUGH_THEY_READ) == []


PLANTS = {                  # a function written into a scratch copy of a module: (its qualified name, its source)
    'linecache.getline': ('planted', 'import linecache\n\ndef planted(path, line):\n    return linecache.getline(path, line)\n'),
    'fileinput.input': ('planted', 'import fileinput\n\ndef planted(path):\n    return [row for row in fileinput.input(path)]\n'),
    'open(...).read()': ('planted', 'def planted(path):\n    return open(path).read()\n'),
    'a function that reads nothing': ('planted', 'def planted(a, b):\n    return a + b\n'),
    'a method of a nested class': ('A.B.planted', 'class A:\n    class B:\n        def planted(self):\n            return 1\n'),
    'a function inside a while block': ('planted', 'while True:\n    def planted():\n        return 1\n    break\n'),
    'a function inside a with block': ('planted', 'import contextlib\nwith contextlib.suppress(Exception):\n    def planted():\n        return 1\n'),
    'a function inside a try block': ('planted', 'try:\n    def planted():\n        return 1\nexcept ImportError:\n    pass\n'),
}


@pytest.mark.parametrize('module', ['scan_repo.py', 'analyzers/triage.py', 'analyzers/finding_store.py', 'app.py'])
@pytest.mark.parametrize('plant', sorted(PLANTS))
def test_inventory_fails_naming_a_function_planted_in_a_scratch_copy_of_a_module(plant, module, tmp_path):
    copy_source(tmp_path)
    assert inventory_problems(tmp_path) == []
    name, text = PLANTS[plant]
    with open(tmp_path / module, 'a') as handle:
        handle.write('\n\n' + text)
    assert inventory_problems(tmp_path) == [f'{module}:{name}: defined, and not in the table']


def test_inventory_fails_naming_a_second_function_of_a_name_the_table_already_lists(tmp_path):
    copy_source(tmp_path)
    with open(tmp_path / 'analyzers' / 'triage.py', 'a') as handle:
        handle.write('\n\ndef severity_rank(severity):\n    return open(severity).read()\n')
    assert inventory_problems(tmp_path) == ['analyzers/triage.py:severity_rank#2: defined, and not in the table']


LAMBDA_PLANTS = {           # (module, source appended, the name the inventory must report)
    'a module-level lambda reader': ('scan_repo.py', 'reader = lambda p: open(p).read()\n', 'scan_repo.py:reader'),
    'a class-attribute staticmethod(lambda) reader': (
        'analyzers/triage.py', 'class Planted:\n    read = staticmethod(lambda p: open(p).readline())\n', 'analyzers/triage.py:Planted.read'),
    'a lambda handed to a call': ('scan_repo.py', 'list(map(lambda p: open(p).read(), []))\n', 'scan_repo.py:<lambda line {line}>'),
    'a lambda inside a function': ('app.py', 'def planted_outer(p):\n    return (lambda: open(p).read())()\n',
                                   None),
}


@pytest.mark.parametrize('plant', sorted(LAMBDA_PLANTS))
def test_inventory_fails_naming_a_lambda_planted_in_a_scratch_copy_of_a_module(plant, tmp_path):
    copy_source(tmp_path)
    module, text, name = LAMBDA_PLANTS[plant]
    before = (tmp_path / module).read_text()
    (tmp_path / module).write_text(before + '\n\n' + text)
    line = before.count('\n') + 3          # the first line of the planted text
    problems = inventory_problems(tmp_path)
    assert all(p.endswith(': defined, and not in the table') for p in problems) and problems
    if name:
        assert problems[0].startswith(name.format(line=line) if '{line}' in name else name), problems
    else:
        assert any('planted_outer.<locals>.<lambda line' in p for p in problems), problems


@pytest.mark.parametrize('folder', ['.ci', 'build', 'dist', 'node_modules/pkg', 'scripts', 'tests_extra', 'deploys'])
def test_inventory_fails_naming_a_reader_in_a_tracked_file_of_any_folder_but_tests_and_deploy(folder, tmp_path):
    copy_source(tmp_path)
    plant_file(tmp_path, f'{folder}/qa_reader.py', 'def planted(p):\n    return open(p).read()\n')
    assert inventory_problems(tmp_path) == [f'{folder}/qa_reader.py:planted: defined, and not in the table']


@pytest.mark.parametrize('folder', ['tests', 'deploy'])
def test_inventory_leaves_out_a_tracked_file_under_tests_and_deploy_only_at_the_top_of_the_repository(folder, tmp_path):
    copy_source(tmp_path)
    plant_file(tmp_path, f'{folder}/qa_reader.py', 'def planted(p):\n    return open(p).read()\n')
    assert inventory_problems(tmp_path) == []
    plant_file(tmp_path, f'tools/{folder}/qa_reader.py', 'def planted(p):\n    return open(p).read()\n')
    assert inventory_problems(tmp_path) == [f'tools/{folder}/qa_reader.py:planted: defined, and not in the table']


def test_inventory_fails_a_deferral_outside_the_modules_f_5_7_covers_and_never_counts_a_deferral_as_safe(tmp_path):
    copy_source(tmp_path)
    with open(tmp_path / 'scan_repo.py', 'a') as handle:
        handle.write('\n\n' + PLANTS['open(...).read()'][1])
    table = {**INVENTORY, 'scan_repo.py': {**INVENTORY['scan_repo.py'], 'planted': F57 + 'it is the GitHub App, honestly'}}
    assert inventory_problems(tmp_path, table) == ['scan_repo.py:planted: deferred to F-5.7, and F-5.7 does not cover this module or function']
    table['scan_repo.py']['planted'] = NOT_PLANNED + 'a reason nobody has planned'
    assert inventory_problems(tmp_path, table) == []
    table['scan_repo.py']['planted'] = 'reads no untrusted input: it only looks like a deferral'
    assert 'marked as reading no untrusted input' in inventory_problems(tmp_path, table)[0]
    # a deferral or a not-planned entry is never safe: only 'reads no untrusted input' is allowed to be called that
    assert not any(c.startswith('reads no untrusted input') for c in table_entries().values() if c.startswith((F57, NOT_PLANNED)))


def test_inventory_fails_naming_a_function_deleted_from_a_scratch_copy_of_a_module(tmp_path):
    copy_source(tmp_path)
    path = tmp_path / 'analyzers' / 'triage.py'
    path.write_text(path.read_text().replace('def severity_rank(', 'def severity_rank_renamed('))
    assert sorted(inventory_problems(tmp_path)) == [
        'analyzers/triage.py:severity_rank: in the table, and no such function',
        'analyzers/triage.py:severity_rank_renamed: defined, and not in the table']
    (tmp_path / 'check_lock.py').unlink()
    assert any(p.startswith('check_lock.py:main: in the table') for p in inventory_problems(tmp_path))


def test_inventory_fails_a_reader_marked_as_reading_no_untrusted_input_and_a_claim_with_no_test(tmp_path):
    copy_source(tmp_path)
    with open(tmp_path / 'analyzers' / 'triage.py', 'a') as handle:
        handle.write('\n\n' + PLANTS['linecache.getline'][1])
    table = {**INVENTORY, 'analyzers/triage.py': {**INVENTORY['analyzers/triage.py'],
                                                 'planted': 'reads no untrusted input: it only looks like it reads'}}
    assert inventory_problems(tmp_path, table) == ['analyzers/triage.py:planted: reads (by the search rule) and is marked as '
                                                   'reading no untrusted input']
    table['analyzers/triage.py']['planted'] = 'fuzzed by test_that_does_not_exist'
    assert 'names no test in this file' in inventory_problems(tmp_path, table)[0]
    table['analyzers/triage.py']['planted'] = 'reads no untrusted input: '
    assert 'the reason is missing' in inventory_problems(tmp_path, table)[0]


PLANTED_READERS = {
    'io.open consumed by iteration': 'import io\ndef planted(p):\n    with io.open(p) as stream:\n        return list(stream)\n',
    'a pathlib read through an alias of Path': 'from pathlib import Path as P\ndef planted(p):\n    return P(p).read_bytes()\n',
    'os.read through an aliased module': 'import os as system\ndef planted(fd):\n    return system.read(fd, 10)\n',
    'open imported under another name': 'from io import open as opener\ndef planted(p):\n    return opener(p, "rb").readline()\n',
    'a bound method assigned to a name': 'def planted(path):\n    reader = path.read_text\n    return reader()\n',
    'getattr with a constant name': 'def planted(stream):\n    return getattr(stream, "readlines")()\n',
    'a subprocess through from-import': 'from subprocess import check_output as out\ndef planted():\n    return out(["git", "log"])\n',
    'sqlite3 in a method of a nested class': 'import sqlite3\nclass A:\n    class B:\n        def planted(self, p):\n            return sqlite3.connect(p)\n',
    'standard input': 'import sys\ndef planted():\n    return [line for line in sys.stdin]\n',
    'the original standard input': 'import sys\ndef planted():\n    return sys.__stdin__.read()\n',
    'a directory listing': 'from os import scandir\ndef planted(p):\n    return [e.name for e in scandir(p)]\n',
    'linecache': 'import linecache\ndef planted(p, n):\n    return linecache.getline(p, n)\n',
    'linecache from-import': 'from linecache import getline\ndef planted(p, n):\n    return getline(p, n)\n',
    'fileinput': 'import fileinput\ndef planted(p):\n    return list(fileinput.input(p))\n',
    'open handed to map': 'def planted(names):\n    return list(map(open, names))\n',
    'open handed to partial': 'import functools\ndef planted():\n    return functools.partial(open, mode="rb")\n',
    'io.FileIO': 'import io\ndef planted(p):\n    return io.FileIO(p).read()\n',
    'os.pread': 'import os\ndef planted(fd):\n    return os.pread(fd, 10, 0)\n',
    'os.readv': 'import os\ndef planted(fd, buffers):\n    return os.readv(fd, buffers)\n',
    'zipfile names': 'import zipfile\ndef planted(p):\n    return zipfile.ZipFile(p).namelist()\n',
}
NOT_READERS = {
    'arithmetic': 'def not_a_reader(a, b):\n    return a + b\n',
    'a dict copy and a string join': 'def not_a_reader(d):\n    return ",".join(d.copy())\n',
    'a call named run on a local object': 'def not_a_reader(job):\n    return job.run()\n',
}


def flagged_in(source):
    tree = ast.parse(source)
    aliases = aliases_of(tree)
    return {name for name, node in functions_of(tree).items() if reads_input(node, aliases)}


@pytest.mark.parametrize('form', sorted(PLANTED_READERS))
def test_inventory_rule_finds_a_reader_written_in_each_planted_form(form):
    assert flagged_in(PLANTED_READERS[form]), f'the search rule does not see: {form}'


@pytest.mark.parametrize('form', sorted(NOT_READERS))
def test_inventory_rule_does_not_flag_code_that_reads_nothing(form):
    assert flagged_in(NOT_READERS[form]) == set()


def test_inventory_every_fuzzed_function_is_reached_by_the_generated_cases(project, tmp_path, scanner, git_scan, stored, source,
                                                                          listing_scan):
    wanted = {name.partition(':')[0] + ':' + name.partition(':')[2] for name, claim in table_entries().items()
              if claim.startswith('fuzzed by ')}
    root = str(ROOT)
    reached = set()
    skip = {os.path.join(root, 'tests'), os.path.join(root, 'deploy')}

    def profiler(frame, event, argument):
        if event == 'call':
            file = frame.f_code.co_filename
            if file.startswith(root) and not file.startswith(tuple(skip)):
                reached.add(f'{os.path.relpath(file, root)}:{frame.f_code.co_qualname}')
    small = Fuzz(SEED)
    sys.setprofile(profiler)
    threading.setprofile(profiler)           # the scanner's output is drained on threads
    try:
        for action in range(len(stored.actions)):      # one valid store through every command: runs, events, fixed findings
            stored.fresh()
            stored.run(action)
        drive_sarif(small, project, tmp_path, 8)
        read_or_refused(b'{"version": "2.1.0", "runs": NaN}')
        drive_scanner(small, scanner, 30)
        drive_git(small, git_scan, 30)
        drive_store(small, stored, 24)
        drive_source(small, source, 30)
        drive_scanned_base(small, listing_scan, 12)
        drive_tree_shapes(small, scanner, tmp_path, 16)
        drive_fixed(small, scanner, listing_scan, tmp_path, 16)
        for kind in ('malformed', 'wrong-type', 'nested', 'lookalike'):
            small.run(f'git listing {kind}', 30, lambda number, rng: listing_scan(mutate_listing(rng, kind, listing_git())))
    finally:
        sys.setprofile(None)
        threading.setprofile(None)
    missing = sorted(wanted - reached)
    assert not missing, f'functions the table says are fuzzed that the generated cases never called: {missing}'


def test_every_kind_and_class_ran_at_least_200_generated_cases():
    """After the tests above (the whole file): each input kind and class asked for CASES (200) cases in one run."""
    labels = [f'{kind} {cls}' for kind in ('sarif', 'scanner', 'git', 'git listing', 'store', 'source')
              for cls in ('malformed', 'wrong-type', 'nested', 'lookalike')]
    if not set(labels) <= set(Fuzz.largest):
        pytest.skip('only part of this file ran')
    assert {label: Fuzz.largest[label] for label in labels if Fuzz.largest[label] < 200} == {}


def test_every_wrong_type_driver_runs_every_field_with_every_other_type():
    """After the tests above (the whole file): each field of the valid SARIF report, scanner output and store was replaced by
    each of the other JSON (SQLite) types, which `every_other_type` and `store_replacements` list, in one run."""
    wanted = {'sarif wrong-type': len(every_other_type(sarif_document())),
              'scanner wrong-type': len(every_other_type(scanner_document())),
              'store wrong-type': len(store_replacements())}
    if not set(wanted) <= set(Fuzz.largest):
        pytest.skip('only part of this file ran')
    assert {label: (Fuzz.largest[label], size) for label, size in wanted.items() if Fuzz.largest[label] < size} == {}
    for document in (sarif_document(), scanner_document()):
        fields = [p for p in node_paths(document) if p]
        assert len(every_other_type(document)) == len(fields) * (len(JSON_KINDS) - 1)
    assert {(t, c) for t, c, _ in store_replacements()} == set(store_columns())
    assert {'recorded_schema', 'revoked_at', 'revoked_by', 'revoked_reason'} <= {c for _, c in store_columns()}


def test_a_store_case_reads_no_wall_clock_and_one_seed_and_case_give_the_same_store_bytes(stored):
    """The cases run on the clock `stored` sets (STORE_NOW); nothing in this file or in conftest.py reads the wall clock,
    so the bytes of a stored case do not change with the date it runs on."""
    for name in ('test_parser_fuzz.py', 'conftest.py'):
        tree = ast.parse((Path(__file__).parent / name).read_text())
        clocks = [dotted_name(c.func) for c in ast.walk(tree) if isinstance(c, ast.Call)
                  and dotted_name(c.func).rsplit('.', 1)[-1] in ('now', 'utcnow', 'today', 'time', 'time_ns', 'ctime', 'gmtime')]
        assert clocks == [], f'{name} reads the clock: {clocks}'
    made = []
    for _ in range(2):
        Fuzz(SEED).run('replay store', 12, lambda number, rng: made.append(
            hashlib.sha256(mutate_store(rng, stored, ('wrong-type', 'lookalike', 'malformed', 'nested')[number % 4],
                                        number).read_bytes()).hexdigest()))
    assert made[:12] == made[12:]
    store_gate_property(Fuzz(SEED), stored, count=20, label='store gate without a clock')


def test_a_case_that_runs_past_its_limit_inside_scan_repos_own_time_limit_still_fails_with_its_seed():
    """scan_repo.time_limit() replaces the alarm the cases use, so the limit is enforced a second way as well."""
    def slow(number, rng):
        with scan_repo.time_limit(60):
            time.sleep(1.3)
    with pytest.raises(AssertionError, match=r'seed=7 case=0 \[slow\]: hang: no result within 1 seconds'):
        Fuzz(7, seconds=1).run('slow', 2, slow)

    def spin(number, rng):
        with scan_repo.time_limit(60):
            while True:
                pass
    with pytest.raises(AssertionError, match=r'seed=7 case=0 \[spin\]: hang: no result within 1 seconds'):
        Fuzz(7, seconds=1).run('spin', 2, spin)
