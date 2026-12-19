"""SARIF 2.1.0 import (F-3.1) and its severity table (F-3.2). Offline: synthetic reports only."""
import copy
import json
import re
import time
from pathlib import Path
from urllib.parse import quote

import pytest

from analyzers import sarif_import
from analyzers.sarif_import import SarifImportError, load_sarif
from analyzers.semgrep_runner import _normalize_results, _normalize_severity
from analyzers.triage import priority, triage

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "sarif"
SEMGREP = json.loads((FIXTURES / "semgrep.sarif").read_text())
CODEQL = json.loads((FIXTURES / "codeql.sarif").read_text())


def load(document):
    return load_sarif(json.dumps(document).encode())


def semgrep_with(change):
    """The Semgrep fixture with one change applied to a copy."""
    document = copy.deepcopy(SEMGREP)
    change(document)
    return document


def first_result(document):
    return document["runs"][0]["results"][0]


def first_location(document):
    return first_result(document)["locations"][0]["physicalLocation"]


def with_uri(uri, base="%SRCROOT%"):
    def change(document):
        artifact = first_location(document)["artifactLocation"]
        artifact["uri"] = uri
        if base is None:
            artifact.pop("uriBaseId")
        else:
            artifact["uriBaseId"] = base
    return change


def with_region(region):
    def change(document):
        first_location(document)["region"] = region
    return change


def with_result(**fields):
    def change(document):
        result = first_result(document)
        for key, value in fields.items():
            if value is ...:
                result.pop(key)
            else:
                result[key] = value
    return change


def with_rule_property(key, value):
    def change(document):
        document["runs"][0]["tool"]["driver"]["rules"][0]["properties"][key] = value
    return change


# ------------------------------------ S1 ------------------------------------

def test_findings_have_the_native_keys_plus_tool_and_fingerprint():
    native = next(_normalize_results([{"path": "a.py", "check_id": "r", "start": {"line": 1}, "end": {"line": 1},
                                       "extra": {"message": "m", "severity": "ERROR"}}]))
    for document in (SEMGREP, CODEQL):
        for finding in load(document):
            assert set(finding) == set(native) | {"tool", "fingerprint"}


def test_semgrep_fixture_loads_into_finding_fields():
    assert load(SEMGREP) == [
        {"path": "src/server.js", "start_line": 12, "end_line": 12, "severity": "HIGH",
         "rule_id": "example.js-cross-site-scripting",
         "title": "Request data is written to the response without escaping (cross-site scripting)",
         "message": "Request data is written to the response without escaping (cross-site scripting)",
         "fix": None, "cwe": "CWE-79", "owasp": "A03:2021", "confidence": None, "likelihood": None,
         "tool": "Semgrep OSS", "fingerprint": None},
        {"path": "app/util.py", "start_line": 4, "end_line": 5, "severity": "MEDIUM",
         "rule_id": "example.py-weak-hash", "title": "MD5 is a weak hash", "message": "MD5 is a weak hash",
         "fix": None, "cwe": "CWE-327", "owasp": "A02:2021", "confidence": None, "likelihood": None,
         "tool": "Semgrep OSS", "fingerprint": None},
        {"path": "__tests__/server.test.js", "start_line": 7, "end_line": 7, "severity": "LOW",
         "rule_id": "example.js-debug-log", "title": "Debug logging left in", "message": "Debug logging left in",
         "fix": None, "cwe": None, "owasp": None, "confidence": None, "likelihood": None,
         "tool": "Semgrep OSS", "fingerprint": None},
    ]


def test_codeql_fixture_loads_into_finding_fields():
    findings = load(CODEQL)
    assert [(f["path"], f["start_line"], f["end_line"], f["severity"], f["rule_id"], f["cwe"], f["fingerprint"])
            for f in findings] == [
        ("src/server.js", 12, 12, "HIGH", "js/reflected-xss", "CWE-79, CWE-116", "0123456789abcdef:1"),
        ("src/server.js", 20, 21, "CRITICAL", "js/code-injection", "CWE-94, CWE-95", "fedcba9876543210:1"),
        ("src/server.js", 30, 30, "LOW", "js/unused-local-variable", None, "00ff00ff00ff00ff:1"),
    ]
    assert {f["tool"] for f in findings} == {"CodeQL"}
    assert findings[0]["message"] == "Cross-site scripting vulnerability due to a [user-provided value](1)."


def test_results_whose_kind_is_not_fail_are_not_findings():
    for kind in ("pass", "review", "open", "notApplicable", "informational"):
        assert load(semgrep_with(with_result(kind=kind)))[0]["rule_id"] == "example.py-weak-hash", kind
    assert len(load(semgrep_with(with_result(kind="fail")))) == 3


def test_every_run_is_read_and_tagged_with_its_tool():
    document = {"version": "2.1.0", "runs": SEMGREP["runs"] + CODEQL["runs"]}
    assert [f["tool"] for f in load(document)] == ["Semgrep OSS"] * 3 + ["CodeQL"] * 3


def test_a_report_with_no_results_is_complete_and_empty():
    assert load(semgrep_with(lambda d: d["runs"][0].update(results=[]))) == []


def test_suppressed_results_still_count():
    # A nosemgrep comment or an in-source suppression in the scanned code never hides a finding.
    suppressed = semgrep_with(with_result(suppressions=[{"kind": "inSource"}]))
    assert load(suppressed) == load(SEMGREP)


def test_fingerprint_is_the_partial_fingerprints_value():
    cases = [(None, None), ({}, None), ({"primaryLocationLineHash": "abc:1"}, "abc:1"),
             ({"b": "second", "a": "first"}, "first")]
    for value, expected in cases:
        change = with_result(partialFingerprints=value) if value is not None else (lambda d: None)
        assert load(semgrep_with(change))[0]["fingerprint"] == expected, value


# ------------------------------------ S2 ------------------------------------

RAW_REFUSED = {
    "invalid UTF-8": b'{"version": "2.1.0", "runs": [], "x": "\xff\xfe"}',
    "overlong UTF-8": b'{"version": "2.1.0", "x": "\xc0\xae"}',
    "byte order mark": b"\xef\xbb\xbf" + json.dumps(SEMGREP).encode(),
    "UTF-16": json.dumps(SEMGREP).encode("utf-16"),
    "NaN": json.dumps(SEMGREP).replace('"startLine": 12', '"startLine": NaN').encode(),
    "Infinity": json.dumps(SEMGREP).replace('"startLine": 12', '"startLine": Infinity').encode(),
    "-Infinity": json.dumps(SEMGREP).replace('"startLine": 12', '"startLine": -Infinity').encode(),
    "float overflow": json.dumps(SEMGREP).replace('"startLine": 12', '"startLine": 1e999').encode(),
    "huge integer": json.dumps(SEMGREP).replace('"startLine": 12', '"startLine": ' + "9" * 5000).encode(),
    "duplicate key": json.dumps(SEMGREP).replace('"version": "2.1.0"', '"version": "2.1.0", "version": "2.1.0"').encode(),
    "truncated": json.dumps(SEMGREP).encode()[:-10],
    "not JSON": b"<sarif/>",
    "empty": b"",
    "text": json.dumps(SEMGREP),
    "None": None,
}


@pytest.mark.parametrize("name", RAW_REFUSED)
def test_input_that_is_not_strict_utf8_json_is_refused(name):
    with pytest.raises(SarifImportError):
        load_sarif(RAW_REFUSED[name])


DOCUMENT_REFUSED = {
    "empty object": lambda d: d.clear(),
    "version 2.0.0": lambda d: d.update(version="2.0.0"),
    "version number": lambda d: d.update(version=2.1),
    "no version": lambda d: d.pop("version"),
    "no runs": lambda d: d.pop("runs"),
    "empty runs": lambda d: d.update(runs=[]),
    "runs not a list": lambda d: d.update(runs={}),
    "run not an object": lambda d: d.update(runs=[[]]),
    "no results": lambda d: d["runs"][0].pop("results"),
    "results null": lambda d: d["runs"][0].update(results=None),
    "no tool name": lambda d: d["runs"][0]["tool"]["driver"].pop("name"),
    "tool name with escape": lambda d: d["runs"][0]["tool"]["driver"].update(name="Semgrep\x1b[2J"),
    "failed invocation": lambda d: d["runs"][0]["invocations"][0].update(executionSuccessful=False),
    "invocation without outcome": lambda d: d["runs"][0]["invocations"][0].pop("executionSuccessful"),
    "tool error": lambda d: d["runs"][0]["invocations"][0].update(
        toolExecutionNotifications=[{"level": "error", "message": {"text": "parse error"}}]),
    "tool error level in a list": lambda d: d["runs"][0]["invocations"][0].update(
        toolExecutionNotifications=[{"level": ["error"], "message": {"text": "parse error"}}]),
    "tool error level with a space": lambda d: d["runs"][0]["invocations"][0].update(
        toolExecutionNotifications=[{"level": "error ", "message": {"text": "parse error"}}]),
    "duplicate rule id": lambda d: d["runs"][0]["tool"]["driver"]["rules"].append({"id": "example.js-debug-log"}),
    "rule without id": lambda d: d["runs"][0]["tool"]["driver"]["rules"].append({}),
    "rules not a list": lambda d: d["runs"][0]["tool"]["driver"].update(rules={}),
    "extensions not a list": lambda d: d["runs"][0]["tool"].update(extensions={}),
    "tags not a list": with_rule_property("tags", "CWE-79"),
    "result not an object": lambda d: d["runs"][0]["results"].append("finding"),
    "unknown kind": with_result(kind="failure"),
    "no rule id": with_result(ruleId=...),
    "rule id and rule.id differ": with_result(rule={"id": "example.py-weak-hash"}),
    "rule id with newline": with_result(ruleId="example\nrule"),
    "no message": with_result(message=...),
    "message without text": with_result(message={"id": "default"}),
    "message with terminal escape": with_result(message={"text": "ok\x1b]0;title\x07"}),
    "message with C1 control": with_result(message={"text": "ok\x9b31m"}),
    "message with bidi override": with_result(message={"text": "ok\u202egnp.js"}),
    "fingerprint not a string": with_result(partialFingerprints={"primaryLocationLineHash": 7}),
    "fingerprints not an object": with_result(partialFingerprints=["abc"]),
    # A result without a file location.
    "no locations": with_result(locations=...),
    "empty locations": with_result(locations=[]),
    "logical location only": with_result(locations=[{"logicalLocations": [{"name": "f"}]}]),
    "no artifact location": lambda d: first_location(d).pop("artifactLocation"),
    "no uri": lambda d: first_location(d)["artifactLocation"].pop("uri"),
    "bad second location": lambda d: first_result(d)["locations"].append({"physicalLocation": {
        "artifactLocation": {"uri": "../x.js"}, "region": {"startLine": 1}}}),
    # Lines.
    "no region": lambda d: first_location(d).pop("region"),
    "no start line": with_region({"endLine": 3}),
    "line zero": with_region({"startLine": 0}),
    "negative line": with_region({"startLine": -1}),
    "line as text": with_region({"startLine": "12"}),
    "line as float": with_region({"startLine": 12.0}),
    "line as boolean": with_region({"startLine": True}),
    "end before start": with_region({"startLine": 12, "endLine": 11}),
    "end not an integer": with_region({"startLine": 12, "endLine": "12"}),
}


@pytest.mark.parametrize("name", DOCUMENT_REFUSED)
def test_malformed_documents_yield_no_findings(name):
    with pytest.raises(SarifImportError):
        load(semgrep_with(DOCUMENT_REFUSED[name]))


def test_one_bad_result_after_good_ones_yields_no_findings():
    document = semgrep_with(lambda d: d["runs"][0]["results"][2]["locations"][0]["physicalLocation"]
                            ["artifactLocation"].update(uri="../../etc/passwd"))
    with pytest.raises(SarifImportError):
        load(document)


# Malformed percent escapes and bytes that are not UTF-8: refused before any path check.
URI_UNDECODABLE = ["%c0%ae%c0%ae/x.js", "%e0%80%ae%e0%80%ae/x.js", "%ff.js", "%zz.js", "x%2", "x%"]

# Every path that is not contained, by the rule that refuses it. Each is refused as written, percent-
# encoded once (whether only the separators or every character is encoded) and encoded twice.
PATH_REFUSED = [
    # `..` and `.` segments, and names Windows trims into them.
    "../x.js", "a/../../x.js", "a/..", "..", ".", "./x.js", "a/./x.js", "a/.. /x.js", "a/x.", "a/x.js ",
    # Empty segments: leading slash (absolute, UNC), trailing slash, doubled slash, empty path.
    "/etc/passwd", "//host/share/x.js", "///x.js", "a//x.js", "a/", "",
    # Schemes, drive letters, drive-relative paths and streams: any colon.
    "file:///etc/passwd", "file:x.js", "https://example.com/x.js", "C:/x.js", "C:x.js", "c:x.js", "C:",
    "a/C:x.js", "a/../C:/x.js", "x.js::$DATA",
    # Backslashes: Windows separators, rooted paths and UNC.
    "\\x.js", "\\\\server\\share\\x.js", "\\\\?\\C:\\x.js", "C:\\x.js", "a\\x.js", "..\\x.js",
    # NUL, controls, terminal escapes and bidirectional formatting.
    "x.js\x00", "x\x1b[31m.js", "x\x7f.js", "x\x9b.js", "x\u202e.js", "x\n.js", "x\t.js",
]
# A query or fragment, as written: percent-encoded, `?` and `#` are part of a name.
URI_QUERY_OR_FRAGMENT = ["x.js?raw=1", "x.js#L1", "a/b?.js", "%3F/x.js#"]


def encoded_once(path):
    """The path percent-encoded once, two ways: special characters only, and every character."""
    return [quote(path, safe=""), "".join(f"%{byte:02X}" for byte in path.encode())]


URI_REFUSED = URI_UNDECODABLE + URI_QUERY_OR_FRAGMENT + [
    form for path in PATH_REFUSED for once in encoded_once(path) for form in (path, once, quote(once, safe=""))] + [
    "%25252e%25252e/x.js",                     # `..` on the third decode
    "%2525252525252561.py"]                    # a % escape still left after five forms


@pytest.mark.parametrize("uri", URI_REFUSED)
def test_uris_outside_the_repository_are_refused_raw_and_encoded(uri):
    with pytest.raises(SarifImportError):
        load(semgrep_with(with_uri(uri)))


@pytest.mark.parametrize("path", PATH_REFUSED)
def test_paths_are_checked_after_decoding(path):
    # The same check refuses a declared uri base, which then prefixes every path.
    for once in encoded_once(path):
        with pytest.raises(SarifImportError):
            load(semgrep_with(lambda d: (declared_bases({"WEB": {"uri": once + "/"}})(d), with_uri("x.js", "WEB")(d))))


URI_ACCEPTED = [
    ("src/server.js", "src/server.js", "%SRCROOT%"),
    ("src/server.js", "src/server.js", None),                     # no uriBaseId: relative to the repository
    ("my%20dir/app.py", "my dir/app.py", "%SRCROOT%"),
    ("caf%C3%A9.py", "caf\u00e9.py", "%SRCROOT%"),
    ("src%2Fserver.js", "src/server.js", "%SRCROOT%"),             # an encoded slash is a slash
    ("%73%72%63/server.js", "src/server.js", "%SRCROOT%"),         # every character encoded
    ("100%25.js", "100%.js", "%SRCROOT%"),                         # a literal % that cannot decode again
    ("%2561pp.py", "%61pp.py", "%SRCROOT%"),                       # a literal escape a second decode keeps plain
    ("a%2520b.py", "a%20b.py", "%SRCROOT%"),
    ("%252561pp.py", "%2561pp.py", "%SRCROOT%"),                   # plain on the third decode too
    ("x.js%3Fraw=1", "x.js?raw=1", "%SRCROOT%"),                   # an encoded `?` or `#` is part of a name
    ("x.js%23L1", "x.js#L1", "%SRCROOT%"),
    ("a%2523b.py", "a%23b.py", "%SRCROOT%"),
    ("..x/y..js", "..x/y..js", "%SRCROOT%"),
    (".github/x.yml", ".github/x.yml", "%SRCROOT%"),
    ("~/x.js", "~/x.js", "%SRCROOT%"),
]


@pytest.mark.parametrize("uri, path, base", URI_ACCEPTED)
def test_relative_uris_inside_the_repository_are_read(uri, path, base):
    assert load(semgrep_with(with_uri(uri, base)))[0]["path"] == path


def declared_bases(bases):
    return lambda d: d["runs"][0].update(originalUriBaseIds=bases)


def test_a_declared_relative_uri_base_is_joined():
    document = semgrep_with(lambda d: (declared_bases({"WEB": {"uri": "web/app/"}})(d), with_uri("x.js", "WEB")(d)))
    assert load(document)[0]["path"] == "web/app/x.js"
    based_on_root = {"WEB": {"uri": "web/", "uriBaseId": "%SRCROOT%"},
                     "%SRCROOT%": {"uri": "file:///home/runner/work/example/"}}
    document = semgrep_with(lambda d: (declared_bases(based_on_root)(d), with_uri("x.js", "WEB")(d)))
    assert load(document)[0]["path"] == "web/x.js"


BASE_REFUSED = {
    "undeclared": ({}, "OTHER"),
    "absolute file uri": ({"WEB": {"uri": "file:///srv/web/"}}, "WEB"),
    "absolute path": ({"WEB": {"uri": "/srv/web/"}}, "WEB"),
    "traversal": ({"WEB": {"uri": "../"}}, "WEB"),
    "encoded traversal": ({"WEB": {"uri": "%2e%2e/"}}, "WEB"),
    "no trailing slash": ({"WEB": {"uri": "web"}}, "WEB"),
    "root only": ({"WEB": {"uri": "/"}}, "WEB"),
    "no uri": ({"WEB": {}}, "WEB"),
    "chained base": ({"A": {"uri": "a/"}, "WEB": {"uri": "web/", "uriBaseId": "A"}}, "WEB"),
    "not an object": ({"WEB": "web/"}, "WEB"),
    "bases not an object": (["web/"], "%SRCROOT%"),
}


@pytest.mark.parametrize("name", BASE_REFUSED)
def test_uri_bases_that_could_leave_the_repository_are_refused(name):
    bases, base = BASE_REFUSED[name]
    with pytest.raises(SarifImportError):
        load(semgrep_with(lambda d: (declared_bases(bases)(d), with_uri("x.js", base)(d))))


def test_missing_end_line_is_the_start_line():
    finding = load(semgrep_with(with_region({"startLine": 9})))[0]
    assert (finding["start_line"], finding["end_line"]) == (9, 9)


def test_error_messages_never_repeat_report_text():
    with pytest.raises(SarifImportError) as error:
        load(semgrep_with(with_uri("../\x1b[31mSECRET.js")))
    assert "SECRET" not in str(error.value) and "\x1b" not in str(error.value)


# ------------------------------------ S3 ------------------------------------

def nested(depth):
    return json.dumps(semgrep_with(lambda d: first_result(d)["properties"].update(
        deep=json.loads("[" * depth + "]" * depth)))).encode()


def test_nesting_up_to_the_limit_is_read_and_deeper_is_refused():
    # The fixture's own properties object sits at depth 6, so the array adds the rest.
    load_sarif(nested(sarif_import.MAX_DEPTH - 6))
    for depth in (sarif_import.MAX_DEPTH - 5, 100_000):
        with pytest.raises(SarifImportError):
            load_sarif(nested(depth) if depth < 1000 else b'{"version": "2.1.0", "x": ' + b"[" * depth + b"]" * depth + b"}")


def test_reports_over_the_size_limit_are_refused():
    text = json.dumps(SEMGREP).encode()
    padded = text[:-1] + b" " * (sarif_import.MAX_BYTES - len(text)) + b"}"
    assert len(padded) == sarif_import.MAX_BYTES and len(load_sarif(padded)) == 3
    with pytest.raises(SarifImportError):
        load_sarif(padded + b" ")


def test_strings_over_the_length_limit_are_refused():
    limit = sarif_import.MAX_STRING
    assert load(semgrep_with(with_result(message={"text": "m" * limit})))[0]["message"] == "m" * limit
    for change in (with_result(message={"text": "m" * (limit + 1)}), with_uri("a" * (limit + 1)),
                   lambda d: first_result(d)["properties"].update({"k" * (limit + 1): 1})):
        with pytest.raises(SarifImportError):
            load(semgrep_with(change))


def test_counts_over_the_limits_are_refused(monkeypatch):
    runs = SEMGREP["runs"] * sarif_import.MAX_RUNS
    assert len(load({"version": "2.1.0", "runs": runs})) == 3 * sarif_import.MAX_RUNS
    with pytest.raises(SarifImportError):
        load({"version": "2.1.0", "runs": runs + SEMGREP["runs"]})
    monkeypatch.setattr(sarif_import, "MAX_RESULTS", 5)
    monkeypatch.setattr(sarif_import, "MAX_RULES", 5)
    with pytest.raises(SarifImportError):   # 6 results, 6 rules in two runs
        load({"version": "2.1.0", "runs": SEMGREP["runs"] * 2})
    monkeypatch.setattr(sarif_import, "MAX_RULES", 100)
    with pytest.raises(SarifImportError):   # 6 results
        load({"version": "2.1.0", "runs": SEMGREP["runs"] * 2})
    monkeypatch.setattr(sarif_import, "MAX_RESULTS", 100)
    monkeypatch.setattr(sarif_import, "MAX_RULES", 5)
    with pytest.raises(SarifImportError):   # 6 rules
        load({"version": "2.1.0", "runs": SEMGREP["runs"] * 2})


def test_the_limits_are_the_documented_ones():
    docs = (ROOT / "docs" / "triage.md").read_text()
    assert sarif_import.MAX_BYTES == 16 * 1024 * 1024 and "16 MiB" in docs
    for name in ("MAX_DEPTH", "MAX_RUNS", "MAX_RESULTS", "MAX_RULES", "MAX_STRING", "MAX_INTEGER_DIGITS"):
        assert f"| {getattr(sarif_import, name):,} |" in docs, name


def test_parsing_time_is_linear_in_input_size():
    def report(count):
        result = first_result(SEMGREP)
        return json.dumps({"version": "2.1.0", "runs": [dict(SEMGREP["runs"][0], results=[result] * count)]}).encode()

    def seconds(data):
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            load_sarif(data)
            best = min(best, time.perf_counter() - start)
        return best

    small, large = report(2_000), report(16_000)
    assert len(large) / len(small) > 7.9
    # Linear time takes about 8 times as long; quadratic would take about 64 times.
    assert seconds(large) < 24 * seconds(small)


def test_pathological_uris_and_messages_are_read_in_linear_time():
    start = time.perf_counter()
    for change in (with_uri("%2" * 30_000), with_uri("a/" * 30_000), with_uri("%25" * 20_000 + "2e"),
                   with_result(message={"text": "\u202e" * 60_000})):
        with pytest.raises(SarifImportError):
            load(semgrep_with(change))
    assert time.perf_counter() - start < 5


# ------------------------------------ S4 ------------------------------------

SECURITY_SEVERITY = [
    ("10.0", "CRITICAL"), ("9.0", "CRITICAL"), ("8.9", "HIGH"), ("7.0", "HIGH"), ("6.9", "MEDIUM"),
    ("4.0", "MEDIUM"), ("3.95", "LOW"), ("3.9", "LOW"), ("0.1", "LOW"),
    (9.8, "CRITICAL"), (7, "HIGH"), (4.5, "MEDIUM"), (0.1, "LOW"),
]


@pytest.mark.parametrize("score, severity", SECURITY_SEVERITY)
def test_security_severity_follows_github_thresholds(score, severity):
    # security-severity wins over the rule's level (here error) and the result's.
    for change in (with_rule_property("security-severity", score),
                   lambda d: (with_rule_property("security-severity", score)(d), with_result(level="note")(d))):
        assert load(semgrep_with(change))[0]["severity"] == severity


@pytest.mark.parametrize("score", ["0.0", "0", "0.00", "0.05", 0, 0.0, -0.0])
def test_security_severity_below_0_1_is_no_security_severity(score):
    # GitHub code scanning: low is 0.1 to 3.9, and 0.0 has no security severity. The level decides,
    # exactly as when the property is absent.
    cases = [("error", "HIGH"), ("warning", "MEDIUM"), ("note", "LOW"), (None, "HIGH")]   # rule default: error
    for level, severity in cases:
        set_level = with_result(level=level) if level else (lambda d: None)
        scored = load(semgrep_with(lambda d: (with_rule_property("security-severity", score)(d), set_level(d))))
        unscored = load(semgrep_with(lambda d: (d["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
                                                .pop("security-severity", None), set_level(d))))
        assert scored == unscored and scored[0]["severity"] == severity, level
    finding = load(semgrep_with(lambda d: (with_rule_property("security-severity", score)(d),
                                           with_result(level="error")(d))))[0]
    assert priority(finding["severity"], False) == "P1"


@pytest.mark.parametrize("score", ["10.1", "11", "-1", "-0.1", 10.5, -1, "high", "", " 7", "7.", "7.8.1",
                                   "1e1", "NaN", "Infinity", "\u0667", True, None, [7.0], {"score": 7}])
def test_security_severity_that_is_not_a_number_from_0_to_10_is_malformed(score):
    with pytest.raises(SarifImportError):
        load(semgrep_with(with_rule_property("security-severity", score)))


LEVELS = [
    # (result level, rule default level, severity)
    ("error", None, "HIGH"), ("warning", None, "MEDIUM"), ("note", None, "LOW"), ("none", None, "LOW"),
    (None, "error", "HIGH"), (None, "warning", "MEDIUM"), (None, "note", "LOW"), (None, "none", "LOW"),
    ("note", "error", "LOW"), ("error", "note", "HIGH"),    # the result's level wins over the rule's
    (None, None, "MEDIUM"),                                 # SARIF's default level is warning
]


MISSING = object()
OWN_PRIORITIES = [
    # (tool, path, properties, severity, priority): sast-triage's own priority decides; else the level (note)
    ("sast-triage", "src/server.js", {"priority": "P1"}, "HIGH", "P1"),
    ("sast-triage", "src/server.js", {"priority": "P2"}, "MEDIUM", "P2"),
    ("sast-triage", "__tests__/server.test.js", {"priority": "P2"}, "HIGH", "P2"),
    ("sast-triage", "src/server.js", {"priority": "P3"}, "LOW", "P3"),
    ("sast-triage", "__tests__/server.test.js", {"priority": "P1"}, "LOW", "P3"),   # no P1 in test code
    ("sast-triage", "src/server.js", {"priority": "p1"}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {"priority": "P0"}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {"priority": " P1"}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {"priority": 1}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {"priority": None}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {"priority": ["P1"]}, "LOW", "P3"),
    ("sast-triage", "src/server.js", {}, "LOW", "P3"),
    ("sast-triage", "src/server.js", "P1", "LOW", "P3"),
    ("sast-triage", "src/server.js", MISSING, "LOW", "P3"),
    ("Semgrep OSS", "src/server.js", {"priority": "P1"}, "LOW", "P3"),             # another tool's property
    ("sast-triage ", "src/server.js", {"priority": "P1"}, "LOW", "P3"),
]


@pytest.mark.parametrize("tool, path, properties, severity, rank", OWN_PRIORITIES)
def test_a_sast_triage_report_keeps_its_own_priority(tool, path, properties, severity, rank):
    def change(document):
        document["runs"][0]["tool"]["driver"]["name"] = tool
        with_uri(path)(document)
        result = first_result(document)
        result["level"] = "note"
        result.pop("properties", None)
        if properties is not MISSING:
            result["properties"] = properties
    found = load(semgrep_with(change))[0]
    assert found["severity"] == severity
    assert triage([found], {path: set()})[0]["priority"] == rank


@pytest.mark.parametrize("result_level, rule_level, severity", LEVELS)
def test_levels_map_to_severities(result_level, rule_level, severity):
    def change(document):
        rule = document["runs"][0]["tool"]["driver"]["rules"][0]
        rule["defaultConfiguration"] = {"level": rule_level} if rule_level else {}
        if result_level:
            first_result(document)["level"] = result_level
    assert load(semgrep_with(change))[0]["severity"] == severity


@pytest.mark.parametrize("change", [
    with_result(level="critical"), with_result(level="Error"), with_result(level="ERROR"), with_result(level=""),
    with_result(level=None), with_result(level=3),
    lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].update(defaultConfiguration={"level": "high"}),
    lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].update(defaultConfiguration={"level": None}),
    lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].update(defaultConfiguration="error"),
    lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].update(properties=None),
], ids=["critical", "Error", "ERROR", "empty", "null", "number", "rule high", "rule null", "rule text",
        "properties null"])
def test_unknown_levels_are_malformed(change):
    with pytest.raises(SarifImportError):
        load(semgrep_with(change))


# Every field read as one of SARIF's known strings: any other type or string is malformed, never a traceback.
KNOWN_STRING_FIELDS = {
    "kind": (lambda v: with_result(kind=v), "fail"),
    "level": (lambda v: with_result(level=v), "error"),
    "rule level": (lambda v: lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].update(
        defaultConfiguration={"level": v}), "error"),
    "uriBaseId": (lambda v: lambda d: first_location(d)["artifactLocation"].update(uriBaseId=v), "%SRCROOT%"),
    "notification level": (lambda v: lambda d: d["runs"][0]["invocations"][0].update(
        toolExecutionNotifications=[{"level": v, "message": {"text": "note"}}]), "note"),
}
NOT_KNOWN_STRINGS = {
    "list": lambda known: [known], "object": lambda known: {known: known}, "number": lambda known: 1,
    "float": lambda known: 1.0, "true": lambda known: True, "false": lambda known: False,
    "null": lambda known: None, "empty": lambda known: "", "space": lambda known: known + " ",
    "other case": lambda known: known.swapcase(), "unknown": lambda known: "fatal",
}


@pytest.mark.parametrize("field", KNOWN_STRING_FIELDS)
@pytest.mark.parametrize("value", NOT_KNOWN_STRINGS)
def test_known_string_fields_of_any_other_type_or_value_are_malformed(field, value):
    change, known = KNOWN_STRING_FIELDS[field]
    assert load(semgrep_with(change(known)))   # the known value is read
    with pytest.raises(SarifImportError):
        load(semgrep_with(change(NOT_KNOWN_STRINGS[value](known))))


# A result's rule is the one its id names in the run's rules; a rule index, when given, must name that rule.
MINIMAL = {"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "CodeQL", "rules": [{
        "id": "js/eval", "defaultConfiguration": {"level": "error"}, "properties": {"security-severity": "9.0"}}]}},
    "results": [{"ruleId": "js/eval", "message": {"text": "Code injection"}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "src/app.js"}, "region": {"startLine": 1}}}]}]}]}


def minimal_with(change):
    document = copy.deepcopy(MINIMAL)
    change(document)
    return document


def codeql_with(change):
    document = copy.deepcopy(CODEQL)
    change(document)
    return document


def with_rule_reference(**fields):
    def change(document):
        reference = first_result(document)["rule"]
        for key, value in fields.items():
            if value is ...:
                reference.pop(key)
            else:
                reference[key] = value
    return change


RULE_REFUSED = {
    "id not in the rules": minimal_with(with_result(ruleId="js/eval\u200b")),
    "id and rule.id not in the rules, index on a rule": minimal_with(with_result(ruleId="other",
                                                                                 rule={"id": "other", "index": 0})),
    "Semgrep id not in the rules": semgrep_with(with_result(ruleId="example.js-cross-site-scripting\u200b")),
    "Semgrep id of another case": semgrep_with(with_result(ruleId="EXAMPLE.js-cross-site-scripting")),
    "CodeQL ids not in the rules, index on a rule": codeql_with(lambda d: (
        with_result(ruleId="js/reflected-xss\u200b")(d), with_rule_reference(id="js/reflected-xss\u200b")(d))),
    "CodeQL index on another rule": codeql_with(with_rule_reference(index=2)),
    "CodeQL ruleIndex on another rule": codeql_with(lambda d: (with_rule_reference(index=...)(d),
                                                               with_result(ruleIndex=2)(d))),
    "ruleIndex and rule.index differ": codeql_with(with_result(ruleIndex=1)),
    "index past the rules": codeql_with(with_rule_reference(index=3)),
    "index into the driver's empty rules": codeql_with(with_rule_reference(toolComponent=...)),
    "toolComponent past the extensions": codeql_with(with_rule_reference(toolComponent={"index": 1})),
    "toolComponent without an index": codeql_with(with_rule_reference(toolComponent={"name": "codeql/javascript-queries"})),
    "toolComponent index as text": codeql_with(with_rule_reference(toolComponent={"index": "0"})),
    "toolComponent not an object": codeql_with(with_rule_reference(toolComponent=0)),
    "toolComponent index -1 into the driver": semgrep_with(lambda d: with_result(
        rule={"id": first_result(d)["ruleId"], "toolComponent": {"index": -1}})(d)),
    "index as text": codeql_with(with_rule_reference(index="0")),
    "index as boolean": codeql_with(with_rule_reference(index=False)),
    "index as float": codeql_with(with_rule_reference(index=0.0)),
    "index below -1": codeql_with(with_rule_reference(index=-2)),
    "ruleIndex as a list": semgrep_with(with_result(ruleIndex=[0])),
    "an index with no rules": minimal_with(lambda d: (d["runs"][0]["tool"]["driver"].pop("rules"),
                                                      with_result(ruleIndex=0)(d))),
}


@pytest.mark.parametrize("name", RULE_REFUSED)
def test_a_result_whose_id_or_index_names_no_rule_or_another_is_malformed(name):
    with pytest.raises(SarifImportError):
        load(RULE_REFUSED[name])


RULE_ACCEPTED = {
    "Semgrep ruleIndex of the rule": (SEMGREP, semgrep_with(with_result(ruleIndex=0))),
    "Semgrep ruleIndex -1": (SEMGREP, semgrep_with(with_result(ruleIndex=-1))),
    "CodeQL ruleIndex equal to rule.index": (CODEQL, codeql_with(with_result(ruleIndex=0))),
    "CodeQL rule.index -1": (CODEQL, codeql_with(with_rule_reference(index=-1))),
    "CodeQL no index": (CODEQL, codeql_with(with_rule_reference(index=...))),
    "CodeQL id only": (CODEQL, codeql_with(lambda d: first_result(d).pop("rule"))),
}


@pytest.mark.parametrize("name", RULE_ACCEPTED)
def test_a_result_whose_id_and_index_name_one_rule_reads_as_the_fixture(name):
    fixture, document = RULE_ACCEPTED[name]
    assert load(document) == load(fixture)


def test_the_default_level_applies_only_with_no_rules_and_no_result_level():
    assert [f["severity"] for f in load(MINIMAL)] == ["CRITICAL"]
    no_rules = minimal_with(lambda d: d["runs"][0]["tool"]["driver"].pop("rules"))
    assert [f["severity"] for f in load(no_rules)] == ["MEDIUM"]
    no_rules_error = minimal_with(lambda d: (d["runs"][0]["tool"]["driver"].pop("rules"), with_result(level="error")(d)))
    assert [f["severity"] for f in load(no_rules_error)] == ["HIGH"]


def test_equivalent_high_severity_semgrep_and_codeql_findings_rank_identically():
    semgrep_xss = next(f for f in load(SEMGREP) if f["cwe"] == "CWE-79")
    codeql_xss = next(f for f in load(CODEQL) if f["rule_id"] == "js/reflected-xss")
    assert semgrep_xss["severity"] == codeql_xss["severity"] == _normalize_severity("ERROR") == "HIGH"
    for test_code, expected in ((False, "P1"), (True, "P2")):
        assert priority(semgrep_xss["severity"], test_code) == priority(codeql_xss["severity"], test_code) == expected
    # Through the whole of triage, as PR B will run it: same priority, same gate decision.
    ranked = triage([semgrep_xss, codeql_xss], {})
    assert [(f["priority"], f["new"]) for f in ranked] == [("P1", True), ("P1", True)]


def test_the_severity_table_is_the_documented_one():
    docs = (ROOT / "docs" / "triage.md").read_text()
    for level, severity in sarif_import.LEVEL_SEVERITY.items():
        assert f"| `{level}` | {severity} |" in docs, level
    for floor, severity in sarif_import.SECURITY_SEVERITY:
        assert re.search(rf"\| {floor} to [0-9.]+ \| {severity} \|", docs), floor


# ------------------------------------ S5 ------------------------------------

CWE_TAGS = [
    (["external/cwe/cwe-079"], "CWE-79"),
    (["CWE-79: Improper Neutralization of Input During Web Page Generation"], "CWE-79"),
    (["CWE-614"], "CWE-614"),
    (["security", "external/cwe/cwe-094", "external/cwe/cwe-095"], "CWE-94, CWE-95"),
    (["CWE-79", "external/cwe/cwe-079", "cwe-79: lower case"], "CWE-79"),     # once each
    (["external/cwe/cwe-1333"], "CWE-1333"),
    (["security", "CWE", "CWE-", "CWE-abc", "CWE-79x", "external/cwe/cwe-", "my CWE-79", "cwe/cwe-79"], None),
    ([], None),
]


@pytest.mark.parametrize("tags, cwe", CWE_TAGS)
def test_cwe_comes_from_rule_tags(tags, cwe):
    assert load(semgrep_with(with_rule_property("tags", tags)))[0]["cwe"] == cwe


# ------------------------------------ S7 ------------------------------------

def test_only_the_command_line_uses_the_importer():
    # F-3.4 wires it to scan_repo.py; the GitHub App, the worker and the Action never read a SARIF report.
    for path in [*ROOT.glob("*.py"), ROOT / "action.yml", *ROOT.glob("analyzers/*.py")]:
        if path.name not in {"sarif_import.py", "scan_repo.py"}:
            assert not re.search(r"sarif_import", path.read_text()), path


def test_the_report_names_its_repository_once_or_not_at_all():
    from analyzers.sarif_import import load_report

    def provenance(*uris):
        document = copy.deepcopy(SEMGREP)
        for uri in uris:
            run = copy.deepcopy(document["runs"][0])
            run["versionControlProvenance"] = [{"repositoryUri": uri, "revisionId": "a" * 40}]
            document["runs"].append(run)
        del document["runs"][0]
        return json.dumps(document).encode()

    assert load_report(json.dumps(SEMGREP).encode()) == (load(SEMGREP), None)
    same = provenance("https://github.com/Example/Project.git", "https://github.com/example/project/")
    assert load_report(same)[1] == "https://github.com/example/project"
    for bad in (provenance("https://github.com/example/project", "https://github.com/example/fork"),
                provenance(""), provenance("/"), provenance("a\x1b[31m")):
        with pytest.raises(SarifImportError):
            load_report(bad)
    unpaired = json.dumps(SEMGREP).replace('"Semgrep OSS"', '"Semgrep \\ud800"').encode()
    with pytest.raises(SarifImportError, match="unpaired surrogate"):
        load_sarif(unpaired)


@pytest.mark.parametrize("provenance", [{}, "", 0, None, {"repositoryUri": "https://github.com/example/project"}])
def test_a_versionControlProvenance_that_is_not_a_list_is_refused(provenance):
    from analyzers.sarif_import import load_report
    document = copy.deepcopy(SEMGREP)
    document["runs"][0]["versionControlProvenance"] = provenance
    with pytest.raises(SarifImportError, match="must be a list"):
        load_report(json.dumps(document).encode())
