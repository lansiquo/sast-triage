"""Read a SARIF 2.1.0 report from another scanner (Semgrep, CodeQL) into sast-triage findings.

The report is untrusted input. Everything here is a pure function of its bytes: no network, no
other files, nothing in it is run. A report is either read whole or refused: any problem raises
SarifImportError and no finding is returned, never a partial list. docs/triage.md, "Imported SARIF
reports", lists the rules and limits below.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from analyzers.triage import is_test_path

# Limits. Exceeding any of them makes the report malformed.
MAX_BYTES = 16 * 1024 * 1024    # the report file
MAX_DEPTH = 64                  # JSON nesting of objects and arrays
MAX_RUNS = 20
MAX_RESULTS = 100_000           # results in all runs together
MAX_RULES = 10_000              # rules in all runs and tool components together
MAX_STRING = 65_536             # characters in any string or object key
MAX_INTEGER_DIGITS = 15         # digits in any JSON integer

# The one severity table for imported results (F-3.2). A rule's numeric `security-severity`
# (CodeQL; GitHub code scanning's thresholds) wins; otherwise the SARIF level decides. GitHub reads a
# score below 0.1, such as 0.0, as no security severity, so the level decides then too.
SECURITY_SEVERITY = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"))
LEVEL_SEVERITY = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
DEFAULT_LEVEL = "warning"       # SARIF 2.1.0, 3.27.10: no level on the result or its rule
# sast-triage's own SARIF keeps each finding's priority in properties.priority; its level only says how to show
# it (a pre-existing P1 is a note). In a run of that tool the priority decides, through the severity that gives
# it again: P1 is HIGH in runtime code, P2 HIGH in test code and MEDIUM in runtime code, P3 LOW. A priority that
# is missing or anything else, a P1 in test code included, leaves the table above to decide.
OWN_TOOL = "sast-triage"
OWN_PRIORITY_SEVERITY = {("P1", False): "HIGH", ("P2", True): "HIGH", ("P2", False): "MEDIUM",
                         ("P3", True): "LOW", ("P3", False): "LOW"}

RESULT_KINDS = {"fail", "pass", "review", "open", "notApplicable", "informational"}
SOURCE_ROOT = "%SRCROOT%"
Rule = Tuple[int, int, Dict[str, Any]]   # a rule's component (0 the driver, n extension n - 1), index, object

BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
# Control characters (C0, DEL and C1, which include terminal escapes) and the bidirectional
# formatting characters that can make text read differently from what it is. A message may hold tabs
# and line breaks; a path, rule id, tool name or fingerprint is one line.
_FORMATTING = "\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
UNSAFE_TEXT = re.compile(f"[\x00-\x08\x0b-\x1f{_FORMATTING}]")
UNSAFE_NAME = re.compile(f"[\x00-\x1f{_FORMATTING}]")
# In a decoded path: a colon (any scheme, a Windows drive or drive-relative path, an NTFS stream) or a
# backslash (a Windows separator, so UNC and rooted paths). A `?` or `#` is refused before decoding (a query
# or fragment); decoded from `%3F` or `%23`, it is part of a name.
UNSAFE_PATH = re.compile(f"[\x00-\x1f{_FORMATTING}:\\\\]")
PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
MAX_URI_DECODES = 5             # forms of a uri path checked: decoded once, then as up to 4 more decodes read it
SURROGATE = re.compile("[\ud800-\udfff]")
SECURITY_SEVERITY_TEXT = re.compile(r"^[0-9]{1,2}(?:\.[0-9]{1,3})?$")
CODEQL_CWE = re.compile(r"^external/cwe/cwe-([0-9]{1,5})$", re.IGNORECASE)
SEMGREP_CWE = re.compile(r"^CWE-([0-9]{1,5})(?::|$)", re.IGNORECASE)
SEMGREP_OWASP = re.compile(r"^OWASP-(A[0-9]{2}:[0-9]{4})(?:\s|$)")


class SarifImportError(ValueError):
    """The report is malformed, unsupported or over a limit. It yields no findings.

    The message names where the problem is (run and result numbers) and never repeats the
    report's own text, so it is safe to print.
    """


def load_sarif(data: bytes) -> List[Dict[str, Any]]:
    """Turn the bytes of a SARIF 2.1.0 report into findings, in report order.

    Each finding has the keys analyzers.semgrep_runner produces (path, start_line, end_line,
    severity, rule_id, title, message, fix, cwe, owasp, confidence, likelihood), plus `tool`, the
    run's tool.driver.name, and `fingerprint`, its partialFingerprints value or None.
    Only results whose kind is `fail` (the default) are findings.
    """
    return load_report(data)[0]


def load_report(data: bytes) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """load_sarif()'s findings, and the repository the report says it scanned, or None.

    The repository is the repositoryUri of the runs' versionControlProvenance, compared without
    case, a trailing "/" or ".git" (same_repository()). Runs that name different ones are refused.
    """
    document = _parse(data)
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        raise SarifImportError("not a SARIF 2.1.0 document")
    runs = document.get("runs")
    if not isinstance(runs, list) or not runs or len(runs) > MAX_RUNS:
        raise SarifImportError(f"runs must be a list of 1 to {MAX_RUNS} runs")
    findings: List[Dict[str, Any]] = []
    budget = {"results": MAX_RESULTS, "rules": MAX_RULES}
    repositories = set()
    for number, run in enumerate(runs, 1):
        findings.extend(_read_run(run, f"run {number}", budget))
        repositories.update(_repositories(run, f"run {number}"))
    if len(repositories) > 1:
        raise SarifImportError("the runs name different repositories")
    return findings, next(iter(repositories), None)


def same_repository(uri: str) -> str:
    """A repositoryUri as compared: without case, surrounding space, a trailing "/" or ".git"."""
    uri = uri.strip().lower().rstrip("/")
    return uri[:-len(".git")] if uri.endswith(".git") else uri


# ---------------------------------- JSON layer ----------------------------------

def _parse(data: bytes) -> Any:
    """Strict JSON: UTF-8 without a BOM, no NaN or Infinity, no duplicate keys, every limit checked."""
    if not isinstance(data, (bytes, bytearray)):
        raise SarifImportError("the report must be bytes")
    if len(data) > MAX_BYTES:
        raise SarifImportError(f"the report is over {MAX_BYTES} bytes")
    if data.startswith(b"\xef\xbb\xbf"):
        raise SarifImportError("the report starts with a byte order mark")
    try:
        text = data.decode("utf-8")
        document = json.loads(text, object_pairs_hook=_object, parse_constant=_constant,
                              parse_int=_integer, parse_float=_float)
    except SarifImportError:
        raise
    except (ValueError, RecursionError):   # invalid UTF-8 or JSON, or nested past the parser's own limit
        raise SarifImportError("the report is not valid UTF-8 JSON") from None
    _check_depth_and_strings(document)
    return document


def _object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SarifImportError("an object repeats a key")
    return result


def _constant(name: str) -> Any:
    raise SarifImportError("NaN and Infinity are not JSON numbers")


def _integer(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INTEGER_DIGITS:
        raise SarifImportError(f"an integer has more than {MAX_INTEGER_DIGITS} digits")
    return int(text)


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise SarifImportError("a number is out of range")
    return value


def _check_depth_and_strings(document: Any) -> None:
    """One pass over every value, without recursion: nesting depth and string length."""
    stack = [(document, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, str):
            if len(value) > MAX_STRING:
                raise SarifImportError(f"a string is over {MAX_STRING} characters")
            if SURROGATE.search(value):   # a \ud800 escape: text no UTF-8 output can hold
                raise SarifImportError("a string holds an unpaired surrogate escape")
        elif isinstance(value, (dict, list)):
            if depth > MAX_DEPTH:
                raise SarifImportError(f"the report is nested over {MAX_DEPTH} levels")
            if isinstance(value, dict):
                stack.extend((key, depth) for key in value)
                value = value.values()
            stack.extend((item, depth + 1) for item in value)


# ---------------------------------- SARIF layer ---------------------------------

def _read_run(run: Any, where: str, budget: Dict[str, int]) -> List[Dict[str, Any]]:
    if not isinstance(run, dict):
        raise SarifImportError(f"{where}: not an object")
    tool = _object_at(run, "tool", where)
    driver = _object_at(tool, "driver", where)
    tool_name = _text(driver.get("name"), f"{where}: tool.driver.name")
    _check_invocations(run.get("invocations"), where)
    rules = _rules(tool, where, budget)
    bases = _uri_bases(run.get("originalUriBaseIds"), where)
    results = run.get("results")
    if not isinstance(results, list):
        raise SarifImportError(f"{where}: results must be a list")   # absent means the tool did not finish
    budget["results"] -= len(results)
    if budget["results"] < 0:
        raise SarifImportError(f"the report has over {MAX_RESULTS} results")
    findings = []
    for number, result in enumerate(results, 1):
        finding = _read_result(result, f"{where}, result {number}", rules, bases, tool_name == OWN_TOOL)
        if finding is not None:
            findings.append(dict(finding, tool=tool_name))
    return findings


def _repositories(run: Dict[str, Any], where: str) -> List[str]:
    """The repositories a run's versionControlProvenance names (SARIF 2.1.0, 3.14.21)."""
    provenance = run.get("versionControlProvenance", [])
    if not isinstance(provenance, list):
        raise SarifImportError(f"{where}: versionControlProvenance must be a list")
    names = []
    for item in provenance:
        uri = _text(item.get("repositoryUri") if isinstance(item, dict) else None, f"{where}: repositoryUri")
        names.append(same_repository(uri))
        if not names[-1]:
            raise SarifImportError(f"{where}: repositoryUri names no repository")
    return names


def _check_invocations(invocations: Any, where: str) -> None:
    """A run that reports failure, or an error from the tool, is not a complete scan."""
    if invocations is None:
        return
    if not isinstance(invocations, list):
        raise SarifImportError(f"{where}: invocations must be a list")
    for invocation in invocations:
        if not isinstance(invocation, dict) or invocation.get("executionSuccessful") is not True:
            raise SarifImportError(f"{where}: the tool did not report a successful run")
        notes = invocation.get("toolExecutionNotifications", [])
        if not isinstance(notes, list) or not all(isinstance(note, dict) for note in notes):
            raise SarifImportError(f"{where}: invalid toolExecutionNotifications")
        for note in notes:
            if _known(note.get("level", DEFAULT_LEVEL), LEVEL_SEVERITY, f"{where}: notification level") == "error":
                raise SarifImportError(f"{where}: the tool reported an error")


def _rules(tool: Dict[str, Any], where: str, budget: Dict[str, int]) -> Tuple[Dict[str, Rule], int]:
    """Rules by id from tool.driver and tool.extensions (CodeQL query packs), and the number of extensions.

    Each id maps to (component, index, rule): component 0 is the driver and n is extension n - 1, and index
    is the rule's place in that component's rules. An id may appear once.
    """
    components = [tool["driver"]]
    extensions = tool.get("extensions", [])
    if not isinstance(extensions, list):
        raise SarifImportError(f"{where}: tool.extensions must be a list")
    components.extend(extensions)
    rules: Dict[str, Rule] = {}
    for number, component in enumerate(components):
        listed = component.get("rules", []) if isinstance(component, dict) else None
        if not isinstance(listed, list):
            raise SarifImportError(f"{where}: rules must be a list")
        budget["rules"] -= len(listed)
        if budget["rules"] < 0:
            raise SarifImportError(f"the report has over {MAX_RULES} rules")
        for index, rule in enumerate(listed):
            rule_id = _text(rule.get("id") if isinstance(rule, dict) else None, f"{where}: rule id")
            if rule_id in rules:
                raise SarifImportError(f"{where}: a rule id appears twice")
            rules[rule_id] = (number, index, rule)
    return rules, len(extensions)


def _uri_bases(declared: Any, where: str) -> Dict[str, str]:
    """Each usable uriBaseId and the path inside the repository it stands for.

    %SRCROOT% is the repository root whatever its declared value (often the scanner's absolute
    checkout path). Any other base must be declared with a relative uri ending in "/" that is
    itself based on nothing or on %SRCROOT%, and so stays inside the repository.
    """
    bases = {SOURCE_ROOT: ""}
    if declared is None:
        return bases
    if not isinstance(declared, dict):
        raise SarifImportError(f"{where}: originalUriBaseIds must be an object")
    for name, location in declared.items():
        if name == SOURCE_ROOT:
            continue
        if not isinstance(location, dict) or location.get("uriBaseId", SOURCE_ROOT) != SOURCE_ROOT:
            raise SarifImportError(f"{where}: unsupported originalUriBaseIds entry")
        uri = location.get("uri")
        if not isinstance(uri, str) or not uri.endswith("/"):
            raise SarifImportError(f"{where}: an originalUriBaseIds uri must be relative and end in /")
        bases[name] = _relative_path(uri[:-1], f"{where}: originalUriBaseIds") + "/"
    return bases


def _read_result(result: Any, where: str, rules: Tuple[Dict[str, Rule], int],
                 bases: Dict[str, str], own: bool) -> Optional[Dict[str, Any]]:
    if not isinstance(result, dict):
        raise SarifImportError(f"{where}: not an object")
    if _known(result.get("kind", "fail"), RESULT_KINDS, f"{where}: kind") != "fail":
        return None   # pass, review, open, notApplicable, informational: not findings
    rule_ref = result.get("rule", {})
    if not isinstance(rule_ref, dict):
        raise SarifImportError(f"{where}: rule must be an object")
    rule_id = result.get("ruleId", rule_ref.get("id"))
    if rule_ref.get("id", rule_id) != rule_id:
        raise SarifImportError(f"{where}: ruleId and rule.id differ")
    rule_id = _text(rule_id, f"{where}: ruleId")
    message = _object_at(result, "message", where)
    text = _text(message.get("text"), f"{where}: message.text", UNSAFE_TEXT)
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        raise SarifImportError(f"{where}: no file location")
    path, start_line, end_line = [_location(item, where, bases) for item in locations][0]
    rule = _rule(result, rule_ref, rule_id, rules, where)
    severity = _severity(result, rule, where)
    properties = result.get("properties")
    if own and isinstance(properties, dict) and isinstance(properties.get("priority"), str):
        severity = OWN_PRIORITY_SEVERITY.get((properties["priority"], is_test_path(path)), severity)
    tags = _tags(rule, where)
    return {
        "path": path, "start_line": start_line, "end_line": end_line, "severity": severity,
        "rule_id": rule_id, "title": text, "message": text, "fix": None,
        "cwe": _joined(tags, CODEQL_CWE, SEMGREP_CWE, lambda n: f"CWE-{int(n)}"),
        "owasp": _joined(tags, None, SEMGREP_OWASP, str),
        "confidence": None, "likelihood": None,
        "fingerprint": _fingerprint(result.get("partialFingerprints"), where),
    }


def _rule(result: Dict[str, Any], reference: Dict[str, Any], rule_id: str, rules: Tuple[Dict[str, Rule], int],
          where: str) -> Dict[str, Any]:
    """The rule a result names (SARIF 2.1.0, 3.27.5 to 3.27.7): the one its id names in the run's rules.

    When the run has rules, the id must name one of them. A rule index (ruleIndex or rule.index, -1 for
    none) and rule.toolComponent's extension index, when given, must lead to that same rule. With no rules
    in the run and no index there is no rule, and the result's own level, or SARIF's default, decides.
    """
    by_id, extensions = rules
    given = (result.get("ruleIndex", -1), reference.get("index", -1))
    if any(type(index) is not int or index < -1 for index in given):
        raise SarifImportError(f"{where}: a rule index must be a whole number, -1 or more")
    indexes = set(given) - {-1}
    if len(indexes) > 1:
        raise SarifImportError(f"{where}: ruleIndex and rule.index differ")
    component = 0 if indexes else None   # an index without a toolComponent is into the driver's rules
    if "toolComponent" in reference:
        tool = reference["toolComponent"]
        number = tool.get("index") if isinstance(tool, dict) else None
        if type(number) is not int or not 0 <= number < extensions:
            raise SarifImportError(f"{where}: rule.toolComponent must give the index of a tool extension")
        component = number + 1
    if not by_id and not indexes:
        return {}
    found = by_id.get(rule_id)
    if found is None or component not in (None, found[0]) or indexes - {found[1]}:
        raise SarifImportError(f"{where}: ruleId and its index do not name one rule in the run's rules")
    return found[2]


def _location(location: Any, where: str, bases: Dict[str, str]) -> Tuple[str, int, int]:
    physical = location.get("physicalLocation") if isinstance(location, dict) else None
    if not isinstance(physical, dict):
        raise SarifImportError(f"{where}: no file location")
    artifact = _object_at(physical, "artifactLocation", where)
    base = _known(artifact.get("uriBaseId", SOURCE_ROOT), bases, f"{where}: uriBaseId")
    uri = artifact.get("uri")
    if not isinstance(uri, str):
        raise SarifImportError(f"{where}: no file uri")
    path = bases[base] + _relative_path(uri, where)
    region = _object_at(physical, "region", where)
    start = region.get("startLine")
    end = region.get("endLine", start)
    if type(start) is not int or type(end) is not int or start < 1 or end < start:
        raise SarifImportError(f"{where}: invalid region lines")
    return path, start, end


def _relative_path(uri: str, where: str) -> str:
    """A repository-relative path from a relative URI reference.

    One rule, applied to the decoded path only: percent-decode exactly once, then refuse anything that
    is not plain `/`-separated names on POSIX and Windows alike. An empty segment covers a leading `/`
    (absolute, `//host` UNC), a trailing `/` and `a//b`; a segment ending in `.` or a space covers `.`,
    `..` and names such as `.. ` that Windows may trim into them. A decoded path with a `%` escape left
    keeps it as part of a name, but each further decode, up to MAX_URI_DECODES forms in all, must pass the
    same rule, so no later decode can turn it into another kind of path (`%252e%252e`).
    """
    if BAD_PERCENT.search(uri):
        raise SarifImportError(f"{where}: the uri has a % not followed by two hex digits")
    if "?" in uri or "#" in uri:
        raise SarifImportError(f"{where}: the uri has a query or fragment")
    try:
        path = unquote(uri, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        raise SarifImportError(f"{where}: the uri does not decode to UTF-8") from None
    name = path
    for _ in range(MAX_URI_DECODES):
        if UNSAFE_PATH.search(name) or any(part == "" or part.endswith((".", " ")) for part in name.split("/")):
            break
        if not PERCENT_ESCAPE.search(name):
            return path
        name = unquote(name, errors="replace")   # what one more decode would read
    raise SarifImportError(f"{where}: the uri is not a contained relative file path")


def _severity(result: Dict[str, Any], rule: Dict[str, Any], where: str) -> str:
    """The severity table, applied: security-severity, else result level, else rule level, else warning."""
    properties = rule.get("properties", {})
    if not isinstance(properties, dict):
        raise SarifImportError(f"{where}: rule properties must be an object")
    if "security-severity" in properties:
        score = properties["security-severity"]
        if isinstance(score, str) and SECURITY_SEVERITY_TEXT.match(score):
            score = float(score)
        if type(score) not in (int, float) or not 0.0 <= score <= 10.0:
            raise SarifImportError(f"{where}: security-severity is not a number from 0.0 to 10.0")
        for floor, name in SECURITY_SEVERITY:
            if score >= floor:
                return name
    level = result.get("level")
    if "level" not in result:
        configuration = rule.get("defaultConfiguration", {})
        if not isinstance(configuration, dict):
            raise SarifImportError(f"{where}: rule defaultConfiguration must be an object")
        level = configuration.get("level", DEFAULT_LEVEL)
    return LEVEL_SEVERITY[_known(level, LEVEL_SEVERITY, f"{where}: level")]


def _tags(rule: Dict[str, Any], where: str) -> List[str]:
    tags = rule.get("properties", {}).get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise SarifImportError(f"{where}: rule tags must be a list of strings")
    return tags


def _joined(tags: List[str], first: Optional[re.Pattern], second: re.Pattern, spell) -> Optional[str]:
    """The tags that match, spelled the native way, once each, joined like the native `cwe` field."""
    found = []
    for tag in tags:
        match = (first and first.match(tag)) or second.match(tag)
        if match and spell(match.group(1)) not in found:
            found.append(spell(match.group(1)))
    return ", ".join(found) or None


def _fingerprint(fingerprints: Any, where: str) -> Optional[str]:
    """The partialFingerprints value; with several, the one under the first key in sorted order."""
    if fingerprints is None or fingerprints == {}:
        return None
    if not isinstance(fingerprints, dict):
        raise SarifImportError(f"{where}: partialFingerprints must be an object")
    for key in fingerprints:
        _text(fingerprints[key], f"{where}: partialFingerprints value")
    return fingerprints[min(fingerprints)]


def _known(value: Any, known, where: str) -> str:
    """`value` when it is one of the `known` strings. Any other value or type, including null, is malformed."""
    if not isinstance(value, str) or value not in known:
        raise SarifImportError(f"{where}: not one of the known values")
    return value


def _object_at(parent: Dict[str, Any], key: str, where: str) -> Dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise SarifImportError(f"{where}: {key} must be an object")
    return value


def _text(value: Any, where: str, unsafe: re.Pattern = UNSAFE_NAME) -> str:
    """A non-empty string with no control, terminal escape or bidirectional formatting character."""
    if not isinstance(value, str) or not value.strip() or unsafe.search(value):
        raise SarifImportError(f"{where}: missing, empty or contains control characters")
    return value
