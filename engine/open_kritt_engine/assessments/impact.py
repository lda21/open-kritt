"""Deterministic impact classes for findings.

An impact class names what a finding lets an attacker achieve, independent of
the technology: ``code_execution``, ``data_access``, ``authentication_bypass``
and so on. It is derived from the finding's own statements (title, summary and
attack scenario) and, when the text names no impact, from its CWE.

The class is used where the engine must decide without a model:

* de-duplication refuses to merge findings at different locations whose impact
  classes differ (one cluster must not hide a more severe instance);
* ranking checks that a cluster is rated by its most severe member.

It is a coarse, conservative signal; it never sets a severity by itself.
"""

from __future__ import annotations

import re
from typing import Any

# Most severe first. ``unknown`` never conflicts with another class.
IMPACT_CLASSES = (
    "code_execution",
    "data_access",
    "authentication_bypass",
    "authorization_bypass",
    "data_tampering",
    "client_side_injection",
    "request_forgery",
    "sensitive_data_exposure",
    "denial_of_service",
    "weak_cryptography",
    "vulnerable_component",
    "hardening",
    "unknown",
)
IMPACT_ORDER = {name: index for index, name in enumerate(IMPACT_CLASSES)}


def _cwes(*numbers: int) -> frozenset[str]:
    return frozenset(f"CWE-{number}" for number in numbers)


CWE_IMPACT: dict[str, frozenset[str]] = {
    "code_execution": _cwes(77, 78, 94, 95, 96, 97, 502, 917, 1336, 470, 829, 830),
    "data_access": _cwes(89, 90, 91, 643, 652, 943, 22, 23, 35, 36, 73, 98, 611, 776, 918, 552),
    "authentication_bypass": _cwes(287, 288, 290, 294, 302, 306, 307, 384, 521, 522, 640, 798, 1390, 1391, 347, 345),
    "authorization_bypass": _cwes(284, 285, 639, 862, 863, 269, 250, 732, 915, 566, 425, 648),
    "data_tampering": _cwes(353, 354, 494, 345, 642, 1321),
    "client_side_injection": _cwes(79, 80, 83, 87, 601, 1021, 113, 116, 117, 93),
    "request_forgery": _cwes(352, 346, 942, 1385),
    "sensitive_data_exposure": _cwes(
        200, 201, 209, 210, 215, 312, 315, 319, 359, 497, 532, 538, 548, 614, 1004, 311, 539, 598
    ),
    "denial_of_service": _cwes(400, 404, 674, 770, 799, 834, 1333, 409),
    "weak_cryptography": _cwes(261, 310, 320, 321, 323, 326, 327, 328, 329, 330, 331, 338, 759, 760, 916, 295),
    "vulnerable_component": _cwes(1104, 1395, 937, 1035, 477),
    "hardening": _cwes(16, 489, 693, 1188, 250, 778, 223, 1275),
}

# Statements of impact in a finding's own text. Ordered by severity; the first match wins.
TEXT_IMPACT: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "code_execution",
        re.compile(
            r"\b(remote code execution|rce|arbitrary (?:os |shell )?(?:code|command)s?(?: execution)?|"
            r"(?:os |shell |system )?command (?:execution|injection)|code execution|executes? (?:arbitrary )?"
            r"(?:os |shell |system )?commands?|code injection|template injection|unsafe deserialization|"
            r"deserialization (?:of untrusted data )?(?:leading )?to (?:remote )?code)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data_access",
        re.compile(
            r"\b(sql injection|nosql injection|ldap injection|xpath injection|full database|dump(?:s|ing)? the database|"
            r"read(?:s|ing)? arbitrary files?|arbitrary file (?:read|access|disclosure)|path traversal|"
            r"directory traversal|server-side request forgery|ssrf|xml external entit)",
            re.IGNORECASE,
        ),
    ),
    (
        "authentication_bypass",
        re.compile(
            r"\b(authentication bypass|bypass(?:es|ing)? authentication|account takeover|forge[sd]? (?:a |any )?"
            r"(?:session|token|cookie)s?|impersonat\w*|log in as any user|session fixation|credential stuffing|"
            r"brute[- ]force)",
            re.IGNORECASE,
        ),
    ),
    (
        "authorization_bypass",
        re.compile(
            r"\b(privilege escalation|escalate privileges|authorization bypass|bypass(?:es|ing)? authorization|"
            r"insecure direct object reference|idor|access (?:other|another) users?'? (?:data|records|accounts?)|"
            r"missing (?:authorization|access control))",
            re.IGNORECASE,
        ),
    ),
    (
        "client_side_injection",
        re.compile(r"\b(cross-site scripting|xss|open redirect|clickjacking|html injection)", re.IGNORECASE),
    ),
    ("request_forgery", re.compile(r"\b(cross-site request forgery|csrf|xsrf)\b", re.IGNORECASE)),
    (
        "sensitive_data_exposure",
        re.compile(
            r"\b(information (?:disclosure|exposure|leak)|discloses?|leaks?|exposes? (?:sensitive|internal|"
            r"version|stack)|stack trace|verbose error)",
            re.IGNORECASE,
        ),
    ),
    ("denial_of_service", re.compile(r"\b(denial of service|dos|resource exhaustion|redos)\b", re.IGNORECASE)),
)

IMPACT_TEXT_FIELDS = ("title", "summary", "attack_scenario", "vulnerability_type")


def _finding(record: dict[str, Any]) -> dict[str, Any]:
    finding = record.get("finding")
    return finding if isinstance(finding, dict) else record


def cwe_impact_class(cwe: Any) -> str:
    text = str(cwe or "")
    for name in IMPACT_CLASSES:
        if text in CWE_IMPACT.get(name, frozenset()):
            return name
    return "unknown"


def text_impact_class(text: str) -> str:
    for name, pattern in TEXT_IMPACT:
        if pattern.search(text or ""):
            return name
    return "unknown"


def impact_class(record: dict[str, Any]) -> str:
    """The most severe impact the finding states, else the impact its CWE implies, else ``unknown``.

    Component advisories keep ``vulnerable_component`` unless their text states a worse impact.
    """

    finding = _finding(record)
    validation = record.get("validation") if isinstance(record.get("validation"), dict) else {}
    text = "\n".join(str(finding.get(field) or "") for field in IMPACT_TEXT_FIELDS)
    if validation.get("summary"):
        text += "\n" + str(validation.get("summary"))
    stated = text_impact_class(text[:20_000])
    cwe = validation.get("cwe") or record.get("cwe") or finding.get("cwe")
    by_cwe = cwe_impact_class(cwe)
    finding_class = str(record.get("finding_class") or finding.get("finding_class") or "")
    if finding_class == "vulnerable_component" and stated == "unknown":
        return "vulnerable_component"
    if stated == "unknown":
        return by_cwe
    if by_cwe == "unknown":
        return stated
    return min(stated, by_cwe, key=lambda name: IMPACT_ORDER[name])


def impact_classes(records: list[dict[str, Any]]) -> list[str]:
    """Union of the members' impact classes, most severe first (``unknown`` only when nothing else is known)."""

    names = {impact_class(record) for record in records}
    known = sorted((name for name in names if name != "unknown"), key=lambda name: IMPACT_ORDER[name])
    return known or ["unknown"]


def most_severe(names: list[str]) -> str:
    known = [name for name in names if name in IMPACT_ORDER]
    return min(known, key=lambda name: IMPACT_ORDER[name]) if known else "unknown"


def impacts_conflict(left: str, right: str) -> bool:
    """Two known, different impact classes."""

    return left != "unknown" and right != "unknown" and left != right
