"""Engine review policy for the official ASVS CWE links.

The bundled catalog keeps the official OWASP ASVS 5.0.0 CWE mapping unchanged.
The official links are a coarse cross-reference, not a test oracle: some point at
an unrelated requirement, some CWEs link to many requirements, and some links
point at documentation or inventory requirements that code cannot violate. This
module decides, per link, how the requirement consolidation may use it:

``deterministic``
    A confirmed finding with this CWE fails the requirement without a reviewer.
``advisory``
    A confirmed finding with this CWE keeps the requirement from passing and
    sends it to review (``not_tested`` / ``requires_review``); it never fails it
    on its own. Used for CWEs with more than ``BROAD_CWE_LINKS`` links and for
    documentation or inventory requirements.
``excluded``
    The link is not used for requirement decisions (it is still shown to the
    validator as mapping reference).

``SUPPLEMENTAL_LINKS`` adds a few deterministic links for common weaknesses
whose official mapping misses the requirement that states the control directly.
Every exclusion and supplement names its reason, and the policy is versioned so
stored decisions can be traced to it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .catalog import AsvsCatalog

LINK_POLICY_VERSION = "asvs-5.0.0-cwe-links/1"
BROAD_CWE_LINKS = 3

# (cwe, requirement id) -> why the official link is not used for decisions.
EXCLUDED_LINKS: dict[tuple[str, str], str] = {
    ("CWE-79", "V3.2.3"): "DOM clobbering is a different weakness from cross-site scripting",
    ("CWE-116", "V3.4.4"): "a missing nosniff header is not an output-encoding flaw",
    ("CWE-116", "V3.4.5"): "a referrer policy is not an output-encoding control",
    ("CWE-285", "V16.3.2"): "logging failed authorization is not the authorization control itself",
    ("CWE-798", "V6.3.2"): "default accounts are not hard-coded credentials in code",
    ("CWE-798", "V7.2.2"): "static session tokens are not hard-coded credentials in code",
}
# CWEs whose every official link is excluded: too generic to imply a specific requirement.
EXCLUDED_CWES: dict[str, str] = {
    "CWE-200": "generic information exposure does not identify the violated requirement",
}
# cwe -> requirement ids added as deterministic links, with the reason.
SUPPLEMENTAL_LINKS: dict[str, tuple[tuple[str, str], ...]] = {
    "CWE-79": (("V1.2.1", "context-relevant output encoding prevents cross-site scripting"),),
    "CWE-77": (("V1.2.5", "the requirement covers command injection"),),
    "CWE-22": (("V5.3.2", "the requirement covers user-controlled file paths"),),
    "CWE-862": (("V8.2.1", "function-level access must be restricted to permitted consumers"),),
    "CWE-209": (("V16.5.1", "unexpected errors must return a generic message"),),
}
# Requirements about documentation, inventories or policies: code alone cannot violate them.
DOCUMENTATION_REQUIREMENT_RE = re.compile(
    r"^Verify that (?:the )?(?:application(?:'s)? )?documentation (?:defines|highlights)"
    r"|(?<!which )(?<!that )\b(?:is|are|are all) documented\b"
    r"|\ba documented policy\b"
    r"|\binventory (?:exists|is performed)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LinkDecision:
    cwe: str
    requirement_id: str
    use: str  # deterministic | advisory | excluded
    reason: str
    official: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "cwe": self.cwe,
            "requirement_id": self.requirement_id,
            "use": self.use,
            "reason": self.reason,
            "official": self.official,
        }


def is_documentation_requirement(text: str) -> bool:
    return bool(DOCUMENTATION_REQUIREMENT_RE.search(text or ""))


def _review(catalog: AsvsCatalog, cwe: str) -> tuple[LinkDecision, ...]:
    official = list(catalog.cwe_to_requirements(cwe))
    decisions: list[LinkDecision] = []
    kept: list[str] = []
    for requirement_id in official:
        if cwe in EXCLUDED_CWES:
            decisions.append(LinkDecision(cwe, requirement_id, "excluded", EXCLUDED_CWES[cwe], True))
        elif (cwe, requirement_id) in EXCLUDED_LINKS:
            decisions.append(LinkDecision(cwe, requirement_id, "excluded", EXCLUDED_LINKS[(cwe, requirement_id)], True))
        else:
            kept.append(requirement_id)
    broad = len(kept) > BROAD_CWE_LINKS
    for requirement_id in kept:
        requirement = catalog.requirement(requirement_id)
        if requirement is not None and is_documentation_requirement(requirement.text):
            decisions.append(
                LinkDecision(cwe, requirement_id, "advisory", "documentation or inventory requirement", True)
            )
        elif broad:
            decisions.append(
                LinkDecision(
                    cwe,
                    requirement_id,
                    "advisory",
                    f"the CWE links to {len(kept)} requirements; a finding does not show which one it violates",
                    True,
                )
            )
        else:
            decisions.append(LinkDecision(cwe, requirement_id, "deterministic", "official link", True))
    for requirement_id, reason in SUPPLEMENTAL_LINKS.get(cwe, ()):
        if requirement_id not in official and catalog.requirement(requirement_id) is not None:
            decisions.append(LinkDecision(cwe, requirement_id, "deterministic", reason, False))
    return tuple(decisions)


@lru_cache(maxsize=2048)
def _cached(catalog: AsvsCatalog, cwe: str) -> tuple[LinkDecision, ...]:
    return _review(catalog, cwe)


def reviewed_links(catalog: AsvsCatalog, cwe: str) -> tuple[LinkDecision, ...]:
    """Every official and supplemental link of ``cwe`` with its reviewed use."""

    return _cached(catalog, str(cwe or ""))


def cwe_requirement_links(catalog: AsvsCatalog, cwe: str, level: int | None = None) -> tuple[list[str], list[str]]:
    """``(deterministic ids, advisory ids)`` for ``cwe``, limited to requirements at or below ``level``."""

    deterministic: list[str] = []
    advisory: list[str] = []
    for decision in reviewed_links(catalog, cwe):
        requirement = catalog.requirement(decision.requirement_id)
        if requirement is None or (level is not None and requirement.level > int(level)):
            continue
        if decision.use == "deterministic":
            deterministic.append(decision.requirement_id)
        elif decision.use == "advisory":
            advisory.append(decision.requirement_id)
    return sorted(set(deterministic)), sorted(set(advisory) - set(deterministic))


def link_review_table(catalog: AsvsCatalog, cwes: list[str]) -> list[dict[str, Any]]:
    """The reviewed links of the given CWEs, for documentation and audits."""

    return [decision.as_dict() for cwe in cwes for decision in reviewed_links(catalog, cwe)]
