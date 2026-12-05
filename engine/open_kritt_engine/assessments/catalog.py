"""OWASP ASVS 5.0.0 catalog lookups and CWE identifier validation.

The packaged catalog (``security_catalog/asvs-5.0.0.json``) is the official OWASP
flat export plus the official CWE links, licensed CC BY-SA 4.0. Its attribution
block is preserved and surfaced in reports.

MITRE's CWE catalog is not bundled. CWE identifiers are validated by format;
identifiers in the bundled known set (catalog links plus a short built-in list of
common weaknesses) are ``known``, other well-formed identifiers are
``unverified``. An operator may point ``ENGINE_CWE_CATALOG_PATH`` at a MITRE XML
or CSV export to extend the known set; it is optional.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("open_kritt_engine.assessments.catalog")

CATALOG_PATH = Path(__file__).resolve().parent.parent / "security_catalog" / "asvs-5.0.0.json"
REQUIREMENT_ID_RE = re.compile(r"^V\d+\.\d+\.\d+$")
SECTION_ID_RE = re.compile(r"^V\d+\.\d+$")
CWE_ID_RE = re.compile(r"^CWE-[1-9][0-9]{0,4}$")
CWE_UNKNOWN = "CWE-unknown"
CWE_STATUSES = ("known", "unverified", "invalid")
ASVS_LEVELS = (1, 2, 3)
CWE_CATALOG_ENV = "ENGINE_CWE_CATALOG_PATH"
CWE_CATALOG_MAX_BYTES = 128 * 1024 * 1024

# Common, long-established CWE weakness identifiers (MITRE CWE Top 25 and the
# identifiers most often referenced by OWASP Top 10 mappings). Kept short on
# purpose: an identifier outside this list and the catalog links is reported as
# ``unverified``, never rejected.
BUILTIN_KNOWN_CWES = frozenset(
    f"CWE-{number}"
    for number in (
        20,
        22,
        73,
        77,
        78,
        79,
        89,
        90,
        91,
        94,
        116,
        117,
        119,
        125,
        190,
        200,
        209,
        250,
        269,
        276,
        284,
        285,
        287,
        295,
        306,
        307,
        311,
        312,
        319,
        326,
        327,
        328,
        330,
        338,
        345,
        347,
        352,
        362,
        384,
        400,
        416,
        434,
        476,
        489,
        494,
        502,
        521,
        522,
        532,
        601,
        611,
        613,
        614,
        639,
        640,
        643,
        732,
        770,
        776,
        787,
        798,
        829,
        862,
        863,
        915,
        916,
        917,
        918,
        942,
        943,
        1004,
        1021,
        1104,
        1321,
        1333,
        1395,
    )
)

_CWE_NUMBER_RE = re.compile(r"\bcwe[\s_:/-]*0*([1-9][0-9]{0,4})\b", re.IGNORECASE)
_BARE_NUMBER_RE = re.compile(r"^0*([1-9][0-9]{0,4})$")
_XML_CWE_RE = re.compile(rb"<(?:Weakness|Category|View)\b[^>]*\bID=\"([1-9][0-9]{0,4})\"")
_CSV_CWE_RE = re.compile(rb"^\s*\"?(?:CWE-)?([1-9][0-9]{0,4})\"?\s*,", re.MULTILINE)


@dataclass(frozen=True)
class Requirement:
    id: str
    chapter_id: str
    chapter_name: str
    section_id: str
    section_name: str
    level: int
    text: str
    cwe: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "chapter_id": self.chapter_id,
            "chapter_name": self.chapter_name,
            "section_id": self.section_id,
            "section_name": self.section_name,
            "level": self.level,
            "text": self.text,
            "cwe": list(self.cwe),
        }


def requirement_sort_key(identifier: str) -> tuple[int, ...]:
    """Natural sort key for ``V<chapter>.<section>[.<requirement>]`` identifiers."""

    parts = str(identifier or "").lstrip("Vv").split(".")
    key: list[int] = []
    for part in parts:
        try:
            key.append(int(part))
        except ValueError:
            key.append(1_000_000)
    return tuple(key)


class AsvsCatalog:
    def __init__(self, data: dict[str, Any]):
        if not isinstance(data, dict) or not isinstance(data.get("requirements"), list):
            raise ValueError("ASVS catalog must be an object with a requirements list")
        requirements: list[Requirement] = []
        for raw in data["requirements"]:
            requirement = Requirement(
                id=str(raw["id"]),
                chapter_id=str(raw["chapter_id"]),
                chapter_name=str(raw["chapter_name"]),
                section_id=str(raw["section_id"]),
                section_name=str(raw["section_name"]),
                level=int(raw["level"]),
                text=str(raw["text"]),
                cwe=tuple(str(item) for item in raw.get("cwe") or ()),
            )
            if not REQUIREMENT_ID_RE.match(requirement.id) or requirement.level not in ASVS_LEVELS:
                raise ValueError(f"invalid ASVS requirement entry {requirement.id!r}")
            requirements.append(requirement)
        requirements.sort(key=lambda item: requirement_sort_key(item.id))
        self._requirements = tuple(requirements)
        self._by_id = {item.id: item for item in requirements}
        if len(self._by_id) != len(requirements):
            raise ValueError("ASVS catalog contains duplicate requirement identifiers")
        self.standard = str(data.get("standard") or "OWASP Application Security Verification Standard")
        self.version = str(data.get("version") or "")
        self.source = data.get("source") if isinstance(data.get("source"), dict) else {}
        self.license = str(data.get("license") or "")
        cwe_index: dict[str, list[str]] = {}
        for requirement in requirements:
            for cwe in requirement.cwe:
                cwe_index.setdefault(cwe, []).append(requirement.id)
        self._cwe_index = {cwe: tuple(ids) for cwe, ids in cwe_index.items()}

    @property
    def attribution(self) -> dict[str, Any]:
        return {
            "standard": self.standard,
            "version": self.version,
            "license": self.license,
            "source": dict(self.source),
        }

    @property
    def linked_cwes(self) -> frozenset[str]:
        return frozenset(self._cwe_index)

    def requirement(self, requirement_id: str) -> Requirement | None:
        return self._by_id.get(str(requirement_id or ""))

    def requirements(self, level: int | None = None) -> list[Requirement]:
        if level is None:
            return list(self._requirements)
        return [item for item in self._requirements if item.level <= int(level)]

    def section_requirements(self, section_id: str, level: int | None = None) -> list[Requirement]:
        return [item for item in self.requirements(level) if item.section_id == section_id]

    def chapter_requirements(self, chapter_id: str, level: int | None = None) -> list[Requirement]:
        return [item for item in self.requirements(level) if item.chapter_id == chapter_id]

    def sections(self, level: int | None = None) -> list[dict[str, Any]]:
        """Sections that hold at least one requirement at or below ``level``."""

        out: dict[str, dict[str, Any]] = {}
        for requirement in self.requirements(level):
            section = out.setdefault(
                requirement.section_id,
                {
                    "section_id": requirement.section_id,
                    "section_name": requirement.section_name,
                    "chapter_id": requirement.chapter_id,
                    "chapter_name": requirement.chapter_name,
                    "requirement_ids": [],
                },
            )
            section["requirement_ids"].append(requirement.id)
        return sorted(out.values(), key=lambda item: requirement_sort_key(item["section_id"]))

    def chapters(self, level: int | None = None) -> list[dict[str, str]]:
        seen: dict[str, str] = {}
        for requirement in self.requirements(level):
            seen.setdefault(requirement.chapter_id, requirement.chapter_name)
        return [
            {"chapter_id": chapter_id, "chapter_name": name}
            for chapter_id, name in sorted(seen.items(), key=lambda item: requirement_sort_key(item[0]))
        ]

    def is_valid_requirement_id(self, requirement_id: Any) -> bool:
        return (
            isinstance(requirement_id, str)
            and REQUIREMENT_ID_RE.match(requirement_id) is not None
            and requirement_id in self._by_id
        )

    def is_valid_section_id(self, section_id: Any) -> bool:
        return (
            isinstance(section_id, str)
            and SECTION_ID_RE.match(section_id) is not None
            and any(item.section_id == section_id for item in self._requirements)
        )

    def cwe_to_requirements(self, cwe: str, level: int | None = None) -> list[str]:
        ids = self._cwe_index.get(str(cwe or ""), ())
        if level is None:
            return list(ids)
        return [item for item in ids if self._by_id[item].level <= int(level)]


@lru_cache(maxsize=4)
def _load_catalog_cached(path: str) -> AsvsCatalog:
    with open(path, encoding="utf-8") as handle:
        return AsvsCatalog(json.load(handle))


def load_catalog(path: str | os.PathLike[str] | None = None) -> AsvsCatalog:
    return _load_catalog_cached(str(path or CATALOG_PATH))


def validate_requirement_ids(values: Iterable[Any], catalog: AsvsCatalog) -> tuple[list[str], list[str]]:
    """Split requirement identifiers into (valid, invalid), preserving order and dropping duplicates."""

    valid: list[str] = []
    invalid: list[str] = []
    for value in values or ():
        text = str(value).strip() if isinstance(value, str | int | float) else ""
        if catalog.is_valid_requirement_id(text):
            if text not in valid:
                valid.append(text)
        elif text not in invalid:
            invalid.append(text or repr(value))
    return valid, invalid


def is_well_formed_cwe(value: Any) -> bool:
    return isinstance(value, str) and (value == CWE_UNKNOWN or CWE_ID_RE.match(value) is not None)


def normalize_cwe(value: Any) -> str | None:
    """Leniently normalize a tool or legacy CWE reference to ``CWE-<n>``.

    Accepts ``CWE-79``, ``cwe-079``, ``CWE-79: Cross-site Scripting``,
    ``external/cwe/cwe-079``, ``79`` and integers. Returns ``CWE-unknown`` for
    that literal and ``None`` when nothing usable is present.
    """

    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if 0 < value < 100_000 else None
    text = str(value).strip()
    if not text:
        return None
    if text.casefold() == CWE_UNKNOWN.casefold():
        return CWE_UNKNOWN
    bare = _BARE_NUMBER_RE.match(text)
    if bare:
        return f"CWE-{int(bare.group(1))}"
    match = _CWE_NUMBER_RE.search(text)
    if match:
        return f"CWE-{int(match.group(1))}"
    return None


def extract_cwes(values: Iterable[Any]) -> list[str]:
    out: list[str] = []
    for value in values or ():
        cwe = normalize_cwe(value)
        if cwe and cwe != CWE_UNKNOWN and cwe not in out:
            out.append(cwe)
    return out


def parse_operator_cwe_catalog(content: bytes) -> frozenset[str]:
    """Extract CWE identifiers from a MITRE XML or CSV export without XML parsing.

    A regular-expression scan avoids entity expansion and external entity
    resolution entirely; only ``ID`` attributes of Weakness, Category and View
    elements (XML) or the first column of each row (CSV) are read.
    """

    head = content[:4096].lstrip()
    if head.startswith(b"<"):
        numbers = _XML_CWE_RE.findall(content)
    else:
        numbers = _CSV_CWE_RE.findall(content)
    return frozenset(f"CWE-{int(number)}" for number in numbers)


_OPERATOR_CACHE_LOCK = threading.Lock()
_OPERATOR_CACHE: dict[str, tuple[float, int, frozenset[str]]] = {}


def operator_known_cwes(path: str | None = None) -> frozenset[str]:
    """Known CWE identifiers from the optional operator-supplied catalog file."""

    configured = path if path is not None else os.getenv(CWE_CATALOG_ENV, "")
    configured = str(configured or "").strip()
    if not configured:
        return frozenset()
    try:
        stat = os.stat(configured)
        if stat.st_size > CWE_CATALOG_MAX_BYTES:
            LOGGER.warning("%s is larger than %s bytes; ignoring it", CWE_CATALOG_ENV, CWE_CATALOG_MAX_BYTES)
            return frozenset()
        with _OPERATOR_CACHE_LOCK:
            cached = _OPERATOR_CACHE.get(configured)
            if cached and cached[0] == stat.st_mtime and cached[1] == stat.st_size:
                return cached[2]
        with open(configured, "rb") as handle:
            ids = parse_operator_cwe_catalog(handle.read(CWE_CATALOG_MAX_BYTES + 1))
    except OSError:
        LOGGER.warning("%s is set but the file could not be read; using the bundled CWE set", CWE_CATALOG_ENV)
        return frozenset()
    with _OPERATOR_CACHE_LOCK:
        _OPERATOR_CACHE[configured] = (stat.st_mtime, stat.st_size, ids)
    return ids


def known_cwes(catalog: AsvsCatalog | None = None, *, operator_path: str | None = None) -> frozenset[str]:
    catalog = catalog or load_catalog()
    return catalog.linked_cwes | BUILTIN_KNOWN_CWES | operator_known_cwes(operator_path)


def cwe_status(value: Any, *, known: frozenset[str] | None = None) -> str:
    """Classify a CWE identifier as ``known``, ``unverified`` or ``invalid``.

    ``CWE-unknown`` is a valid contract value and is reported ``unverified``.
    """

    if not is_well_formed_cwe(value):
        return "invalid"
    if value == CWE_UNKNOWN:
        return "unverified"
    known = known if known is not None else known_cwes()
    return "known" if value in known else "unverified"
