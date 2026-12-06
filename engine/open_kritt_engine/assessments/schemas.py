"""Shared JSON-schema fragments and validation errors for assessment model jobs."""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator

from ..schema import EXTRACTOR_HELPER_FIELD, OutputValidationError

MAX_SCHEMA_ERRORS = 20


class AssessmentOutputError(OutputValidationError):
    """A model response failed validation; ``errors`` become retry feedback."""

    def __init__(self, errors: list[str]):
        cleaned = [str(error) for error in errors if str(error).strip()] or ["the response failed validation"]
        super().__init__("; ".join(cleaned[:MAX_SCHEMA_ERRORS]))
        self.errors = cleaned[:MAX_SCHEMA_ERRORS]


def schema_errors(payload: Any, schema: dict[str, Any], *, limit: int = MAX_SCHEMA_ERRORS) -> list[str]:
    errors = sorted(Draft202012Validator(schema).iter_errors(payload), key=lambda error: list(error.path))
    out: list[str] = []
    for error in errors[:limit]:
        path = ".".join(str(part) for part in error.path) or "<root>"
        out.append(f"{path}: {error.message[:300]}")
    return out


def raise_on_schema_errors(payload: Any, schema: dict[str, Any]) -> None:
    errors = schema_errors(payload, schema)
    if errors:
        raise AssessmentOutputError(errors)


def evidence_item_schema() -> dict[str, Any]:
    """One evidence item. Every key is required so strict structured-output modes accept it.

    ``location`` items use path/line_start/line_end/snippet and leave pattern and
    path_glob empty; ``search`` items use pattern/path_glob/expectation and leave
    path and snippet empty with zero line numbers.
    """

    return {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["location", "search"]},
            "path": {"type": "string"},
            "line_start": {"type": "integer"},
            "line_end": {"type": "integer"},
            "snippet": {"type": "string"},
            "pattern": {"type": "string"},
            "path_glob": {"type": "string"},
            "expectation": {"type": "string", "enum": ["match", "no_match"]},
            "description": {"type": "string"},
        },
        "required": [
            "kind",
            "path",
            "line_start",
            "line_end",
            "snippet",
            "pattern",
            "path_glob",
            "expectation",
            "description",
        ],
        "additionalProperties": False,
    }


def evidence_array_schema() -> dict[str, Any]:
    return {"type": "array", "items": evidence_item_schema(), "maxItems": 25}


def string_array_schema(max_items: int = 50) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string"}, "maxItems": max_items}


def object_schema(properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {EXTRACTOR_HELPER_FIELD: {"type": "boolean", "const": True}, **properties},
        "required": [EXTRACTOR_HELPER_FIELD, *properties.keys()],
        "additionalProperties": False,
    }


EVIDENCE_INSTRUCTIONS = (
    "Evidence rules (each item is re-checked by the engine against an untouched copy of the code; unverifiable "
    "items do not count):\n"
    "- A `location` item cites a repository-relative path (or a path under /workspace), 1-based line_start and "
    "line_end, and a `snippet` copied verbatim from those lines (at least 8 characters, at most a few lines). "
    "Leave pattern and path_glob empty and set expectation to match.\n"
    "- A `search` item shows presence or absence: `pattern` is a Python regular expression (at most 256 "
    "characters, no backreferences, no nested repetition), `path_glob` limits the files (for example `**/*` or "
    "`**/*.conf`), and `expectation` is `match` or `no_match`. The engine runs the search itself over "
    "first-party files (dependency, build and VCS directories are skipped). Leave path and snippet empty and "
    "set line_start and line_end to 0.\n"
    "- Prefer a few precise items over many vague ones. Never paste secrets or credential values into a "
    "snippet; quote the surrounding code instead.\n"
)
