"""CVSS v4.0 base scoring (CVSS-B), computed exactly as the FIRST specification defines it.

The model never states a CVSS score. It supplies the eleven base metric values
(each with a one-line, evidence-based justification) and this module computes
the score and the qualitative severity band deterministically:

1. the vector is reduced to its MacroVector (equivalence classes EQ1..EQ6,
   specification section 8.2);
2. the MacroVector score is read from the official lookup table;
3. the score is interpolated inside the MacroVector from the severity distance
   of the vector to the highest-severity vectors of that MacroVector, averaged
   over the EQs that have a lower MacroVector (specification section 8.3);
4. the result is rounded half up to one decimal (with the reference
   implementation's 1e-6 guard against binary floating-point error).

Only base metrics are scored: threat (``E``) and environmental requirements
(``CR``/``IR``/``AR``) are "not defined", which the specification treats as the
worst case (``E:A``, ``CR/IR/AR:H``); the result is therefore a CVSS-B score.

The MacroVector lookup table, the highest-severity vectors per EQ and the
maximal severity depths are transcribed from the FIRST/Red Hat reference
calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator and
https://github.com/RedHatProductSecurity/cvss-v4-calculator), Copyright (c) 2023
FIRST.ORG, Inc., Red Hat, and contributors, BSD-2-Clause:

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:
    1. Redistributions of source code must retain the above copyright notice,
       this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice,
       this list of conditions and the following disclaimer in the documentation
       and/or other materials provided with the distribution.
    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

CVSS_VERSION = "4.0"
VECTOR_PREFIX = "CVSS:4.0"

# Base metrics in vector order with their allowed values (specification section 2).
BASE_METRICS: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "AT": ("N", "P"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "P", "A"),
    "VC": ("H", "L", "N"),
    "VI": ("H", "L", "N"),
    "VA": ("H", "L", "N"),
    "SC": ("H", "L", "N"),
    "SI": ("H", "L", "N"),
    "SA": ("H", "L", "N"),
}
BASE_METRIC_NAMES: dict[str, str] = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "AT": "Attack Requirements",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "VC": "Vulnerable System Confidentiality",
    "VI": "Vulnerable System Integrity",
    "VA": "Vulnerable System Availability",
    "SC": "Subsequent System Confidentiality",
    "SI": "Subsequent System Integrity",
    "SA": "Subsequent System Availability",
}

# Not-defined threat and environmental metrics take their worst case (specification section 4).
_NOT_DEFINED_DEFAULTS = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}

# MacroVector score lookup table (EQ1 EQ2 EQ3 EQ4 EQ5 EQ6).
LOOKUP: dict[str, float] = {
    "000000": 10.0,
    "000001": 9.9,
    "000010": 9.8,
    "000011": 9.5,
    "000020": 9.5,
    "000021": 9.2,
    "000100": 10.0,
    "000101": 9.6,
    "000110": 9.3,
    "000111": 8.7,
    "000120": 9.1,
    "000121": 8.1,
    "000200": 9.3,
    "000201": 9.0,
    "000210": 8.9,
    "000211": 8.0,
    "000220": 8.1,
    "000221": 6.8,
    "001000": 9.8,
    "001001": 9.5,
    "001010": 9.5,
    "001011": 9.2,
    "001020": 9.0,
    "001021": 8.4,
    "001100": 9.3,
    "001101": 9.2,
    "001110": 8.9,
    "001111": 8.1,
    "001120": 8.1,
    "001121": 6.5,
    "001200": 8.8,
    "001201": 8.0,
    "001210": 7.8,
    "001211": 7.0,
    "001220": 6.9,
    "001221": 4.8,
    "002001": 9.2,
    "002011": 8.2,
    "002021": 7.2,
    "002101": 7.9,
    "002111": 6.9,
    "002121": 5.0,
    "002201": 6.9,
    "002211": 5.5,
    "002221": 2.7,
    "010000": 9.9,
    "010001": 9.7,
    "010010": 9.5,
    "010011": 9.2,
    "010020": 9.2,
    "010021": 8.5,
    "010100": 9.5,
    "010101": 9.1,
    "010110": 9.0,
    "010111": 8.3,
    "010120": 8.4,
    "010121": 7.1,
    "010200": 9.2,
    "010201": 8.1,
    "010210": 8.2,
    "010211": 7.1,
    "010220": 7.2,
    "010221": 5.3,
    "011000": 9.5,
    "011001": 9.3,
    "011010": 9.2,
    "011011": 8.5,
    "011020": 8.5,
    "011021": 7.3,
    "011100": 9.2,
    "011101": 8.2,
    "011110": 8.0,
    "011111": 7.2,
    "011120": 7.0,
    "011121": 5.9,
    "011200": 8.4,
    "011201": 7.0,
    "011210": 7.1,
    "011211": 5.2,
    "011220": 5.0,
    "011221": 3.0,
    "012001": 8.6,
    "012011": 7.5,
    "012021": 5.2,
    "012101": 7.1,
    "012111": 5.2,
    "012121": 2.9,
    "012201": 6.3,
    "012211": 2.9,
    "012221": 1.7,
    "100000": 9.8,
    "100001": 9.5,
    "100010": 9.4,
    "100011": 8.7,
    "100020": 9.1,
    "100021": 8.1,
    "100100": 9.4,
    "100101": 8.9,
    "100110": 8.6,
    "100111": 7.4,
    "100120": 7.7,
    "100121": 6.4,
    "100200": 8.7,
    "100201": 7.5,
    "100210": 7.4,
    "100211": 6.3,
    "100220": 6.3,
    "100221": 4.9,
    "101000": 9.4,
    "101001": 8.9,
    "101010": 8.8,
    "101011": 7.7,
    "101020": 7.6,
    "101021": 6.7,
    "101100": 8.6,
    "101101": 7.6,
    "101110": 7.4,
    "101111": 5.8,
    "101120": 5.9,
    "101121": 5.0,
    "101200": 7.2,
    "101201": 5.7,
    "101210": 5.7,
    "101211": 5.2,
    "101220": 5.2,
    "101221": 2.5,
    "102001": 8.3,
    "102011": 7.0,
    "102021": 5.4,
    "102101": 6.5,
    "102111": 5.8,
    "102121": 2.6,
    "102201": 5.3,
    "102211": 2.1,
    "102221": 1.3,
    "110000": 9.5,
    "110001": 9.0,
    "110010": 8.8,
    "110011": 7.6,
    "110020": 7.6,
    "110021": 7.0,
    "110100": 9.0,
    "110101": 7.7,
    "110110": 7.5,
    "110111": 6.2,
    "110120": 6.1,
    "110121": 5.3,
    "110200": 7.7,
    "110201": 6.6,
    "110210": 6.8,
    "110211": 5.9,
    "110220": 5.2,
    "110221": 3.0,
    "111000": 8.9,
    "111001": 7.8,
    "111010": 7.6,
    "111011": 6.7,
    "111020": 6.2,
    "111021": 5.8,
    "111100": 7.4,
    "111101": 5.9,
    "111110": 5.7,
    "111111": 5.7,
    "111120": 4.7,
    "111121": 2.3,
    "111200": 6.1,
    "111201": 5.2,
    "111210": 5.7,
    "111211": 2.9,
    "111220": 2.4,
    "111221": 1.6,
    "112001": 7.1,
    "112011": 5.9,
    "112021": 3.0,
    "112101": 5.8,
    "112111": 2.6,
    "112121": 1.5,
    "112201": 2.3,
    "112211": 1.3,
    "112221": 0.6,
    "200000": 9.3,
    "200001": 8.7,
    "200010": 8.6,
    "200011": 7.2,
    "200020": 7.5,
    "200021": 5.8,
    "200100": 8.6,
    "200101": 7.4,
    "200110": 7.4,
    "200111": 6.1,
    "200120": 5.6,
    "200121": 3.4,
    "200200": 7.0,
    "200201": 5.4,
    "200210": 5.2,
    "200211": 4.0,
    "200220": 4.0,
    "200221": 2.2,
    "201000": 8.5,
    "201001": 7.5,
    "201010": 7.4,
    "201011": 5.5,
    "201020": 6.2,
    "201021": 5.1,
    "201100": 7.2,
    "201101": 5.7,
    "201110": 5.5,
    "201111": 4.1,
    "201120": 4.6,
    "201121": 1.9,
    "201200": 5.3,
    "201201": 3.6,
    "201210": 3.4,
    "201211": 1.9,
    "201220": 1.9,
    "201221": 0.8,
    "202001": 6.4,
    "202011": 5.1,
    "202021": 2.0,
    "202101": 4.7,
    "202111": 2.1,
    "202121": 1.1,
    "202201": 2.4,
    "202211": 0.9,
    "202221": 0.4,
    "210000": 8.8,
    "210001": 7.5,
    "210010": 7.3,
    "210011": 5.3,
    "210020": 6.0,
    "210021": 5.0,
    "210100": 7.3,
    "210101": 5.5,
    "210110": 5.9,
    "210111": 4.0,
    "210120": 4.1,
    "210121": 2.0,
    "210200": 5.4,
    "210201": 4.3,
    "210210": 4.5,
    "210211": 2.2,
    "210220": 2.0,
    "210221": 1.1,
    "211000": 7.5,
    "211001": 5.5,
    "211010": 5.8,
    "211011": 4.5,
    "211020": 4.0,
    "211021": 2.1,
    "211100": 6.1,
    "211101": 5.1,
    "211110": 4.8,
    "211111": 1.8,
    "211120": 2.0,
    "211121": 0.9,
    "211200": 4.6,
    "211201": 1.8,
    "211210": 1.7,
    "211211": 0.7,
    "211220": 0.8,
    "211221": 0.2,
    "212001": 5.3,
    "212011": 2.4,
    "212021": 1.4,
    "212101": 2.4,
    "212111": 1.2,
    "212121": 0.5,
    "212201": 1.0,
    "212211": 0.3,
    "212221": 0.1,
}

# Highest-severity vectors per EQ level.
MAX_COMPOSED: dict[str, dict[int, Any]] = {
    "eq1": {
        0: ["AV:N/PR:N/UI:N/"],
        1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        0: ["AC:L/AT:N/"],
        1: ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        0: {
            0: ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            1: ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        1: {
            0: ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            1: [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        2: {1: ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]},
    },
    "eq4": {
        0: ["SC:H/SI:S/SA:S/"],
        1: ["SC:H/SI:H/SA:H/"],
        2: ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {
        0: ["E:A/"],
        1: ["E:P/"],
        2: ["E:U/"],
    },
}

# Maximal severity depth of each EQ level (the "+1" distances of the reference implementation).
MAX_SEVERITY: dict[str, dict[int, Any]] = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
    "eq4": {0: 6, 1: 5, 2: 4},
    "eq5": {0: 1, 1: 1, 2: 1},
}

# Severity level index of each metric value, used for the severity distances.
METRIC_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}

SEVERITY_BANDS = ("none", "low", "medium", "high", "critical")
_STEP = 0.1
_EPSILON = 1e-6


class CvssVectorError(ValueError):
    """The base metric values do not form a valid CVSS v4.0 base vector."""


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: str
    macro_vector: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": CVSS_VERSION,
            "nomenclature": "CVSS-B",
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity,
            "macro_vector": self.macro_vector,
        }


def parse_vector(vector: str) -> dict[str, str]:
    """Parse ``CVSS:4.0/AV:N/...`` into base metric values; every base metric is mandatory."""

    text = str(vector or "").strip()
    parts = text.split("/")
    if not parts or parts[0] != VECTOR_PREFIX:
        raise CvssVectorError(f"vector must start with {VECTOR_PREFIX}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, _, value = part.partition(":")
        if key in metrics:
            raise CvssVectorError(f"metric {key} appears more than once")
        metrics[key] = value
    return validate_base_metrics({key: metrics.get(key, "") for key in BASE_METRICS} | _extra(metrics))


def _extra(metrics: dict[str, str]) -> dict[str, str]:
    extra = {key: value for key, value in metrics.items() if key not in BASE_METRICS}
    if extra:
        raise CvssVectorError("only base metrics are scored; remove " + ", ".join(sorted(extra)))
    return {}


def validate_base_metrics(metrics: dict[str, Any]) -> dict[str, str]:
    """Return the eleven base metric values, raising :class:`CvssVectorError` listing every problem."""

    problems: list[str] = []
    out: dict[str, str] = {}
    for key, allowed in BASE_METRICS.items():
        value = str((metrics or {}).get(key) or "").strip().upper()
        if value not in allowed:
            problems.append(f"{key} must be one of {', '.join(allowed)}")
        out[key] = value
    if problems:
        raise CvssVectorError("; ".join(problems))
    return out


def vector_string(metrics: dict[str, str]) -> str:
    values = validate_base_metrics(metrics)
    return VECTOR_PREFIX + "".join(f"/{key}:{values[key]}" for key in BASE_METRICS)


def _effective(metrics: dict[str, str], key: str) -> str:
    if key in metrics:
        return metrics[key]
    if key in _NOT_DEFINED_DEFAULTS:
        return _NOT_DEFINED_DEFAULTS[key]
    return "X"


def macro_vector(metrics: dict[str, str]) -> str:
    """The MacroVector (EQ1..EQ6) of a base vector (specification section 8.2)."""

    m = validate_base_metrics(metrics)
    av, pr, ui = m["AV"], m["PR"], m["UI"]
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if m["AC"] == "L" and m["AT"] == "N" else 1
    vc, vi, va = m["VC"], m["VI"], m["VA"]
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2
    # Base vectors cannot express Safety (MSI/MSA:S), so EQ4 is 1 or 2.
    eq4 = 1 if "H" in (m["SC"], m["SI"], m["SA"]) else 2
    eq5 = 0  # E not defined: worst case E:A
    # CR/IR/AR not defined: worst case H.
    eq6 = 0 if "H" in (vc, vi, va) else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _parse_fragment(fragment: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in fragment.strip("/").split("/"):
        key, _, value = part.partition(":")
        out[key] = value
    return out


def base_score(metrics: dict[str, str]) -> float:
    """CVSS v4.0 base score of the eleven base metric values (specification section 8)."""

    m = validate_base_metrics(metrics)
    if all(m[key] == "N" for key in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    macro = macro_vector(m)
    value = LOOKUP[macro]
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(char) for char in macro)

    def score_of(key: str) -> float:
        return LOOKUP.get(key, math.nan)

    eq1_lower = score_of(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    eq2_lower = score_of(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    if eq3 == 1 and eq6 == 1:
        eq3eq6_lower = score_of(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 0 and eq6 == 1:
        eq3eq6_lower = score_of(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 1 and eq6 == 0:
        eq3eq6_lower = score_of(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif eq3 == 0 and eq6 == 0:
        # Two lower MacroVectors: take the higher score.
        left = score_of(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = score_of(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        eq3eq6_lower = max(left, right)
    else:
        eq3eq6_lower = score_of(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")  # does not exist
    eq4_lower = score_of(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    eq5_lower = score_of(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    max_vectors = [
        a + b + c + d + e
        for a in MAX_COMPOSED["eq1"][eq1]
        for b in MAX_COMPOSED["eq2"][eq2]
        for c in MAX_COMPOSED["eq3"][eq3][eq6]
        for d in MAX_COMPOSED["eq4"][eq4]
        for e in MAX_COMPOSED["eq5"][eq5]
    ]
    distances: dict[str, float] = {}
    for candidate in max_vectors:
        maximum = _parse_fragment(candidate)
        distances = {
            key: METRIC_LEVELS[key][_effective(m, key)] - METRIC_LEVELS[key][maximum[key]] for key in METRIC_LEVELS
        }
        if all(distance >= 0 for distance in distances.values()):
            break

    current = {
        "eq1": distances["AV"] + distances["PR"] + distances["UI"],
        "eq2": distances["AC"] + distances["AT"],
        "eq3eq6": distances["VC"]
        + distances["VI"]
        + distances["VA"]
        + distances["CR"]
        + distances["IR"]
        + distances["AR"],
        "eq4": distances["SC"] + distances["SI"] + distances["SA"],
    }
    depth = {
        "eq1": MAX_SEVERITY["eq1"][eq1] * _STEP,
        "eq2": MAX_SEVERITY["eq2"][eq2] * _STEP,
        "eq3eq6": MAX_SEVERITY["eq3eq6"][eq3][eq6] * _STEP,
        "eq4": MAX_SEVERITY["eq4"][eq4] * _STEP,
    }
    available = {
        "eq1": value - eq1_lower,
        "eq2": value - eq2_lower,
        "eq3eq6": value - eq3eq6_lower,
        "eq4": value - eq4_lower,
        "eq5": value - eq5_lower,
    }
    existing = 0
    normalized = 0.0
    for key, distance in available.items():
        if math.isnan(distance):
            continue
        existing += 1
        if key != "eq5":  # the EQ5 proportion is always 0
            normalized += distance * (current[key] / depth[key])
    mean = normalized / existing if existing else 0.0
    return round_half_up(max(0.0, min(10.0, value - mean)))


def round_half_up(value: float) -> float:
    """Round to one decimal, half up, guarding against binary floating-point error."""

    return math.floor((value + _EPSILON) * 10 + 0.5) / 10


def severity_band(score: float) -> str:
    """Qualitative severity rating scale (specification section 6)."""

    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def score_base_metrics(metrics: dict[str, Any]) -> CvssResult:
    values = validate_base_metrics(metrics)
    score = base_score(values)
    return CvssResult(
        vector=vector_string(values), score=score, severity=severity_band(score), macro_vector=macro_vector(values)
    )


def score_vector(vector: str) -> CvssResult:
    return score_base_metrics(parse_vector(vector))
