"""CVSS v4.0 base scoring against published reference vectors.

Expected scores come from the reference vector set published with the Red Hat
``cvss`` library (tests/vectors_base4), generated with the FIRST CVSS v4.0
calculator; the engine was also checked once against all 104,976 base vectors
of that set. The first vectors are the FIRST specification's canonical examples.
"""

import pytest

from open_kritt_engine.assessments.cvss4 import (
    LOOKUP,
    CvssVectorError,
    base_score,
    macro_vector,
    parse_vector,
    round_half_up,
    score_base_metrics,
    score_vector,
    severity_band,
)

REFERENCE_VECTORS = [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 5.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 5.3),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.8),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", 1.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:L/VI:H/VA:H/SC:H/SI:H/SA:L", 8.4),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:H/VA:H/SC:H/SI:H/SA:N", 7.2),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:P/VC:H/VI:H/VA:H/SC:H/SI:L/SA:H", 8.7),
    ("CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:L/VI:H/VA:H/SC:H/SI:L/SA:L", 7.3),
    ("CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:A/VC:N/VI:H/VA:H/SC:H/SI:L/SA:N", 6.9),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:A/VC:H/VI:H/VA:H/SC:H/SI:N/SA:H", 8.7),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:P/VC:L/VI:H/VA:H/SC:H/SI:N/SA:L", 8.4),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:H/UI:N/VC:N/VI:H/VA:H/SC:H/SI:N/SA:N", 8.2),
    ("CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:L/SI:H/SA:H", 8.8),
    ("CVSS:4.0/AV:A/AC:L/AT:P/PR:H/UI:A/VC:L/VI:H/VA:H/SC:L/SI:H/SA:L", 5.9),
    ("CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:P/VC:N/VI:H/VA:H/SC:L/SI:H/SA:N", 5.8),
    ("CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:L/SI:L/SA:H", 8.8),
    ("CVSS:4.0/AV:A/AC:H/AT:P/PR:H/UI:N/VC:L/VI:H/VA:H/SC:L/SI:L/SA:L", 5.9),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:H/SC:L/SI:L/SA:N", 6.8),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:A/VC:H/VI:H/VA:H/SC:L/SI:N/SA:H", 8.4),
    ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:P/VC:L/VI:H/VA:H/SC:L/SI:N/SA:L", 4.6),
    ("CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:L/SI:N/SA:N", 5.9),
    ("CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:H", 8.6),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:A/VC:L/VI:H/VA:H/SC:N/SI:H/SA:L", 7.0),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:P/VC:N/VI:H/VA:H/SC:N/SI:H/SA:N", 5.7),
    ("CVSS:4.0/AV:P/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:L/SA:H", 8.4),
    ("CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:L/VI:H/VA:H/SC:N/SI:L/SA:L", 4.6),
    ("CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:A/VC:N/VI:H/VA:H/SC:N/SI:L/SA:N", 4.4),
    ("CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:H", 6.8),
    ("CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:P/VC:L/VI:H/VA:H/SC:N/SI:N/SA:L", 4.6),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:L/UI:N/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N", 4.4),
]


@pytest.mark.parametrize(("vector", "expected"), REFERENCE_VECTORS)
def test_reference_vectors_score_exactly(vector, expected):
    result = score_vector(vector)
    assert result.score == expected
    assert result.vector == vector
    assert result.severity == severity_band(expected)


def test_lookup_table_is_complete():
    assert len(LOOKUP) == 270
    assert LOOKUP["000000"] == 10
    assert all(0 <= value <= 10 for value in LOOKUP.values())


def test_macro_vector_equivalence_classes():
    metrics = parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert macro_vector(metrics) == "000200"
    metrics = parse_vector("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:N/SA:N")
    assert macro_vector(metrics) == "212101"


def test_severity_bands_follow_the_qualitative_scale():
    assert [severity_band(score) for score in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "none",
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_rounding_is_half_up_with_float_guard():
    assert round_half_up(4.25) == 4.3
    assert round_half_up(4.945833333333333) == 4.9
    assert round_half_up(8.6 - 7.15) == 1.5


def test_invalid_metrics_list_every_problem():
    with pytest.raises(CvssVectorError) as error:
        score_base_metrics({"AV": "X", "AC": "L"})
    message = str(error.value)
    for metric in ("AV", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"):
        assert metric in message
    with pytest.raises(CvssVectorError):
        parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(CvssVectorError):
        parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A")


def test_lower_case_values_are_accepted_and_normalized():
    metrics = {key: value.lower() for key, value in parse_vector(REFERENCE_VECTORS[0][0]).items()}
    assert base_score(metrics) == 9.3
