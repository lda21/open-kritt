import json

import pytest

from open_kritt_engine.assessments import catalog as catalog_module
from open_kritt_engine.assessments.catalog import (
    CWE_UNKNOWN,
    AsvsCatalog,
    cwe_status,
    extract_cwes,
    is_well_formed_cwe,
    known_cwes,
    load_catalog,
    normalize_cwe,
    operator_known_cwes,
    parse_operator_cwe_catalog,
    requirement_sort_key,
    validate_requirement_ids,
)


def requirement(identifier, level=1, cwe=()):
    chapter, section, _ = identifier.lstrip("V").split(".")
    return {
        "id": identifier,
        "chapter_id": f"V{chapter}",
        "chapter_name": f"Chapter {chapter}",
        "section_id": f"V{chapter}.{section}",
        "section_name": f"Section {chapter}.{section}",
        "level": level,
        "text": f"Verify requirement {identifier}.",
        "cwe": list(cwe),
    }


def small_catalog():
    return AsvsCatalog(
        {
            "standard": "Example standard",
            "version": "1.0",
            "license": "example license",
            "source": {"repository": "https://example.invalid/standard"},
            "requirements": [
                requirement("V2.1.1", 2, ["CWE-89"]),
                requirement("V1.10.1", 1),
                requirement("V1.2.1", 1, ["CWE-89", "CWE-79"]),
                requirement("V1.2.2", 3),
            ],
        }
    )


def test_bundled_catalog_matches_the_published_level_counts():
    catalog = load_catalog()
    assert catalog.version == "5.0.0"
    assert [len(catalog.requirements(level)) for level in (1, 2, 3)] == [70, 253, 345]
    assert [len(catalog.sections(level)) for level in (1, 2, 3)] == [36, 75, 80]
    assert len(catalog.requirements()) == 345
    assert all(item.level in (1, 2, 3) for item in catalog.requirements())


def test_bundled_catalog_attribution_names_license_and_source():
    attribution = load_catalog().attribution
    assert "CC BY-SA 4.0" in attribution["license"]
    assert attribution["source"]["repository"].startswith("https://github.com/OWASP/ASVS")
    assert len(attribution["source"]["sha256"]) == 64


def test_bundled_catalog_maps_cwe_to_requirements_by_level():
    catalog = load_catalog()
    assert "V1.2.4" in catalog.cwe_to_requirements("CWE-89", 1)
    assert catalog.cwe_to_requirements("CWE-0", 3) == []
    for requirement_id in catalog.cwe_to_requirements("CWE-79", 1):
        assert catalog.requirement(requirement_id).level == 1


def test_catalog_sorts_naturally_and_groups_sections_and_chapters():
    catalog = small_catalog()
    assert [item.id for item in catalog.requirements()] == ["V1.2.1", "V1.2.2", "V1.10.1", "V2.1.1"]
    assert [item["section_id"] for item in catalog.sections(1)] == ["V1.2", "V1.10"]
    assert catalog.sections(1)[0]["requirement_ids"] == ["V1.2.1"]
    assert [item["chapter_id"] for item in catalog.chapters(2)] == ["V1", "V2"]
    assert [item.id for item in catalog.section_requirements("V1.2", 3)] == ["V1.2.1", "V1.2.2"]
    assert [item.id for item in catalog.chapter_requirements("V1", 1)] == ["V1.2.1", "V1.10.1"]
    assert catalog.cwe_to_requirements("CWE-89") == ["V1.2.1", "V2.1.1"]
    assert catalog.cwe_to_requirements("CWE-89", 1) == ["V1.2.1"]
    assert catalog.linked_cwes == frozenset({"CWE-89", "CWE-79"})
    assert catalog.attribution == {
        "standard": "Example standard",
        "version": "1.0",
        "license": "example license",
        "source": {"repository": "https://example.invalid/standard"},
    }


def test_requirement_sort_key_is_numeric():
    assert requirement_sort_key("V1.10.2") > requirement_sort_key("V1.9.10")
    assert requirement_sort_key("V2") > requirement_sort_key("V1.99")
    assert requirement_sort_key("Vx.1") == (1_000_000, 1)


def test_identifier_checks_reject_unknown_and_malformed_ids():
    catalog = small_catalog()
    assert catalog.is_valid_requirement_id("V1.2.1")
    assert not catalog.is_valid_requirement_id("V1.2.9")
    assert not catalog.is_valid_requirement_id("V1.2")
    assert not catalog.is_valid_requirement_id(" V1.2.1")
    assert not catalog.is_valid_requirement_id(None)
    assert catalog.is_valid_section_id("V1.10")
    assert not catalog.is_valid_section_id("V1.10.1")
    assert not catalog.is_valid_section_id("V9.9")


def test_validate_requirement_ids_splits_valid_and_invalid_preserving_order():
    catalog = small_catalog()
    valid, invalid = validate_requirement_ids(["V1.2.2", " V1.2.1 ", "V1.2.2", "bogus", 7, None, "bogus"], catalog)
    assert valid == ["V1.2.2", "V1.2.1"]
    assert invalid == ["bogus", "7", "None"]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"requirements": "nope"},
        {"requirements": [requirement("V1.2.1", 4)]},
        {"requirements": [{**requirement("V1.2.1"), "id": "1.2.1"}]},
        {"requirements": [requirement("V1.2.1"), requirement("V1.2.1")]},
    ],
)
def test_invalid_catalog_data_is_rejected(data):
    with pytest.raises((ValueError, KeyError)):
        AsvsCatalog(data)


def test_load_catalog_reads_a_custom_file(tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({"version": "x", "requirements": [requirement("V3.1.1", 2)]}), encoding="utf-8")
    catalog = load_catalog(path)
    assert catalog.version == "x"
    assert [item.id for item in catalog.requirements(2)] == ["V3.1.1"]
    assert catalog.requirements(1) == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CWE-79", "CWE-79"),
        ("cwe-079", "CWE-79"),
        ("CWE-79: Improper Neutralization", "CWE-79"),
        ("external/cwe/cwe-089", "CWE-89"),
        ("CWE_22", "CWE-22"),
        ("79", "CWE-79"),
        ("0079", "CWE-79"),
        (918, "CWE-918"),
        ("cwe-unknown", CWE_UNKNOWN),
        (0, None),
        (100000, None),
        (True, None),
        (None, None),
        ("", None),
        ("not a cwe", None),
        ("CWE-", None),
    ],
)
def test_normalize_cwe(value, expected):
    assert normalize_cwe(value) == expected


def test_extract_cwes_dedupes_and_skips_unknown():
    assert extract_cwes(["CWE-79", "cwe-79", "CWE-unknown", "x", 89]) == ["CWE-79", "CWE-89"]
    assert extract_cwes(None) == []


def test_well_formed_and_status():
    assert is_well_formed_cwe("CWE-1")
    assert is_well_formed_cwe(CWE_UNKNOWN)
    assert not is_well_formed_cwe("CWE-0")
    assert not is_well_formed_cwe("CWE-123456")
    assert not is_well_formed_cwe("cwe-79")
    known = frozenset({"CWE-79"})
    assert cwe_status("CWE-79", known=known) == "known"
    assert cwe_status("CWE-80", known=known) == "unverified"
    assert cwe_status(CWE_UNKNOWN, known=known) == "unverified"
    assert cwe_status("XSS", known=known) == "invalid"
    assert cwe_status(79, known=known) == "invalid"


def test_known_cwes_includes_catalog_links_and_builtins():
    known = known_cwes(load_catalog(), operator_path="")
    assert "CWE-89" in known
    assert "CWE-798" in known
    assert "CWE-1395" in known


def test_operator_catalog_parses_xml_without_resolving_entities():
    content = (
        b'<?xml version="1.0"?>\n'
        b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>\n'
        b'<Weakness_Catalog><Weaknesses><Weakness ID="1321" Name="a">&e;</Weakness>'
        b'<Weakness Name="b" ID="99999"/></Weaknesses>'
        b'<Categories><Category ID="1211" Name="c"/></Categories><Views><View ID="1000"/></Views>'
        b"</Weakness_Catalog>"
    )
    assert parse_operator_cwe_catalog(content) == frozenset({"CWE-1321", "CWE-99999", "CWE-1211", "CWE-1000"})


def test_operator_catalog_parses_csv_first_column():
    content = b'CWE-ID,Name\n"1321","Prototype pollution"\n1333,Regex\nnot-a-row,x\n'
    assert parse_operator_cwe_catalog(content) == frozenset({"CWE-1321", "CWE-1333"})


def test_operator_catalog_env_file_is_optional_and_cached(tmp_path, monkeypatch):
    monkeypatch.delenv(catalog_module.CWE_CATALOG_ENV, raising=False)
    assert operator_known_cwes() == frozenset()
    missing = tmp_path / "missing.csv"
    assert operator_known_cwes(str(missing)) == frozenset()
    path = tmp_path / "cwe.csv"
    path.write_bytes(b"1321,Prototype pollution\n")
    monkeypatch.setenv(catalog_module.CWE_CATALOG_ENV, str(path))
    assert operator_known_cwes() == frozenset({"CWE-1321"})
    assert "CWE-1321" in known_cwes(load_catalog())


def test_operator_catalog_larger_than_the_cap_is_ignored(tmp_path, monkeypatch):
    path = tmp_path / "big.csv"
    path.write_bytes(b"1321,x\n")
    monkeypatch.setattr(catalog_module, "CWE_CATALOG_MAX_BYTES", 3)
    assert operator_known_cwes(str(path)) == frozenset()
