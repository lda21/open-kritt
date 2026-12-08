"""A failed read of a login's Codex access programs is "unknown", not "unavailable".

The failing login keeps its last successful answer for a bounded time. Without
one, its programs are unknown: jobs are never routed to it for a program, and a
program that no readable login lists makes jobs wait and retry. They never run
with other access, and a program no login lists after successful reads still
fails the pre-run check.
"""

import logging

import pytest

from open_kritt_engine import codex_access, harnesses, model_catalog
from open_kritt_engine.harnesses import (
    CAPACITY_RATE_LIMIT_FAILURES,
    CATALOG_PENDING_FAILURES,
    NON_RETRYABLE_HARNESS_FAILURES,
    RETRYABLE_RATE_LIMIT_FAILURES,
    CodexHarness,
    HarnessError,
    harness_failure_retry_count,
)

HOMES = {"ENGINE_CODEX_HOME": "/a/.codex,/b/.codex"}
BLUE = ["standard", "daybreakBlue"]
BOOM = model_catalog.ModelCatalogError("boom")


def _entry(model, programs):
    return {
        "model": model,
        "displayName": model,
        "supportedReasoningEfforts": [{"reasoningEffort": "high"}],
        "availableAccessPrograms": {"cyber": programs},
    }


class _Logins:
    """Scriptable per-login ``model/list`` answers; an exception value is a failed read."""

    def __init__(self, monkeypatch, per_home):
        self.per_home = dict(per_home)
        self.now = 1000.0
        model_catalog._LOGIN_ACCESS_PROGRAMS.clear()
        monkeypatch.setattr("open_kritt_engine.workspace.codex_homes_from_value", lambda raw: list(self.per_home))

        class _Home:
            def __init__(self, env):
                self.env = env

            def __enter__(self):
                return self.env

            def __exit__(self, *args):
                return False

        monkeypatch.setattr(model_catalog, "isolated_codex_home", _Home)
        monkeypatch.setattr(model_catalog, "_fetch_codex_models_from_env", self._fetch)

    def _fetch(self, env, timeout):
        result = self.per_home[env["CODEX_HOME"]]
        if isinstance(result, Exception):
            raise result
        return model_catalog.normalize_catalog_models(result)

    def refresh(self, env=None, base=None):
        models, _ = model_catalog.normalize_catalog_models(base or [_entry("gpt-6-sol", BLUE)])
        result = model_catalog._apply_codex_access_programs(models, {**HOMES, **(env or {})}, 5, clock=lambda: self.now)
        return {model["id"]: model for model in result}


@pytest.fixture
def logins(monkeypatch):
    return _Logins(monkeypatch, {"/a/.codex": [_entry("gpt-6-sol", BLUE)], "/b/.codex": [_entry("gpt-6-sol", BLUE)]})


def _harness(catalog, program="daybreak_blue", model="gpt-6-sol"):
    models = list(catalog.values())
    return CodexHarness(
        60,
        model_provider="codex",
        cyber_access_program=program,
        allowed_access_programs=codex_access.allowed_programs_for_model(models, model),
        unknown_access_programs=codex_access.unknown_programs_for_model(models, model),
    )


def _run(harness):
    return harness.run(prompt="p", schema={}, repo_dir="/repo", model="gpt-6-sol")


# --- last-known-good ---------------------------------------------------------------


def test_transient_read_failure_keeps_the_last_known_good_programs(logins, caplog):
    assert logins.refresh()["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]

    logins.per_home["/b/.codex"] = BOOM
    logins.now += 300
    with caplog.at_level(logging.WARNING, logger="open_kritt_engine"):
        catalog = logins.refresh()

    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert "accessProgramsUnknown" not in catalog["gpt-6-sol"]
    assert "stale data" in caplog.text and "login 2 of 2" in caplog.text
    assert "/b/.codex" not in caplog.text, "login paths stay out of the log"

    # The job passes the pre-run check with the program it selected, and keeps that program.
    harness = _harness(catalog)
    assert harness._check_access_program("gpt-6-sol") is None
    assert harnesses._cyber_access_program_arguments(harness.cyber_access_program) == [
        "--cyber-access-program",
        "daybreak_blue",
    ]


def test_read_failure_without_last_known_good_is_retryable_unknown_and_never_runs(logins, monkeypatch, caplog):
    logins.per_home["/a/.codex"] = BOOM
    logins.per_home["/b/.codex"] = BOOM
    with caplog.at_level(logging.WARNING, logger="open_kritt_engine"):
        catalog = logins.refresh()

    assert "accessPrograms" not in catalog["gpt-6-sol"], "nothing is offered while the state is unknown"
    assert catalog["gpt-6-sol"]["accessProgramsUnknown"] == ["standard", "daybreak_blue", "daybreak_red"]
    assert "unknown" in caplog.text
    assert model_catalog.login_access_programs("/a/.codex") is None
    assert model_catalog.login_access_programs("/b/.codex") is None

    monkeypatch.setattr(harnesses, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    for program in ("daybreak_blue", "standard", "daybreak_red"):
        with pytest.raises(HarnessError) as error:
            _run(_harness(catalog, program))
        assert error.value.code == "access_program_unknown"
        assert error.value.retryable is True
        assert error.value.retry_after_seconds and error.value.retry_after_seconds > 0


def test_one_unread_login_leaves_only_its_extra_programs_unknown(logins, monkeypatch):
    logins.per_home["/b/.codex"] = BOOM
    catalog = logins.refresh()

    # Login a confirms these; jobs are routed to login a only (see test_account_pool.py).
    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert catalog["gpt-6-sol"]["accessProgramsUnknown"] == ["daybreak_red"]
    assert model_catalog.login_access_programs("/b/.codex") is None
    monkeypatch.setattr(harnesses, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    with pytest.raises(HarnessError) as error:
        _run(_harness(catalog, "daybreak_red"))
    assert error.value.code == "access_program_unknown"


def test_unknown_uses_the_wait_and_retry_path_without_blaming_an_account():
    assert "access_program_unknown" not in NON_RETRYABLE_HARNESS_FAILURES
    assert "access_program_unknown" in RETRYABLE_RATE_LIMIT_FAILURES
    assert CATALOG_PENDING_FAILURES <= CAPACITY_RATE_LIMIT_FAILURES, "no login is marked rate limited"
    assert "access_program_unavailable" in NON_RETRYABLE_HARNESS_FAILURES


def test_successful_read_not_listing_the_program_is_still_non_retryable(logins, monkeypatch):
    logins.refresh()  # both logins had the program a moment ago
    logins.per_home["/a/.codex"] = [_entry("gpt-6-sol", ["standard"])]
    logins.per_home["/b/.codex"] = [_entry("gpt-6-sol", ["standard"])]
    logins.now += 300
    catalog = logins.refresh()

    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard"], "a successful read replaces the earlier answer"
    assert "accessProgramsUnknown" not in catalog["gpt-6-sol"]

    monkeypatch.setattr(harnesses, "_run_process", lambda *a, **k: pytest.fail("Codex must not be started"))
    with pytest.raises(HarnessError) as error:
        _run(_harness(catalog))
    assert error.value.code == "access_program_unavailable"
    assert error.value.retryable is False
    assert error.value.preflight is True, "decided before anything was sent"
    assert harness_failure_retry_count(error.value, retry_count=3, cyber_safety_retry_count=3) == 0

    # The withdrawal also replaced the remembered answer: a later failed read cannot bring it back.
    logins.per_home["/b/.codex"] = BOOM
    logins.now += 300
    assert logins.refresh()["gpt-6-sol"]["accessPrograms"] == ["standard"]
    assert model_catalog.login_access_programs("/b/.codex")["gpt-6-sol"] == ["standard"]


def test_one_login_losing_the_program_keeps_it_offered_through_the_other(logins):
    logins.refresh()
    logins.per_home["/b/.codex"] = [_entry("gpt-6-sol", ["standard"])]
    logins.now += 300
    catalog = logins.refresh()
    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert model_catalog.login_access_programs("/a/.codex")["gpt-6-sol"] == ["standard", "daybreak_blue"]
    assert model_catalog.login_access_programs("/b/.codex")["gpt-6-sol"] == ["standard"]


def test_last_known_good_expires(logins):
    logins.refresh()
    logins.per_home["/a/.codex"] = BOOM
    logins.per_home["/b/.codex"] = BOOM

    logins.now += 1799
    assert logins.refresh()["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert model_catalog.login_access_programs("/b/.codex", max_age_seconds=1800, clock=lambda: logins.now) == {
        "gpt-6-sol": ["standard", "daybreak_blue"]
    }

    logins.now += 1  # failed reads do not extend the lifetime of the earlier answer
    expired = logins.refresh()["gpt-6-sol"]
    assert "accessPrograms" not in expired
    assert expired["accessProgramsUnknown"] == ["standard", "daybreak_blue", "daybreak_red"]
    assert model_catalog.login_access_programs("/b/.codex", max_age_seconds=1800, clock=lambda: logins.now) is None

    logins.per_home["/a/.codex"] = [_entry("gpt-6-sol", BLUE)]
    logins.per_home["/b/.codex"] = [_entry("gpt-6-sol", BLUE)]
    logins.now += 300
    recovered = logins.refresh()["gpt-6-sol"]
    assert recovered["accessPrograms"] == ["standard", "daybreak_blue"]
    assert "accessProgramsUnknown" not in recovered


def test_stale_window_is_configurable_and_can_be_disabled(logins):
    logins.refresh()
    logins.per_home["/a/.codex"] = BOOM
    logins.per_home["/b/.codex"] = BOOM
    logins.now += 61
    assert "accessPrograms" not in logins.refresh({"ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS": "60"})["gpt-6-sol"]
    assert "accessPrograms" in logins.refresh({"ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS": "120"})["gpt-6-sol"]
    assert "accessPrograms" not in logins.refresh({"ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS": "0"})["gpt-6-sol"]


@pytest.mark.parametrize("raw", [None, "", "soon", "-5", "nan", "inf", "9999999"])
def test_invalid_stale_window_falls_back_to_the_default(raw):
    env = {} if raw is None else {"ENGINE_CODEX_ACCESS_PROGRAM_STALE_SECONDS": raw}
    assert codex_access.access_program_stale_seconds(env) == 1800.0


def test_one_failing_login_does_not_touch_the_other_logins_data(monkeypatch):
    sol_only = [_entry("gpt-6-sol", BLUE), _entry("gpt-6-luna", ["standard"])]
    both = [_entry("gpt-6-sol", BLUE), _entry("gpt-6-luna", BLUE)]
    logins = _Logins(monkeypatch, {"/a/.codex": both, "/b/.codex": sol_only})
    logins.refresh(base=both)

    # Login a fails; login b is read fresh and has meanwhile lost the program for gpt-6-sol.
    logins.per_home["/a/.codex"] = BOOM
    logins.per_home["/b/.codex"] = [_entry("gpt-6-sol", ["standard"]), _entry("gpt-6-luna", ["standard"])]
    logins.now += 300
    catalog = logins.refresh(base=both)

    # Still offered through login a's recent answer; b's fresh answer keeps jobs away from b.
    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert catalog["gpt-6-luna"]["accessPrograms"] == ["standard", "daybreak_blue"]
    remembered = model_catalog._LOGIN_ACCESS_PROGRAMS
    assert remembered["/a/.codex"][0] == 1000.0, "the failing login keeps its own earlier answer and timestamp"
    assert remembered["/a/.codex"][1]["gpt-6-luna"] == ["standard", "daybreak_blue"]
    assert remembered["/b/.codex"][0] == 1300.0
    assert remembered["/b/.codex"][1]["gpt-6-sol"] == ["standard"]


def test_unknown_login_programs_are_undecided_never_offered(monkeypatch):
    logins = _Logins(
        monkeypatch,
        {"/a/.codex": [_entry("gpt-6-sol", BLUE), _entry("gpt-6-luna", [])], "/b/.codex": BOOM},
    )
    catalog = logins.refresh(base=[_entry("gpt-6-sol", BLUE), _entry("gpt-6-luna", BLUE)])

    assert catalog["gpt-6-sol"]["accessPrograms"] == ["standard", "daybreak_blue"]
    assert catalog["gpt-6-sol"]["accessProgramsUnknown"] == ["daybreak_red"]
    assert "accessPrograms" not in catalog["gpt-6-luna"], "login a refuses it and login b is unread"
    assert catalog["gpt-6-luna"]["accessProgramsUnknown"] == ["standard", "daybreak_blue", "daybreak_red"]


def test_a_removed_login_is_forgotten(logins):
    logins.refresh()
    del logins.per_home["/b/.codex"]
    logins.per_home["/c/.codex"] = [_entry("gpt-6-sol", BLUE)]
    logins.refresh()
    assert set(model_catalog._LOGIN_ACCESS_PROGRAMS) == {"/a/.codex", "/c/.codex"}
