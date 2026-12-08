"""Scans wait for an eligible account and are paused, never failed, after the maximum wait."""

from test_job_audit import VALID, ScriptedHarness
from test_merged_throttle_refusal import run_scan_unit
from test_merged_throttle_refusal import runtime_config as runtime_config  # noqa: F401 - fixture
from test_merged_throttle_refusal import throttles as throttles  # noqa: F401 - fixture

from open_kritt_engine import worker as worker_module
from open_kritt_engine.account_pool import AccountRequirement
from open_kritt_engine.harnesses import HarnessError

WAIT = "Waiting for an account with daybreak_blue for gpt-6-sol and available usage."


def _account_error(**signals):
    error = HarnessError(WAIT, code="account_unavailable", retry_after_seconds=60)
    error.wait_message = WAIT
    error.account_provider = "codex"
    error.account_requirement = AccountRequirement(model="gpt-6-sol", access_program="daybreak_blue")
    for name, value in signals.items():
        setattr(error, name, value)
    return error


def test_scan_without_an_eligible_account_waits_without_throttling(monkeypatch, tmp_path, runtime_config, throttles):
    harness = ScriptedHarness([_account_error(), VALID])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert len(harness.calls) == 1
    assert throttles == [], "waiting for an account is not provider throttling"
    assert len(db.deferred) == 1, "the scan is deferred and resumes by itself"
    assert [change for change in db.status_changes if change[1] in {"failed", "paused"}] == []
    assert db.metadata[0]["status"] == "interrupted", "the unit is kept for the retry"


def test_scan_waiting_past_the_maximum_is_paused_not_failed(monkeypatch, tmp_path, runtime_config, throttles):
    harness = ScriptedHarness([_account_error(wait_exceeded=True), VALID])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert db.deferred == []
    [(scan_id, status, kwargs)] = db.status_changes
    assert status == "paused"
    assert kwargs["error"].startswith("Paused: " + WAIT)
    assert db.metadata[0]["status"] == "interrupted"


def test_scan_reroute_continues_on_another_account(monkeypatch, tmp_path, runtime_config, throttles):
    # Without the pool's reroute signal this would defer the whole scan.
    monkeypatch.setattr(worker_module, "provider_accounts_all_rate_limited", lambda *_args, **_kwargs: True)
    error = HarnessError("usage limit", code="account_quota_limited")
    error.reroute = True
    harness = ScriptedHarness([error, VALID])

    did_work, db = run_scan_unit(monkeypatch, tmp_path, harness)

    assert did_work is True
    assert db.deferred == [], "no scan-wide deferral while another account can take the work"
    assert db.status_changes == []
