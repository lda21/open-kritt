"""Per-account routing: enable switch, access-program entitlement, usage exhaustion, waits.

The invariant under test throughout: a job that needs a Codex access program is only
ever given the credentials of an enabled login whose own catalog answer lists that
program for the model. Otherwise it gets no credentials at all and waits with
``account_unavailable``; it never runs on another login, another program or standard
access.
"""

import json
from pathlib import Path

import pytest

from open_kritt_engine import account_pool, harnesses, operations_metrics, workspace
from open_kritt_engine.account_pool import AccountBinding, AccountRequirement
from open_kritt_engine.harnesses import HarnessError

POOL = account_pool.POOL
MODEL = "gpt-6-sol"
BLUE = AccountRequirement(model=MODEL, access_program="daybreak_blue")
STANDARD = AccountRequirement(model=MODEL, access_program=None)


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    value = Clock()
    POOL.reset()
    monkeypatch.setattr(POOL, "clock", value)
    monkeypatch.setattr(POOL, "_data_dir", None)
    yield value
    POOL.reset()


@pytest.fixture
def entitlements(monkeypatch):
    """Per-login catalog answers; ``None`` means the login's programs are unknown."""

    table: dict[str, dict[str, list[str]] | None] = {}
    monkeypatch.setattr(POOL, "entitlements", lambda home, data_dir: table.get(home))
    monkeypatch.setattr(POOL, "programs_enabled", lambda: True)
    return table


@pytest.fixture
def logins(tmp_path, monkeypatch, clock, entitlements):
    """Two Codex logins (a: has daybreak_blue, b: standard only) in a live runtime config."""

    homes = {}
    for name in ("a", "b"):
        home = tmp_path / "accounts" / name / ".codex"
        home.mkdir(parents=True)
        (home / "auth.json").write_text(json.dumps({"login": name}), encoding="utf-8")
        homes[name] = str(home)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.delenv("ENGINE_RUNTIME_CONFIG_PATH", raising=False)
    monkeypatch.delenv("EXECUTOR_VIEW_URL", raising=False)
    monkeypatch.setenv("OPEN_KRITT_PROVIDER_CREDENTIALS_PATH", str(tmp_path / "credentials" / "providers.json"))
    for key in ("CODEX_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    entitlements[homes["a"]] = {MODEL: ["standard", "daybreak_blue"]}
    entitlements[homes["b"]] = {MODEL: ["standard"]}
    state = _Logins(data_dir, homes)
    state.write()
    workspace._RATE_LIMITED_PROVIDER_HOMES.clear()
    workspace._RATE_LIMITED_PROVIDER_HOME_MARKED_AT.clear()
    return state


class _Logins:
    def __init__(self, data_dir: Path, homes: dict[str, str]):
        self.data_dir = data_dir
        self.homes = homes
        self.disabled: list[str] = []

    def write(self):
        lines = [f"ENGINE_CODEX_HOME={','.join(self.homes.values())}"]
        if self.disabled:
            lines.append(f"ENGINE_CODEX_DISABLED_HOMES={','.join(self.homes[name] for name in self.disabled)}")
        (self.data_dir / "engine-runtime.env").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def disable(self, *names):
        self.disabled = list(names)
        self.write()

    def prepare(self, metadata_id, requirement=BLUE):
        return workspace.prepare_job_workspace(
            str(self.data_dir),
            metadata_id,
            harness_name="codex",
            model_provider="codex",
            account_requirement=requirement,
        )

    def login_of(self, job):
        auth = Path(job.env["CODEX_HOME"]) / "auth.json"
        if not auth.exists():
            return None
        return json.loads(auth.read_text(encoding="utf-8"))["login"]

    def name_of(self, home):
        return next(name for name, path in self.homes.items() if path == home)


def _run(logins, job, harness):
    """Run one model call the way scans, post-processing and assessments do."""

    with workspace.provider_account_lease(
        job.provider_account_provider,
        job.provider_account_home,
        data_dir=str(logins.data_dir),
        env=job.env,
    ):
        return harness(job)


def _ok(job):
    return "ok"


def _fails(code, text=""):
    def run(job):
        error = harnesses._classified_harness_error(text or code, harness="codex", provider="codex")
        if error.code != code:
            error = HarnessError(code, code=code)
        raise error

    return run


def _never(job):
    pytest.fail("the model must not be started")


# --- fail-closed program routing --------------------------------------------------------------


def test_program_jobs_only_ever_get_a_login_that_has_the_program(logins):
    seen = set()
    for metadata_id in range(1, 13):
        job = logins.prepare(metadata_id)
        assert job.provider_account_home == logins.homes["a"]
        seen.add(logins.login_of(job))
        assert _run(logins, job, _ok) == "ok"
    assert seen == {"a"}, "login b (standard only) never receives a daybreak_blue job"

    standard = {logins.login_of(logins.prepare(100 + index, STANDARD)) for index in range(4)}
    assert standard == {"a", "b"}, "jobs without a program still rotate across every login"


def test_no_entitled_login_means_no_credentials_and_no_run(logins, entitlements):
    entitlements[logins.homes["a"]] = {MODEL: ["standard"]}
    job = logins.prepare(1)
    assert job.provider_account_home is None
    assert logins.login_of(job) is None, "no other login's credentials are copied"
    assert not (Path(job.env["CODEX_HOME"]) / "config.toml").exists(), "not set up for another provider either"
    assert "Waiting for an account with daybreak_blue for gpt-6-sol and available usage" in job.provider_account_wait
    assert "2 without daybreak_blue" in job.provider_account_wait
    with pytest.raises(HarnessError) as error:
        _run(logins, job, _never)
    assert error.value.code == "account_unavailable"
    assert error.value.reroute is False
    assert error.value.wait_exceeded is False
    assert error.value.account_requirement == BLUE, "the job keeps its program; it is never downgraded"


def test_unknown_entitlement_is_not_entitled(logins, entitlements):
    entitlements[logins.homes["a"]] = None  # catalog never read for login a in this process
    job = logins.prepare(1)
    assert job.provider_account_home is None
    assert "1 with unconfirmed access programs" in job.provider_account_wait


def test_exhausted_program_login_never_falls_back_to_a_standard_login(logins):
    job = logins.prepare(1)
    with pytest.raises(HarnessError) as error:
        _run(logins, job, _fails("account_quota_limited", "You've hit your usage limit."))
    assert error.value.code == "account_quota_limited"
    assert error.value.reroute is False, "login b cannot take a daybreak_blue job"

    later = logins.prepare(2)
    assert later.provider_account_home is None
    assert logins.login_of(later) is None
    assert "1 out of usage until about" in later.provider_account_wait
    with pytest.raises(HarnessError) as error:
        _run(logins, later, _never)
    assert error.value.code == "account_unavailable"
    # Standard jobs are still served by login b meanwhile.
    assert logins.login_of(logins.prepare(3, STANDARD)) == "b"


def test_harness_never_downgrades_a_job_to_standard_or_another_program(logins, monkeypatch):
    """The account layer only chooses credentials; the program on the command line is the job's."""

    job = logins.prepare(1)
    harness = harnesses.CodexHarness(
        60,
        model_provider="codex",
        cyber_access_program="daybreak_blue",
        allowed_access_programs=["standard", "daybreak_blue"],
    )
    command = harnesses.codex_exec_command(
        repo_dir="/repo",
        model=MODEL,
        schema_path="/s",
        output_path="/o",
        thinking_effort=None,
        model_provider="codex",
        codex_model_provider=None,
        allow_tools=True,
        cyber_access_program=harness.cyber_access_program,
    )
    assert command[command.index("--cyber-access-program") + 1] == "daybreak_blue"
    assert job.provider_account_home == logins.homes["a"]


# --- enable switch ---------------------------------------------------------------------------


def test_disabled_login_is_never_used_and_applies_live(logins):
    logins.disable("a")
    assert {logins.login_of(logins.prepare(index, STANDARD)) for index in range(1, 5)} == {"b"}
    blue = logins.prepare(10)
    assert blue.provider_account_home is None
    assert "1 disabled" in blue.provider_account_wait

    logins.disable()
    assert logins.prepare(11).provider_account_home == logins.homes["a"]


def test_login_disabled_after_selection_is_refused_at_admission(logins):
    job = logins.prepare(1)
    assert job.provider_account_home == logins.homes["a"]
    logins.disable("a")
    with pytest.raises(HarnessError) as error:
        _run(logins, job, _never)
    assert error.value.code == "account_unavailable"


def test_all_logins_disabled(logins):
    logins.disable("a", "b")
    job = logins.prepare(1, STANDARD)
    assert job.provider_account_home is None
    assert "2 disabled" in job.provider_account_wait
    with pytest.raises(HarnessError):
        _run(logins, job, _never)


def test_generation_selection_never_uses_a_disabled_login(logins):
    logins.disable("a")
    assert workspace.codex_home_for_job(0, data_dir=str(logins.data_dir)) == logins.homes["b"]
    logins.disable("a", "b")
    with pytest.raises(HarnessError) as error:
        workspace.codex_home_for_job(0, data_dir=str(logins.data_dir))
    assert error.value.code == "account_unavailable"


def test_disabled_list_matches_account_directories_and_json(tmp_path, monkeypatch):
    home = tmp_path / "x"
    (home / ".codex").mkdir(parents=True)
    (tmp_path / "engine-runtime.env").write_text(
        f"ENGINE_CODEX_DISABLED_HOMES={json.dumps([str(home)])}\n", encoding="utf-8"
    )
    monkeypatch.delenv("ENGINE_RUNTIME_CONFIG_PATH", raising=False)
    disabled = account_pool.disabled_homes("codex", data_dir=str(tmp_path))
    assert str(home / ".codex") in disabled and str(home) in disabled
    assert account_pool.disabled_homes("openrouter", data_dir=str(tmp_path)) == set()


# --- usage exhaustion, cooldown and re-probe --------------------------------------------------


def test_usage_limit_moves_jobs_to_the_other_login_and_reprobes_after_cooldown(logins, entitlements, clock):
    entitlements[logins.homes["b"]] = {MODEL: ["standard", "daybreak_blue"]}
    first = logins.prepare(1)
    exhausted = logins.name_of(first.provider_account_home)
    other = "b" if exhausted == "a" else "a"
    with pytest.raises(HarnessError) as error:
        _run(logins, first, _fails("account_quota_limited", "You've hit your usage limit."))
    assert error.value.code == "account_quota_limited"
    assert error.value.reroute is True, "another eligible login can take the job now"

    assert {logins.login_of(logins.prepare(index)) for index in range(2, 8)} == {other}

    clock.now += account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS - 1
    assert logins.login_of(logins.prepare(20)) == other
    clock.now += 1
    # Cooldown over: the healthy login keeps the work, the exhausted one gets no probe yet.
    assert logins.login_of(logins.prepare(21)) == other


def test_single_login_reprobe_one_job_at_a_time_then_recovers(logins, clock):
    job = logins.prepare(1)
    with pytest.raises(HarnessError):
        _run(logins, job, _fails("account_quota_limited", "usage_limit"))
    assert logins.prepare(2).provider_account_home is None

    clock.now += account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS
    probe = logins.prepare(3)
    assert probe.provider_account_home == logins.homes["a"]
    assert logins.prepare(4).provider_account_home is None, "one probe at a time"

    with pytest.raises(HarnessError):
        _run(logins, probe, _fails("account_quota_limited", "usage_limit"))
    assert logins.prepare(5).provider_account_home is None, "a failed probe starts a new cooldown"

    clock.now += account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS
    probe = logins.prepare(6)
    assert _run(logins, probe, _ok) == "ok"
    assert {logins.prepare(index).provider_account_home for index in range(7, 10)} == {logins.homes["a"]}


def test_cooldown_is_configurable(logins, clock):
    (logins.data_dir / "engine-runtime.env").write_text(
        (logins.data_dir / "engine-runtime.env").read_text() + "ENGINE_ACCOUNT_EXHAUSTED_COOLDOWN_SECONDS=120\n"
    )
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _fails("account_quota_limited", "usage_limit"))
    clock.now += 119
    assert logins.prepare(2).provider_account_home is None
    clock.now += 1
    assert logins.prepare(3).provider_account_home == logins.homes["a"]


def test_an_abandoned_probe_frees_its_slot(logins, clock):
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _fails("account_quota_limited", "usage_limit"))
    clock.now += account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS
    probe = logins.prepare(2)
    workspace.cleanup_workspace(probe)  # e.g. the scan was stopped before the call
    assert logins.prepare(3).provider_account_home == logins.homes["a"]


# --- classification ---------------------------------------------------------------------------


def test_classifier_separates_explicit_model_denial_from_bare_403():
    explicit = harnesses._classified_harness_error(
        '{"error":"The account does not have access to model gpt-6-sol","status":403}', harness="codex"
    )
    bare = harnesses._classified_harness_error('{"type":"error","status":403}', harness="codex")
    usage = harnesses._classified_harness_error("You've hit your usage limit. Try again later.", harness="codex")
    safety = harnesses._classified_harness_error(
        "This request was flagged for possible cybersecurity risk", harness="codex"
    )
    assert (explicit.code, explicit.access_denial_explicit) == ("model_access_denied", True)
    assert (bare.code, bare.access_denial_explicit) == ("model_access_denied", False)
    assert usage.code == "account_quota_limited"
    assert safety.code == "cyber_safety_blocked"
    assert "account_unavailable" in harnesses.RETRYABLE_RATE_LIMIT_FAILURES
    assert "account_unavailable" in harnesses.PRECONDITION_PENDING_FAILURES
    assert harnesses.ACCOUNT_ACCESS_FAILURES <= harnesses.NON_RETRYABLE_HARNESS_FAILURES, "never retried inline"


def test_model_access_denied_after_success_is_account_exhaustion(logins):
    assert _run(logins, logins.prepare(1), _ok) == "ok"
    with pytest.raises(HarnessError) as error:
        _run(
            logins,
            logins.prepare(2),
            _fails("model_access_denied", "The account does not have access to model gpt-6-sol (403)"),
        )
    assert error.value.code == "account_quota_limited"
    assert error.value.original_code == "model_access_denied"
    assert "served the same model and access program earlier" in error.value.public_message
    snapshot = POOL.snapshot({"codex": list(logins.homes.values())}, data_dir=str(logins.data_dir))
    account = next(item for item in snapshot["accounts"] if item["path"] == logins.homes["a"])
    assert account["state"] == "exhausted"
    assert account["exhaustedReason"] == "model_access_denied_after_success"
    assert account["lastErrorClass"] == "model_access_denied"


def test_bare_403_is_account_exhaustion(logins):
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(1), _fails("model_access_denied", '{"type":"error","status":403}'))
    assert error.value.code == "account_quota_limited"
    assert logins.prepare(2, STANDARD).provider_account_home == logins.homes["b"], "the whole account cools down"


def test_explicit_model_denial_only_blocks_that_model_and_program(logins, entitlements, clock):
    entitlements[logins.homes["b"]] = {MODEL: ["standard", "daybreak_blue"]}
    job = logins.prepare(1)
    denied = job.provider_account_home
    with pytest.raises(HarnessError) as error:
        _run(logins, job, _fails("model_access_denied", "Your account does not have access to model gpt-6-sol"))
    assert error.value.code == "account_unavailable"
    assert error.value.reroute is True
    assert {logins.prepare(index).provider_account_home for index in range(2, 6)} != {denied}
    assert denied in {logins.prepare(10 + index, STANDARD).provider_account_home for index in range(4)}

    clock.now += account_pool.DEFAULT_DENIED_RECHECK_SECONDS
    assert denied in {logins.prepare(20 + index).provider_account_home for index in range(4)}


def test_provider_access_program_refusal_blocks_the_login_for_that_program(logins, entitlements):
    """The catalog said login a had the program but the provider refused it: never retried there for a while."""

    with pytest.raises(HarnessError) as error:
        _run(
            logins,
            logins.prepare(1),
            _fails("access_program_unavailable", "daybreak_blue is not available for this account"),
        )
    assert error.value.code == "account_unavailable"
    assert error.value.reroute is False
    assert logins.prepare(2).provider_account_home is None
    assert logins.prepare(3, STANDARD).provider_account_home is not None


def test_out_of_credits_is_account_exhaustion(logins):
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(1), _fails("quota_exceeded", "insufficient_quota"))
    assert error.value.code == "account_quota_limited"


def test_repeated_provider_rejections_from_different_jobs_cool_the_login_down(logins):
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(1), _fails("provider_rejected"))
    assert error.value.code == "provider_rejected"
    job = logins.prepare(2)
    for _ in range(2):
        with pytest.raises(HarnessError) as error:
            _run(logins, job, _fails("provider_rejected"))
    assert error.value.code == "account_quota_limited"
    assert error.value.original_code == "provider_rejected"


def test_provider_rejections_reset_on_success(logins):
    for index in range(1, 3):
        with pytest.raises(HarnessError):
            _run(logins, logins.prepare(index), _fails("provider_rejected"))
    assert _run(logins, logins.prepare(3), _ok) == "ok"
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(4), _fails("provider_rejected"))
    assert error.value.code == "provider_rejected"


def test_cyber_safety_block_is_never_reclassified_or_charged_to_the_account(logins):
    for index in range(1, 6):
        with pytest.raises(HarnessError) as error:
            _run(
                logins,
                logins.prepare(index),
                _fails("cyber_safety_blocked", "This request was flagged for possible cybersecurity risk"),
            )
        assert error.value.code == "cyber_safety_blocked"
        assert error.value.retryable is False or harnesses.harness_failure_retry_count(error.value, 2, 0) == 0
        assert not hasattr(error.value, "reroute")
    assert logins.prepare(10).provider_account_home == logins.homes["a"], "the account stays available"


def test_preflight_refusal_is_not_charged_to_the_account(logins):
    def preflight(job):
        error = HarnessError("not listed", code="access_program_unavailable")
        error.preflight = True
        raise error

    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(1), preflight)
    assert error.value.code == "access_program_unavailable"
    assert logins.prepare(2).provider_account_home == logins.homes["a"]


def test_codex_preflight_marks_its_refusals():
    harness = harnesses.CodexHarness(
        60, model_provider="codex", cyber_access_program="daybreak_blue", allowed_access_programs=["standard"]
    )
    with pytest.raises(HarnessError) as error:
        harness.run(prompt="p", schema={}, repo_dir="/repo", model=MODEL)
    assert error.value.code == "access_program_unavailable"
    assert error.value.preflight is True


# --- non-native providers -------------------------------------------------------------------


def test_api_key_provider_denials_wait_instead_of_failing(clock):
    binding = AccountBinding(provider="openrouter", home=None, requirement=STANDARD)
    error = POOL.observe_failure(binding, HarnessError("denied", code="model_access_denied"))
    assert error.code == "account_unavailable"
    assert error.reroute is False
    assert POOL.observe_failure(binding, HarnessError("x", code="timeout")).code == "timeout"


# --- maximum wait -----------------------------------------------------------------------------


def test_wait_beyond_the_maximum_asks_for_a_decision(logins, clock):
    logins.disable("a", "b")
    job = logins.prepare(1)
    with pytest.raises(HarnessError) as error:
        _run(logins, job, _never)
    assert error.value.wait_exceeded is False
    # Waiting work is retried at most every 10 minutes, which renews the wait.
    for step in range(account_pool.DEFAULT_WAIT_MAX_SECONDS // 600 - 1):
        clock.now += 600
        with pytest.raises(HarnessError) as error:
            _run(logins, logins.prepare(10 + step), _never)
        assert error.value.wait_exceeded is False
    clock.now += 600
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(3), _never)
    assert error.value.wait_exceeded is True
    assert error.value.wait_message == "Waiting for an account with daybreak_blue for gpt-6-sol and available usage."
    account_pool.reset_account_wait("codex", BLUE)
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(4), _never)
    assert error.value.wait_exceeded is False, "a resumed run gets a fresh maximum wait"


def test_failed_probes_do_not_restart_the_maximum_wait(logins, clock):
    # Only login a holds the program; it stays out of usage. Each cooldown ends in a probe that
    # fails again: the work must still be paused once it has waited longer than the maximum.
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _fails("account_quota_limited", "usage_limit"))
    exceeded = False
    for step in range(account_pool.DEFAULT_WAIT_MAX_SECONDS // account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS + 1):
        clock.now += account_pool.DEFAULT_EXHAUSTED_COOLDOWN_SECONDS
        probe = logins.prepare(10 + step)
        assert probe.provider_account_home == logins.homes["a"], "one probe after each cooldown"
        with pytest.raises(HarnessError) as error:
            _run(logins, probe, _fails("account_quota_limited", "usage_limit"))
        if error.value.wait_exceeded:
            exceeded = True
            break
    assert exceeded, "a login that never recovers pauses the work after ENGINE_ACCOUNT_WAIT_MAX_SECONDS"
    assert clock.now - 1_000_000.0 >= account_pool.DEFAULT_WAIT_MAX_SECONDS


def test_a_successful_probe_ends_the_wait(logins, clock):
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _fails("account_quota_limited", "usage_limit"))
    clock.now += account_pool.DEFAULT_WAIT_MAX_SECONDS - 60
    assert _run(logins, logins.prepare(2), _ok) == "ok"
    clock.now += 120
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(3), _fails("account_quota_limited", "usage_limit"))
    assert error.value.wait_exceeded is False, "the wait starts again after usage returned"


def test_wait_maximum_zero_waits_indefinitely(logins, clock):
    (logins.data_dir / "engine-runtime.env").write_text(
        (logins.data_dir / "engine-runtime.env").read_text() + "ENGINE_ACCOUNT_WAIT_MAX_SECONDS=0\n"
    )
    logins.disable("a", "b")
    for step in range(5):
        clock.now += account_pool.WAIT_FORGET_SECONDS - 1
        with pytest.raises(HarnessError) as error:
            _run(logins, logins.prepare(step + 1), _never)
        assert error.value.wait_exceeded is False


def test_an_abandoned_wait_is_forgotten(logins, clock):
    logins.disable("a", "b")
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _never)
    clock.now += account_pool.DEFAULT_WAIT_MAX_SECONDS
    with pytest.raises(HarnessError) as error:
        _run(logins, logins.prepare(2), _never)
    assert error.value.wait_exceeded is False, "nothing renewed the wait for longer than WAIT_FORGET_SECONDS"


# --- status ----------------------------------------------------------------------------------


def test_status_file_and_operations_view_hold_no_credentials(logins, clock):
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(1), _fails("account_quota_limited", "usage_limit"))
    logins.disable("b")
    with pytest.raises(HarnessError):
        _run(logins, logins.prepare(2), _never)
    account_pool.write_account_status(str(logins.data_dir))
    text = (logins.data_dir / account_pool.STATUS_FILENAME).read_text(encoding="utf-8")
    payload = json.loads(text)
    assert "login" not in text and "auth.json" not in text
    states = {logins.name_of(item["path"]): item for item in payload["accounts"] if item["provider"] == "codex"}
    assert states["a"]["state"] == "exhausted" and states["a"]["exhaustedUntil"]
    assert states["a"]["entitledPrograms"] == ["daybreak_blue", "standard"]
    assert states["a"]["lastErrorClass"] == "account_quota_limited"
    assert states["b"]["enabled"] is False and states["b"]["state"] == "disabled"

    availability = account_pool.account_availability(str(logins.data_dir))
    assert "path" not in json.dumps(availability) and logins.homes["a"] not in json.dumps(availability)
    assert availability["by_provider"]["codex"] == {"configured": 2, "enabled": 1, "disabled": 1, "exhausted": 1}
    assert availability["waiting"] == [
        {"provider": "codex", "model": MODEL, "program": "daybreak_blue", "waiting_seconds": 0}
    ]

    reason = operations_metrics.bottleneck({"provider_accounts": {"availability": availability}})
    assert reason["code"] == "no_eligible_account"
    assert reason["summary"] == "Out of usage: waiting for an account with daybreak_blue and available usage"
    assert reason["limit"]["name"] == "ENGINE_ACCOUNT_WAIT_MAX_SECONDS"
    assert "1 of 2 codex account(s) are out of usage and 1 disabled" in reason["detail"]
