"""Shared scaffolding for the end-to-end tests of scan continuation, assessment refresh and
per-account routing on real PostgreSQL (test_e2e_*_postgres.py).

* The engine runs for real: ``Worker.run_scan_once`` and ``AssessmentProcessor.process_once``
  on several threads, the real ``Database``/``PostgresAssessmentStore``, the real account pool
  (``account_pool.POOL``) and the real job workspace (``workspace.prepare_job_workspace``: login
  selection, credential copy, account binding and the lease admission check).
* Only the repository checkout (a local directory) and the model are stubbed. The stub reads
  the ``auth.json`` copied into the job's ``CODEX_HOME`` to know which login a request was sent
  with, so every dispatch can be checked against the login's entitlement.
* Backend actions (continue scan, refresh assessment, account toggle) run the real backend code
  through ``e2e_backend_actions.mjs`` against the same database.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from open_kritt_engine import post_processing as post_processing_module
from open_kritt_engine import worker as worker_module
from open_kritt_engine import workspace as workspace_module
from open_kritt_engine.account_pool import POOL
from open_kritt_engine.harnesses import HarnessError
from open_kritt_engine.runtime_config import ensure_runtime_config_file

DATABASE_URL = os.getenv("OPENKRITT_TEST_DATABASE_URL", "")
REPO_ROOT = Path(__file__).resolve().parents[2]
ACTIONS = Path(__file__).with_name("e2e_backend_actions.mjs")
NODE = shutil.which("node")
BACKEND_READY = bool(NODE) and (REPO_ROOT / "backend" / "node_modules" / "@prisma" / "client").exists()

MODEL = "gpt-e2e"
PROGRAM = "daybreak_blue"
ACTIVE_SCAN_STATUSES = ("queued", "pending", "prewarming_cache", "running", "post_processing", "rate_limited")

requires_postgres = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")
requires_backend = pytest.mark.skipif(not BACKEND_READY, reason="node and backend/node_modules are required")


def backend(*args) -> dict:
    """Run one backend action (see e2e_backend_actions.mjs) and return its JSON answer."""

    env = {**os.environ, "DATABASE_URL": DATABASE_URL, "LOG_LEVEL": "silent", "NODE_ENV": "test"}
    completed = subprocess.run(
        [NODE, str(ACTIONS), *[str(arg) for arg in args]],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        cwd=str(REPO_ROOT / "backend"),
    )
    for line in reversed(completed.stdout.splitlines()):
        if line.startswith("E2E_RESULT "):
            return json.loads(line[len("E2E_RESULT ") :])
    raise AssertionError(f"backend action {args} gave no result: {completed.stdout}\n{completed.stderr}")


class Clock:
    """The account pool's clock, advanced by the test (cooldowns and waits without sleeping)."""

    def __init__(self):
        self.now = time.time()
        self.lock = threading.Lock()

    def __call__(self) -> float:
        with self.lock:
            return self.now

    def advance(self, seconds: float) -> None:
        with self.lock:
            self.now += seconds


class Accounts:
    """Two Codex logins: ``A`` holds the access program for MODEL, ``B`` does not."""

    def __init__(self, tmp_path: Path, monkeypatch):
        self.data_dir = str(tmp_path / "data")
        self.runtime_path = ensure_runtime_config_file(self.data_dir)
        self.homes: dict[str, str] = {}
        for login in ("A", "B"):
            home = tmp_path / "logins" / login.lower() / ".codex"
            home.mkdir(parents=True)
            (home / "auth.json").write_text(json.dumps({"login": login}))
            self.homes[login] = str(home)
        self.login_of = {home: login for login, home in self.homes.items()}
        self.entitlements = {
            self.homes["A"]: {MODEL: ["standard", PROGRAM]},
            self.homes["B"]: {MODEL: ["standard"]},
        }
        self.set_runtime(
            ENGINE_CODEX_HOME=",".join(self.homes.values()),
            ENGINE_ACCOUNT_EXHAUSTED_COOLDOWN_SECONDS="60",
            ENGINE_ACCOUNT_WAIT_MAX_SECONDS="0",
            ENGINE_RETRY_COUNT="2",
            ENGINE_CYBER_SAFETY_RETRY_COUNT="0",
            ENGINE_CODEX_ACCESS_PROGRAMS="true",
        )
        self.clock = Clock()
        POOL.reset()
        monkeypatch.setattr(POOL, "clock", self.clock)
        monkeypatch.setattr(POOL, "entitlements", lambda home, _data_dir: self.entitlements.get(home))
        monkeypatch.setattr(POOL, "programs_enabled", lambda: True)
        # No local account service in tests.
        monkeypatch.setattr(workspace_module, "_provider_account_health", lambda _provider: {})

    def set_runtime(self, **values: str) -> None:
        lines = self.runtime_path.read_text(encoding="utf-8").splitlines()
        kept = [line for line in lines if line.split("=", 1)[0].strip() not in values]
        kept.extend(f"{key}={value}" for key, value in values.items())
        self.runtime_path.write_text("\n".join(kept) + "\n", encoding="utf-8")

    def toggle(self, login: str, enabled: bool) -> dict:
        """The Accounts page switch: PATCH /api/accounts/codex/enabled (real backend code)."""

        answer = backend(
            "set-account-enabled", "codex", self.homes[login], "true" if enabled else "false", str(self.runtime_path)
        )
        assert answer["ok"], answer
        return answer["result"]

    def status_file(self) -> dict:
        POOL.write_status(self.data_dir, {"codex": list(self.homes.values()), "claude": []})
        return json.loads((Path(self.data_dir) / "account-status.json").read_text())


def real_prepare_workspace(repo_dir: str):
    """``prepare_dependency_workspace`` with the real job home and account selection, local checkout."""

    calls: list[dict] = []

    def prepare(**kwargs):
        calls.append(kwargs)
        job = workspace_module.prepare_job_workspace(
            kwargs["data_dir"],
            kwargs["metadata_id"],
            agent_skills=kwargs.get("agent_skills"),
            harness_name=kwargs.get("harness_name"),
            model_provider=kwargs.get("model_provider"),
            account_requirement=kwargs.get("account_requirement"),
        )
        return SimpleNamespace(
            workspace=job,
            repo_dir=repo_dir,
            checked_out_commit="abc123",
            manifest={},
            layout="/workspace: repository",
            manifest_json="{}",
            source_repo_dir=None,
            runner_image=None,
        )

    prepare.calls = calls
    return prepare


def patch_workspaces(monkeypatch, repo_dir: str):
    prepare = real_prepare_workspace(repo_dir)
    monkeypatch.setattr(worker_module, "prepare_dependency_workspace", prepare)
    monkeypatch.setattr(post_processing_module, "prepare_dependency_workspace", prepare)
    monkeypatch.setattr(worker_module, "image_workspace_enabled", lambda **_: False)
    monkeypatch.setattr(post_processing_module, "image_workspace_enabled", lambda **_: False)
    return prepare


class Dispatches:
    """Every model request the stub received, with the login whose credentials it carried."""

    def __init__(self, accounts: Accounts):
        self.accounts = accounts
        self.lock = threading.Lock()
        self.calls: list[dict] = []
        self.exhausted: set[str] = set()
        self.blocked: set[str] = set()
        self.blocked_sent: dict[str, int] = {}

    def login(self, env: dict) -> str:
        auth = Path(env["CODEX_HOME"]) / "auth.json"
        assert auth.exists(), "a model request was dispatched without a login"
        return json.loads(auth.read_text())["login"]

    def record(self, kind: str, key: str, env: dict) -> str:
        login = self.login(env)
        with self.lock:
            self.calls.append({"kind": kind, "key": key, "login": login})
        return login

    def check(self, login: str, key: str) -> None:
        """Provider behaviour: an exhausted login answers a bare 403; a blocked request is refused."""

        if login in self.exhausted:
            error = HarnessError("codex failed (model_access_denied).", code="model_access_denied", harness="codex")
            error.access_denial_explicit = False  # "403 Forbidden" without naming the model
            raise error
        if key in self.blocked:
            with self.lock:
                self.blocked_sent[key] = self.blocked_sent.get(key, 0) + 1
            raise HarnessError("blocked", code="cyber_safety_blocked", harness="codex")

    def logins(self) -> set[str]:
        with self.lock:
            return {call["login"] for call in self.calls}

    def count(self, kind: str | None = None) -> int:
        with self.lock:
            return sum(1 for call in self.calls if kind is None or call["kind"] == kind)

    def keys(self, kind: str) -> list[str]:
        with self.lock:
            return [call["key"] for call in self.calls if call["kind"] == kind]


def json_after(prompt: str, marker: str):
    index = prompt.index(marker) + len(marker)
    while prompt[index] in " \n":
        index += 1
    value, _end = json.JSONDecoder().raw_decode(prompt, index)
    return value


def run_threads(step, *, until, workers: int, timeout: float = 180.0, idle_sleep: float = 0.01):
    """Run ``step(worker_id)`` on ``workers`` threads until ``until()`` holds."""

    errors: list[BaseException] = []
    done = threading.Event()

    def loop(worker_id: int):
        try:
            while not done.is_set():
                if until():
                    done.set()
                    return
                if not step(worker_id):
                    time.sleep(idle_sleep)
        except BaseException as exc:  # noqa: BLE001 - reported by the test
            errors.append(exc)
            done.set()

    threads = [threading.Thread(target=loop, args=(index + 1,), daemon=True) for index in range(workers)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(max(0.1, deadline - time.monotonic()))
    done.set()
    assert not [thread for thread in threads if thread.is_alive()], "workers did not finish"
    assert not errors, errors
