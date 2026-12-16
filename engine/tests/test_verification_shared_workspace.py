"""Verification runs with one shared read-only source tree per run (no database).

With ``ENGINE_VERIFICATION_SHARED_WORKSPACE`` on, a verification run prepares one
source tree and each job's runner mounts it read-only instead of copying the
repository per job. These tests check that:

* the tree is prepared once per run, again after it was removed (restart, resume),
  and removed with the run's evidence workspace;
* a job's workspace preparation copies nothing and still makes a private home;
* the runner mounts the shared tree read-only (and nothing else changes for scans
  and primary assessment jobs, whose workspace stays a writable private copy);
* the job sees the same files, manifest and prompt context as with its own copy.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_local_repositories import configure_isolated_homes, local_scan

from open_kritt_engine import harnesses, tree_ops
from open_kritt_engine import workspace as workspace_module
from open_kritt_engine.assessments.catalog import load_catalog
from open_kritt_engine.assessments.processor import AssessmentProcessor
from open_kritt_engine.assessments.verification_runner import (
    SHARED_WORKSPACE_SETTING,
    VERIFICATION_EVIDENCE_WORKSPACE_OFFSET,
    VERIFICATION_JOB_WORKSPACE_OFFSET,
    VERIFICATION_SOURCE_WORKSPACE_OFFSET,
    VerificationProcessor,
    _VerificationModelRunner,
    shared_workspace_enabled,
    source_workspace_ids,
)
from open_kritt_engine.harnesses import READONLY_WORKSPACE_ENV, ClaudeHarness
from open_kritt_engine.schema import output_schema
from open_kritt_engine.workspace import (
    SharedWorkspaceTree,
    cleanup_workspace,
    prepare_dependency_workspace,
    prepare_shared_tree_job_workspace,
    shared_workspace_tree,
    workspace_prompt_context,
)

CATALOG = load_catalog()
REAL_SCAN_DOCKER_COMMAND = harnesses._scan_docker_command


@pytest.fixture(autouse=True)
def copy_mode(monkeypatch, tmp_path):
    monkeypatch.delenv(SHARED_WORKSPACE_SETTING, raising=False)
    monkeypatch.setenv("ENGINE_POST_PROCESS_WORKSPACE_MODE", "copy")
    # An empty runtime config file: the settings come from the environment.
    runtime_file = tmp_path / "runtime" / "engine-runtime.env"
    runtime_file.parent.mkdir()
    runtime_file.write_text("")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(runtime_file))


def recording_prepare(source: Path):
    """``prepare_dependency_workspace`` double: a physical copy of ``source`` per call."""

    calls: list[dict] = []

    def prepare(**kwargs):
        calls.append(kwargs)
        root = Path(kwargs["data_dir"]) / "jobs" / f"metadata-{kwargs['metadata_id']}"
        (root / "home").mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, root / "workspace", dirs_exist_ok=True)
        return SimpleNamespace(
            workspace=SimpleNamespace(root_dir=str(root), env={"HOME": str(root / "home")}),
            repo_dir=str(root / "workspace"),
            checked_out_commit="abc123",
            manifest={"primary": {"path": "/workspace"}, "dependencies": []},
            layout="Current working directory / primary repository root: /workspace",
            manifest_json='{"primary": {"path": "/workspace"}}',
            source_repo_dir=None,
            runner_image=None,
        )

    prepare.calls = calls
    return prepare


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "source"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('app')\n")
    return root


def make_processor(tmp_path, prepare, **kwargs):
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    return VerificationProcessor(
        store=None, assessment_store=None, config=config, catalog=CATALOG, prepare_workspace=prepare, **kwargs
    )


RUN = {"id": 7}
SCANS = [{"id": 43, "repo_full": "example/app", "commit_sha": "abc123"}]


def source_root(tmp_path, run_id=7) -> Path:
    return tmp_path / "data" / "jobs" / f"metadata-{VERIFICATION_SOURCE_WORKSPACE_OFFSET + run_id}"


# -- setting --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "enabled"), [(None, False), ("false", False), ("true", True), ("1", True)])
def test_the_setting_is_off_by_default(monkeypatch, value, enabled):
    if value is not None:
        monkeypatch.setenv(SHARED_WORKSPACE_SETTING, value)
    assert shared_workspace_enabled(None) is enabled


def test_the_runtime_config_file_switches_it_on(monkeypatch, tmp_path):
    path = tmp_path / "engine-runtime.env"
    path.write_text(f"{SHARED_WORKSPACE_SETTING}=true\n")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(path))
    assert shared_workspace_enabled(str(tmp_path)) is True


# -- the per-run tree -----------------------------------------------------------------------------


def test_off_by_default_no_tree_is_prepared(tmp_path, source):
    prepare = recording_prepare(source)
    verifier = make_processor(tmp_path, prepare)
    assert verifier.shared_workspace(RUN, SCANS) is None
    assert prepare.calls == []


def test_image_mode_keeps_its_own_snapshots(monkeypatch, tmp_path, source):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")
    monkeypatch.setenv("ENGINE_POST_PROCESS_WORKSPACE_MODE", "image")
    prepare = recording_prepare(source)
    verifier = make_processor(tmp_path, prepare)
    assert verifier.shared_workspace(RUN, SCANS) is None
    assert prepare.calls == []


def test_the_tree_is_prepared_once_per_run(monkeypatch, tmp_path, source):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")
    prepare = recording_prepare(source)
    verifier = make_processor(tmp_path, prepare)

    first = verifier.shared_workspace(RUN, SCANS)
    second = verifier.shared_workspace(RUN, SCANS)
    other = verifier.shared_workspace({"id": 8}, SCANS)

    assert first is second
    assert first.metadata_id == VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7
    assert Path(first.repo_dir) == source_root(tmp_path) / "workspace"
    assert (Path(first.repo_dir) / "src" / "app.py").read_text() == "print('app')\n"
    assert other.metadata_id == VERIFICATION_SOURCE_WORKSPACE_OFFSET + 8
    assert [call["metadata_id"] for call in prepare.calls] == [
        VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7,
        VERIFICATION_SOURCE_WORKSPACE_OFFSET + 8,
    ]
    # Prepared like the evidence workspace: no credentials, never an image.
    assert {call["harness_name"] for call in prepare.calls} == {"none"}
    assert {call["model_provider"] for call in prepare.calls} == {None}
    assert {call["use_snapshot_image"] for call in prepare.calls} == {False}
    assert prepare.calls[0]["scan"]["id"] == 43


def test_release_removes_the_tree_and_a_resume_prepares_it_again(monkeypatch, tmp_path, source):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")
    prepare = recording_prepare(source)
    verifier = make_processor(tmp_path, prepare)
    verifier.shared_workspace(RUN, SCANS)
    evidence = tmp_path / "data" / "jobs" / f"metadata-{VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + 7}"
    evidence.mkdir(parents=True)

    verifier._release_evidence(7)

    assert not source_root(tmp_path).exists()
    assert not evidence.exists()
    resumed = verifier.shared_workspace(RUN, SCANS)
    assert Path(resumed.repo_dir).is_dir()
    assert len(prepare.calls) == 2


def test_a_tree_removed_behind_the_engine_is_prepared_again(monkeypatch, tmp_path, source):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")
    prepare = recording_prepare(source)
    verifier = make_processor(tmp_path, prepare)
    verifier.shared_workspace(RUN, SCANS)
    shutil.rmtree(source_root(tmp_path))  # for example the orphan cleanup after a restart

    tree = verifier.shared_workspace(RUN, SCANS)

    assert Path(tree.repo_dir).is_dir() and len(prepare.calls) == 2


def test_a_new_engine_process_rebuilds_a_leftover_tree(monkeypatch, tmp_path, source):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")
    leftover = source_root(tmp_path) / "workspace"
    leftover.mkdir(parents=True)
    (leftover / "partial.txt").write_text("left by a crashed engine")
    prepare = recording_prepare(source)

    tree = make_processor(tmp_path, prepare).shared_workspace(RUN, SCANS)

    assert not (Path(tree.repo_dir) / "partial.txt").exists()
    assert (Path(tree.repo_dir) / "src" / "app.py").is_file()


def test_a_tree_that_cannot_be_prepared_falls_back_to_per_job_copies(monkeypatch, tmp_path, source, caplog):
    monkeypatch.setenv(SHARED_WORKSPACE_SETTING, "true")

    def broken(**kwargs):
        root = Path(kwargs["data_dir"]) / "jobs" / f"metadata-{kwargs['metadata_id']}"
        (root / "workspace").mkdir(parents=True)
        raise OSError("disk full")

    verifier = make_processor(tmp_path, broken)
    with caplog.at_level(logging.WARNING):
        assert verifier.shared_workspace(RUN, SCANS) is None
    assert not source_root(tmp_path).exists()
    assert "jobs copy the repository" in caplog.text


def test_cleanup_retention_keeps_the_tree_of_runs_whose_evidence_is_kept():
    kept = {VERIFICATION_JOB_WORKSPACE_OFFSET + 4, VERIFICATION_EVIDENCE_WORKSPACE_OFFSET + 2}
    assert source_workspace_ids(kept) == {VERIFICATION_SOURCE_WORKSPACE_OFFSET + 2}


# -- per-job preparation ------------------------------------------------------------------------


def shared_tree(tmp_path, source) -> SharedWorkspaceTree:
    repo_dir = tmp_path / "data" / "jobs" / f"metadata-{VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7}" / "workspace"
    shutil.copytree(source, repo_dir)
    return SharedWorkspaceTree(
        metadata_id=VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7,
        repo_dir=str(repo_dir),
        checked_out_commit="abc123",
        manifest={"primary": {"path": "/workspace"}, "dependencies": []},
        layout="Current working directory / primary repository root: /workspace",
        manifest_json='{"primary": {"path": "/workspace"}}',
    )


def forbid_copies(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a verification job must not copy the repository")

    monkeypatch.setattr(workspace_module, "_prepare_dependency_workspace_tree", forbidden)
    monkeypatch.setattr(workspace_module, "_copy_remote_checkout", forbidden)
    monkeypatch.setattr(workspace_module, "copy_checkout", forbidden)
    monkeypatch.setattr(workspace_module, "copy_local_snapshot", forbidden)
    monkeypatch.setattr(workspace_module, "_copy_cache_tree", forbidden)
    monkeypatch.setattr(workspace_module.shutil, "copytree", forbidden)
    monkeypatch.setattr(tree_ops, "copy_tree_contents", forbidden)


@pytest.mark.parametrize(("harness_name", "provider"), [("claude-code", "openrouter"), ("codex", "openrouter")])
def test_a_job_gets_a_private_home_and_copies_nothing(monkeypatch, tmp_path, source, caplog, harness_name, provider):
    configure_isolated_homes(monkeypatch, tmp_path)
    tree = shared_tree(tmp_path, source)
    forbid_copies(monkeypatch)
    job_id = VERIFICATION_JOB_WORKSPACE_OFFSET + 11

    with caplog.at_level(logging.INFO, logger="open_kritt_engine.workspace"):
        prepared = prepare_shared_tree_job_workspace(
            data_dir=str(tmp_path / "data"),
            metadata_id=job_id,
            shared_tree=tree,
            scan_id=43,
            agent_skills=[],
            harness_name=harness_name,
            model_provider=provider,
        )

    job_root = tmp_path / "data" / "jobs" / f"metadata-{job_id}"
    assert prepared.workspace.root_dir == str(job_root)
    assert prepared.workspace.env["HOME"] == str(job_root / "home")
    assert (job_root / "home").is_dir()
    assert not (job_root / "workspace").exists()
    assert prepared.repo_dir == tree.repo_dir
    assert prepared.workspace.env[READONLY_WORKSPACE_ENV] == "1"
    assert prepared.runner_image is None
    assert (prepared.manifest, prepared.layout, prepared.manifest_json) == (
        tree.manifest,
        tree.layout,
        tree.manifest_json,
    )
    timings = prepared.setup_timings_ms
    assert timings["workspace_copy_ms"] == 0 and timings["checkout_cache_ms"] == 0
    assert timings["shared_readonly_workspace"] == 1
    assert timings["shared_workspace_metadata"] == tree.metadata_id
    assert f"prepared job workspace for metadata {job_id} scan 43 in" in caplog.text
    assert "'workspace_copy_ms': 0" in caplog.text and "'shared_readonly_workspace': 1" in caplog.text

    # Cleaning the job up removes the job's own directory only.
    cleanup_workspace(prepared.workspace)
    assert not job_root.exists()
    assert (Path(tree.repo_dir) / "src" / "app.py").is_file()


def test_a_job_fails_closed_when_the_tree_is_gone(monkeypatch, tmp_path, source):
    configure_isolated_homes(monkeypatch, tmp_path)
    tree = shared_tree(tmp_path, source)
    shutil.rmtree(tree.repo_dir)
    with pytest.raises(workspace_module.RepoError):
        prepare_shared_tree_job_workspace(
            data_dir=str(tmp_path / "data"), metadata_id=VERIFICATION_JOB_WORKSPACE_OFFSET + 1, shared_tree=tree
        )


def test_an_image_workspace_is_never_shared(tmp_path):
    prepared = SimpleNamespace(repo_dir=str(tmp_path), runner_image="snapshot:1")
    with pytest.raises(workspace_module.RepoError):
        shared_workspace_tree(prepared, 1)


def test_the_job_sees_the_same_files_and_paths_as_with_its_own_copy(monkeypatch, tmp_path):
    local_root = tmp_path / "local-repos"
    (local_root / "primary" / "pkg").mkdir(parents=True)
    (local_root / "dependency").mkdir()
    (local_root / "primary" / "pkg" / "app.py").write_text("APP = 1\n")
    (local_root / "dependency" / "dep.py").write_text("DEP = 1\n")
    monkeypatch.setenv("LOCAL_REPOS_PATH", str(local_root))
    configure_isolated_homes(monkeypatch, tmp_path)
    scan = local_scan(43, dependencies=[{"kind": "local", "repo_full": "dependency", "commit_sha": "HEAD"}])
    arguments = {"data_dir": str(tmp_path / "data"), "checkout_cache_dir": str(tmp_path / "cache"), "scan": scan}

    own_copy = prepare_dependency_workspace(
        metadata_id=VERIFICATION_JOB_WORKSPACE_OFFSET + 1, harness_name="none", **arguments
    )
    source_id = VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7
    tree = shared_workspace_tree(
        prepare_dependency_workspace(metadata_id=source_id, harness_name="none", **arguments), source_id
    )
    shared = prepare_shared_tree_job_workspace(
        data_dir=str(tmp_path / "data"), metadata_id=VERIFICATION_JOB_WORKSPACE_OFFSET + 2, shared_tree=tree
    )

    def files(root):
        return {
            str(path.relative_to(root)): path.read_bytes() for path in sorted(Path(root).rglob("*")) if path.is_file()
        }

    assert files(shared.repo_dir) == files(own_copy.repo_dir)
    assert "WORKSPACE.json" in files(shared.repo_dir)
    assert shared.manifest == own_copy.manifest
    assert workspace_prompt_context(shared.layout, shared.manifest_json) == workspace_prompt_context(
        own_copy.layout, own_copy.manifest_json
    )
    assert shared.manifest["primary"]["path"] == "/workspace"


# -- the model-job hook -------------------------------------------------------------------------


def hook_arguments(tmp_path, *, image=False):
    return {
        "data_dir": str(tmp_path / "data"),
        "checkout_cache_dir": None,
        "metadata_id": VERIFICATION_JOB_WORKSPACE_OFFSET + 5,
        "scan": {"id": 43},
        "github_token": None,
        "agent_skills": [],
        "harness_name": "claude-code",
        "model_provider": "claude",
        "use_snapshot_image": image,
        "account_requirement": "requirement",
    }


def make_runner(tmp_path, prepare, prepare_shared):
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    return _VerificationModelRunner(
        store=None,
        config=config,
        catalog=CATALOG,
        prepare_workspace=prepare,
        prepare_shared_workspace=prepare_shared,
    )


def test_a_verification_job_with_a_tree_uses_it_instead_of_a_copy(tmp_path, source):
    copies, shared_calls = [], []
    tree = shared_tree(tmp_path, source)
    runner = make_runner(tmp_path, lambda **kw: copies.append(kw), lambda **kw: shared_calls.append(kw) or "shared")

    assert runner._prepare_model_job_workspace({"id": 5, "shared_workspace": tree}, **hook_arguments(tmp_path)) == (
        "shared"
    )
    assert copies == []
    call = shared_calls[0]
    assert call["shared_tree"] is tree
    assert call["metadata_id"] == VERIFICATION_JOB_WORKSPACE_OFFSET + 5
    assert (call["harness_name"], call["model_provider"], call["account_requirement"]) == (
        "claude-code",
        "claude",
        "requirement",
    )
    assert call["scan_id"] == 43


@pytest.mark.parametrize("case", ["no_tree", "image_mode", "tree_gone"])
def test_a_verification_job_falls_back_to_its_own_copy(tmp_path, source, case):
    copies, shared_calls = [], []
    tree = shared_tree(tmp_path, source)
    if case == "tree_gone":
        shutil.rmtree(tree.repo_dir)
    runner = make_runner(tmp_path, lambda **kw: copies.append(kw) or "copy", lambda **kw: shared_calls.append(kw))
    job = {"id": 5} if case == "no_tree" else {"id": 5, "shared_workspace": tree}

    result = runner._prepare_model_job_workspace(job, **hook_arguments(tmp_path, image=case == "image_mode"))

    assert result == "copy" and shared_calls == []
    assert copies[0]["metadata_id"] == VERIFICATION_JOB_WORKSPACE_OFFSET + 5


def test_primary_assessment_jobs_always_get_their_own_copy(tmp_path, source):
    copies = []
    config = SimpleNamespace(data_dir=str(tmp_path / "data"), checkout_cache_dir=None, github_token=None)
    processor = AssessmentProcessor(
        store=None, config=config, catalog=CATALOG, prepare_workspace=lambda **kw: copies.append(kw) or "copy"
    )
    job = {"id": 5, "shared_workspace": shared_tree(tmp_path, source)}

    assert processor._prepare_model_job_workspace(job, **hook_arguments(tmp_path)) == "copy"
    assert len(copies) == 1


# -- the runner mount ---------------------------------------------------------------------------


@pytest.fixture
def runner_paths(monkeypatch, tmp_path):
    data_dir = tmp_path / "engine-data"
    host = tmp_path / "host-engine-data"
    shared_dir = data_dir / "jobs" / f"metadata-{VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7}" / "workspace"
    own_dir = data_dir / "jobs" / f"metadata-{VERIFICATION_JOB_WORKSPACE_OFFSET + 9}" / "workspace"
    home_dir = data_dir / "jobs" / f"metadata-{VERIFICATION_JOB_WORKSPACE_OFFSET + 9}" / "home"
    for path in (shared_dir, own_dir, home_dir):
        path.mkdir(parents=True)
    monkeypatch.setenv("ENGINE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ENGINE_DOCKER_DATA_DIR_HOST", str(host))
    monkeypatch.setenv("ENGINE_SCAN_RUNNER_IMAGE", "runner-image")
    real_which = shutil.which
    monkeypatch.setattr(
        harnesses.shutil, "which", lambda name, path=None: "docker" if name == "docker" else real_which(name)
    )
    return SimpleNamespace(data_dir=data_dir, host=host, shared_dir=shared_dir, own_dir=own_dir, home_dir=home_dir)


def mounts(command):
    return [command[index + 1] for index, value in enumerate(command) if value == "--mount"]


def test_the_shared_tree_is_mounted_read_only_and_the_home_writable(runner_paths):
    env = {"HOME": str(runner_paths.home_dir), READONLY_WORKSPACE_ENV: "1", "OPENROUTER_API_KEY": "placeholder"}

    command = harnesses._scan_docker_command(["claude", "-p"], str(runner_paths.shared_dir), env)

    shared_host = runner_paths.host / runner_paths.shared_dir.relative_to(runner_paths.data_dir)
    home_host = runner_paths.host / runner_paths.home_dir.relative_to(runner_paths.data_dir)
    assert f"type=bind,src={shared_host},dst=/workspace,readonly" in mounts(command)
    assert f"type=bind,src={home_host},dst=/home/runner" in mounts(command)
    assert len(mounts(command)) == 2
    # The marker stays on the engine side; the runner is named after the job, not the tree.
    assert not any(READONLY_WORKSPACE_ENV in part for part in command)
    name = command[command.index("--name") + 1]
    assert name.startswith(f"open-kritt-scan-metadata-{VERIFICATION_JOB_WORKSPACE_OFFSET + 9}-")
    assert command[command.index("--workdir") + 1] == "/workspace"


@pytest.mark.parametrize("marker", [None, "", "0", "false"])
def test_without_the_marker_the_workspace_stays_writable(runner_paths, marker):
    env = {"HOME": str(runner_paths.home_dir)}
    if marker is not None:
        env[READONLY_WORKSPACE_ENV] = marker

    command = harnesses._scan_docker_command(["claude", "-p"], str(runner_paths.own_dir), env)

    own_host = runner_paths.host / runner_paths.own_dir.relative_to(runner_paths.data_dir)
    assert f"type=bind,src={own_host},dst=/workspace" in mounts(command)
    assert not any("readonly" in mount for mount in mounts(command))
    name = command[command.index("--name") + 1]
    assert name.startswith(f"open-kritt-scan-metadata-{VERIFICATION_JOB_WORKSPACE_OFFSET + 9}-")


def test_an_image_runner_has_no_workspace_mount_either_way(runner_paths):
    env = {"HOME": str(runner_paths.home_dir), READONLY_WORKSPACE_ENV: "1"}
    command = harnesses._scan_docker_command(
        ["claude", "-p"], str(runner_paths.shared_dir), env, runner_image="snapshot:1"
    )
    assert [mount for mount in mounts(command) if "dst=/workspace" in mount] == []


def test_a_prepared_job_reaches_the_runner_with_a_read_only_workspace(monkeypatch, tmp_path, runner_paths):
    """End to end from the job's preparation to the ``docker run`` command of the harness."""

    configure_isolated_homes(monkeypatch, tmp_path)
    monkeypatch.setenv("OPENROUTER_API_KEY", "placeholder-key")
    monkeypatch.setattr(harnesses, "_scan_docker_command", REAL_SCAN_DOCKER_COMMAND)
    (runner_paths.shared_dir / "app.py").write_text("APP = 1\n")
    tree = SharedWorkspaceTree(
        metadata_id=VERIFICATION_SOURCE_WORKSPACE_OFFSET + 7,
        repo_dir=str(runner_paths.shared_dir),
        checked_out_commit="abc123",
        manifest={},
        layout="",
        manifest_json="{}",
    )
    prepared = prepare_shared_tree_job_workspace(
        data_dir=str(runner_paths.data_dir),
        metadata_id=VERIFICATION_JOB_WORKSPACE_OFFSET + 12,
        shared_tree=tree,
        harness_name="claude-code",
        model_provider="openrouter",
    )
    captured = {}

    def fake_run_process(cmd, prompt, cwd, timeout, env=None):
        captured["cmd"] = cmd
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(harnesses, "_run_process", fake_run_process)
    with pytest.raises(harnesses.HarnessError):  # the stub process answers nothing
        ClaudeHarness(timeout_seconds=5, model_provider="openrouter").run(
            prompt="prompt",
            schema=output_schema('{"thing":"string"}', multi_output=False),
            repo_dir=prepared.repo_dir,
            model="test-model",
            env=prepared.workspace.env,
        )

    shared_host = runner_paths.host / runner_paths.shared_dir.relative_to(runner_paths.data_dir)
    job_home = Path(prepared.workspace.env["HOME"])
    home_host = runner_paths.host / job_home.relative_to(runner_paths.data_dir)
    assert f"type=bind,src={shared_host},dst=/workspace,readonly" in mounts(captured["cmd"])
    assert f"type=bind,src={home_host},dst=/home/runner" in mounts(captured["cmd"])
    assert os.path.isdir(job_home) and job_home != runner_paths.shared_dir
