"""The subprocess (cp/find/chown/rm) workspace paths must match the Python paths exactly."""

import os
import shutil
import stat
from pathlib import Path

import pytest

from open_kritt_engine import repository as repository_module
from open_kritt_engine import tree_ops
from open_kritt_engine import workspace as workspace_module
from open_kritt_engine.repository import RepoError, copy_local_snapshot

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("cp", "find", "chown", "rm")) or not os.path.isdir("/proc/self/fd"),
    reason="requires GNU coreutils/findutils and /proc",
)

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _write(path: Path, content: str, mode: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def build_source(root: Path) -> Path:
    """A cache-shaped snapshot with the awkward cases the copy has to get right."""

    _write(root / "README.md", "hello\n", 0o644)
    _write(root / "private.txt", "secret-ish\n", 0o600)
    _write(root / "bin" / "run.sh", "#!/bin/sh\n", 0o700)
    _write(root / "bin" / "group-exec", "x\n", 0o610)
    _write(root / "bin" / "other-exec", "x\n", 0o001)
    _write(root / "bin" / "setuid", "x\n", 0o4755)
    _write(root / "-leading-dash", "dash\n", 0o644)
    _write(root / "dir with space" / "ünïcødé.txt", "u\n", 0o664)
    _write(root / "weird\nname", "newline\n", 0o644)
    _write(root / "nested" / "deep" / "deeper" / "file.bin", "x" * 70_000, 0o640)
    (root / "empty-dir").mkdir()
    os.chmod(root / "empty-dir", 0o700)
    os.chmod(root / "nested", 0o750)
    # Every entry named .git is dropped, whatever its type and depth.
    _write(root / "nested" / ".git" / "config", "[remote]\nurl = https://token@example/x\n", 0o644)
    _write(root / "vendor" / "lib" / ".git", "gitdir: ../../.git/modules/lib\n", 0o644)
    (root / "vendor" / ".git").symlink_to("lib")
    # Relative links that stay inside the tree (including dangling ones).
    (root / "link-to-readme").symlink_to("README.md")
    (root / "bin" / "link-to-dir").symlink_to("../nested/deep")
    (root / "dangling").symlink_to("does-not-exist")
    (root / "nested" / "deep" / "up-and-in").symlink_to("../../README.md")
    return root


def tree_snapshot(root: Path) -> dict[str, tuple]:
    entries = {}
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in [*dirs, *files]:
            path = Path(current) / name
            info = path.lstat()
            relative = str(path.relative_to(root))
            if stat.S_ISLNK(info.st_mode):
                entries[relative] = ("link", os.readlink(path), info.st_uid, info.st_gid)
            elif stat.S_ISDIR(info.st_mode):
                entries[relative] = ("dir", stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
            else:
                entries[relative] = (
                    "file",
                    stat.S_IMODE(info.st_mode),
                    path.read_bytes(),
                    info.st_uid,
                    info.st_gid,
                    info.st_nlink,
                )
    root_info = root.lstat()
    entries["."] = ("dir", stat.S_IMODE(root_info.st_mode), root_info.st_uid, root_info.st_gid)
    return entries


def copy_with(impl: str, monkeypatch, source: Path, destination: Path):
    monkeypatch.setenv(tree_ops.WORKSPACE_COPY_IMPL_ENV, impl)
    return copy_local_snapshot(str(source), str(destination))


def forbid_python_copy(monkeypatch):
    def fail(*_args, **_kwargs):
        raise AssertionError("the Python per-file copy must not run on the subprocess path")

    monkeypatch.setattr(repository_module, "_copy_local_tree_from_fd", fail)


def test_subprocess_copy_matches_python_copy(tmp_path, monkeypatch):
    source = build_source(tmp_path / "cache" / "tree")
    expected_dir = tmp_path / "python" / "workspace"
    actual_dir = tmp_path / "subprocess" / "workspace"

    copy_with("python", monkeypatch, source, expected_dir)
    forbid_python_copy(monkeypatch)
    result = copy_with("subprocess", monkeypatch, source, actual_dir)

    assert result == (str(actual_dir), repository_module.LOCAL_SNAPSHOT_REVISION)
    expected = tree_snapshot(expected_dir)
    actual = tree_snapshot(actual_dir)
    assert actual == expected
    assert not any(Path(path).name == ".git" for path in actual)
    assert actual["bin/setuid"][1] == 0o755
    assert actual["bin/other-exec"][1] == 0o755
    assert actual["private.txt"][1] == 0o644
    assert actual["empty-dir"][1] == 0o755
    assert actual["bin/link-to-dir"][:2] == ("link", "../nested/deep")
    # A real copy: no inode is shared with the cache.
    assert (actual_dir / "README.md").stat().st_ino != (source / "README.md").stat().st_ino
    assert sorted(path.name for path in actual_dir.parent.iterdir()) == ["workspace"]


def test_subprocess_copy_replaces_existing_destination(tmp_path, monkeypatch):
    source = build_source(tmp_path / "cache" / "tree")
    destination = tmp_path / "job" / "workspace"
    _write(destination / "stale.txt", "old\n", 0o644)
    forbid_python_copy(monkeypatch)

    copy_with("subprocess", monkeypatch, source, destination)

    assert not (destination / "stale.txt").exists()
    assert (destination / "README.md").read_text(encoding="utf-8") == "hello\n"


@pytest.mark.parametrize(
    ("make_bad_entry", "message"),
    [
        (lambda root: (root / "abs-link").symlink_to("/etc/passwd"), "absolute symbolic link"),
        (lambda root: (root / "nested" / "escape").symlink_to("../../../outside"), "symbolic link outside its root"),
        (lambda root: os.mkfifo(root / "nested" / "pipe"), "unsupported special file"),
    ],
)
def test_subprocess_copy_rejects_what_the_python_copy_rejects(tmp_path, monkeypatch, make_bad_entry, message):
    source = build_source(tmp_path / "cache" / "tree")
    make_bad_entry(source)

    python_destination = tmp_path / "python" / "workspace"
    with pytest.raises(RepoError, match=message):
        copy_with("python", monkeypatch, source, python_destination)

    destination = tmp_path / "subprocess" / "workspace"
    forbid_python_copy(monkeypatch)
    with pytest.raises(RepoError, match=message):
        copy_with("subprocess", monkeypatch, source, destination)
    # Nothing is published and the staging directory is cleaned up.
    assert list(destination.parent.iterdir()) == []


def test_subprocess_copy_falls_back_to_python_when_cp_is_missing(tmp_path, monkeypatch):
    source = build_source(tmp_path / "cache" / "tree")
    real_which = shutil.which
    monkeypatch.setattr(tree_ops.shutil, "which", lambda name: None if name == "cp" else real_which(name))
    destination = tmp_path / "job" / "workspace"

    copy_with("subprocess", monkeypatch, source, destination)

    copy_with("python", monkeypatch, source, tmp_path / "python" / "workspace")
    assert tree_snapshot(destination) == tree_snapshot(tmp_path / "python" / "workspace")
    assert sorted(path.name for path in destination.parent.iterdir()) == ["workspace"]


def test_subprocess_copy_failure_cleans_staging_and_falls_back(tmp_path, monkeypatch):
    source = build_source(tmp_path / "cache" / "tree")
    destination = tmp_path / "job" / "workspace"
    real_copy = tree_ops.copy_tree_contents
    staged = []

    def partial_copy(source_fd, staging):
        real_copy(source_fd, staging)
        staged.append(staging)
        raise tree_ops.TreeOpUnavailable("cp failed: disk full")

    monkeypatch.setattr(tree_ops, "copy_tree_contents", partial_copy)
    copy_with("subprocess", monkeypatch, source, destination)

    assert staged and not staged[0].exists()
    assert sorted(path.name for path in destination.parent.iterdir()) == ["workspace"]
    copy_with("python", monkeypatch, source, tmp_path / "python" / "workspace")
    assert tree_snapshot(destination) == tree_snapshot(tmp_path / "python" / "workspace")


def test_python_impl_setting_disables_subprocess_tools(tmp_path, monkeypatch):
    source = build_source(tmp_path / "cache" / "tree")

    def no_tools(*_args, **_kwargs):
        raise AssertionError("ENGINE_WORKSPACE_COPY_IMPL=python must not start subprocess tree tools")

    monkeypatch.setattr(tree_ops, "_run", no_tools)
    copy_with("python", monkeypatch, source, tmp_path / "job" / "workspace")
    workspace_module._secure_job_tree(tmp_path / "job", os.getuid(), os.getgid())
    workspace_module.cleanup_job_workspace(str(tmp_path / "data"), 1)
    assert (tmp_path / "job" / "workspace" / "README.md").is_file()


def _secure_with(impl: str, monkeypatch, root: Path, uid: int, gid: int):
    monkeypatch.setenv(tree_ops.WORKSPACE_COPY_IMPL_ENV, impl)
    workspace_module._secure_job_tree(root, uid, gid)


@pytest.mark.skipif(not IS_ROOT, reason="ownership changes need root")
def test_subprocess_chown_matches_python_walk_and_never_follows_links(tmp_path, monkeypatch):
    outside = tmp_path / "outside.txt"
    outside.write_text("shared cache file\n", encoding="utf-8")
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "inner").write_text("x\n", encoding="utf-8")

    roots = {}
    for impl in ("python", "subprocess"):
        root = tmp_path / impl / "metadata-7"
        build_source(root / "workspace")
        (root / "workspace" / "abs-link").symlink_to(outside)
        (root / "workspace" / "dir-link").symlink_to(outside_dir)
        roots[impl] = root

    original_walk = os.walk
    monkeypatch.setattr(
        workspace_module.os,
        "walk",
        lambda *args, **kwargs: (
            (_ for _ in ()).throw(AssertionError("python walk must not run"))
            if os.environ.get(tree_ops.WORKSPACE_COPY_IMPL_ENV) == "subprocess"
            else original_walk(*args, **kwargs)
        ),
    )
    _secure_with("python", monkeypatch, roots["python"], 123_457, 123_458)
    _secure_with("subprocess", monkeypatch, roots["subprocess"], 123_457, 123_458)
    monkeypatch.setattr(workspace_module.os, "walk", original_walk)

    assert tree_snapshot(roots["subprocess"]) == tree_snapshot(roots["python"])
    snapshot = tree_snapshot(roots["subprocess"])
    assert {entry[-2:] if entry[0] != "file" else entry[-3:-1] for entry in snapshot.values()} == {(123_457, 123_458)}
    assert stat.S_IMODE(roots["subprocess"].stat().st_mode) == 0o700
    # Symbolic links are re-owned themselves; their targets are untouched.
    for path in (outside, outside_dir, outside_dir / "inner"):
        assert (path.stat().st_uid, path.stat().st_gid) == (0, 0)


@pytest.mark.skipif(not IS_ROOT, reason="ownership changes need root")
def test_chown_errors_fall_back_to_python_walk(tmp_path, monkeypatch):
    root = tmp_path / "metadata-8"
    build_source(root / "workspace")
    monkeypatch.setenv(tree_ops.WORKSPACE_COPY_IMPL_ENV, "subprocess")
    real_run = tree_ops._run

    def failing_chown(command, **kwargs):
        if Path(command[0]).name == "chown":
            return real_run(["sh", "-c", "echo 'chown: boom' >&2; exit 1"])
        return real_run(command, **kwargs)

    monkeypatch.setattr(tree_ops, "_run", failing_chown)
    workspace_module._secure_job_tree(root, 123_459, 123_459)

    assert {entry[-2] if entry[0] != "file" else entry[-3] for entry in tree_snapshot(root).values()} == {123_459}


def test_remove_tree_matches_rmtree_semantics(tmp_path, monkeypatch):
    monkeypatch.setenv(tree_ops.WORKSPACE_COPY_IMPL_ENV, "subprocess")
    data_dir = tmp_path / "data"
    root = data_dir / "jobs" / "metadata-9"
    build_source(root / "workspace")
    os.chmod(root / "workspace" / "nested", 0o000)
    kept = tmp_path / "kept"
    _write(kept / "file.txt", "keep\n", 0o644)
    (root / "workspace" / "link-out").symlink_to(kept)

    workspace_module.cleanup_job_workspace(str(data_dir), 9)
    workspace_module.cleanup_job_workspace(str(data_dir), 10)  # missing: no error

    assert not root.exists()
    assert (kept / "file.txt").read_text(encoding="utf-8") == "keep\n"

    # Like shutil.rmtree, a symbolic link in place of the root is not followed.
    link_root = data_dir / "jobs" / "metadata-11"
    link_root.symlink_to(kept)
    workspace_module.cleanup_job_workspace(str(data_dir), 11)
    assert (kept / "file.txt").is_file()


def test_prepare_dependency_workspace_local_uses_subprocess_copy(tmp_path, monkeypatch):
    local_root = tmp_path / "local_repos"
    build_source(local_root / "primary")
    monkeypatch.setenv("LOCAL_REPOS_PATH", str(local_root))
    for name in ("codex-home", "claude-home"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("ENGINE_CODEX_HOME", str(tmp_path / "codex-home"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    monkeypatch.setenv("CLAUDE_HOME", str(tmp_path / "claude-home"))
    scan = {"id": 5, "repo_kind": "local", "repo_full": "primary", "commit_sha": "HEAD", "dependencies": []}

    prepared = {}
    for impl, metadata_id in (("python", 501), ("subprocess", 502)):
        monkeypatch.setenv(tree_ops.WORKSPACE_COPY_IMPL_ENV, impl)
        prepared[impl] = workspace_module.prepare_dependency_workspace(
            data_dir=str(tmp_path / "data"),
            checkout_cache_dir=str(tmp_path / "cache"),
            metadata_id=metadata_id,
            scan=scan,
            harness_name="codex",
            model_provider="openrouter",
        )

    python_tree = tree_snapshot(Path(prepared["python"].repo_dir))
    subprocess_tree = tree_snapshot(Path(prepared["subprocess"].repo_dir))
    if IS_ROOT:
        # Each job gets its own identity; compare everything else.
        python_uid = int(prepared["python"].workspace.env["OPEN_KRITT_JOB_UID"])
        subprocess_uid = int(prepared["subprocess"].workspace.env["OPEN_KRITT_JOB_UID"])
        assert python_uid != subprocess_uid
        python_tree = {
            key: tuple(subprocess_uid if v == python_uid else v for v in value) for key, value in python_tree.items()
        }
    assert subprocess_tree == python_tree
    assert not (Path(prepared["subprocess"].repo_dir) / "nested" / ".git").exists()
    assert (Path(prepared["subprocess"].repo_dir) / "WORKSPACE.json").is_file()
