"""Out-of-process helpers for bulk work on job workspace trees.

Per-job workspace setup copies and re-owns tens of thousands of files. Doing
that file by file in Python holds the GIL for most of the work, so concurrent
setups in the engine's worker threads serialize on one core. These helpers hand
the same work to coreutils/findutils child processes (``cp``, ``find``,
``chown``, ``rm``), which run in parallel and leave the GIL free.

Each helper produces the same resulting tree, modes and ownership as the Python
implementation it replaces and returns ``False`` (or raises the same
``RepoError``) when it cannot, so callers keep the Python path as the fallback.
``ENGINE_WORKSPACE_COPY_IMPL=python`` forces the Python implementations.
"""

import logging
import os
import shutil
import subprocess
from pathlib import Path

LOGGER = logging.getLogger("open_kritt_engine.tree_ops")

WORKSPACE_COPY_IMPL_ENV = "ENGINE_WORKSPACE_COPY_IMPL"
PYTHON_IMPLS = {"python", "legacy", "off", "false", "0"}
_PROC_FD_DIR = "/proc/self/fd"


class TreeOpUnavailable(RuntimeError):
    """The subprocess path cannot be used; fall back to the Python path."""


def subprocess_tree_ops_enabled() -> bool:
    impl = str(os.getenv(WORKSPACE_COPY_IMPL_ENV) or "subprocess").strip().lower()
    return impl not in PYTHON_IMPLS


def _tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise TreeOpUnavailable(f"{name} is not installed")
    return path


def _run(command: list[str], *, pass_fds: tuple[int, ...] = (), umask: int = -1) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            check=False,
            # No timeout, like the in-process walks these replace: a timeout makes
            # subprocess poll with time.sleep, and local cp/chown/rm do not hang.
            pass_fds=pass_fds,
            umask=umask,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TreeOpUnavailable(f"{Path(command[0]).name} could not run: {exc}") from exc


def _stderr(proc: subprocess.CompletedProcess) -> str:
    return (proc.stderr or b"").decode("utf-8", "replace").strip()[-500:]


def fd_path(fd: int) -> str:
    """A path that names an already opened (pinned) directory in a child process.

    The child inherits ``fd`` via ``pass_fds``, so ``/proc/self/fd/<fd>`` in the
    child resolves to the pinned directory and a swapped source path cannot
    redirect the copy. The trailing ``/.`` makes ``cp``/``find`` treat it as a
    directory rather than as a symbolic link.
    """

    if not os.path.isdir(_PROC_FD_DIR):
        raise TreeOpUnavailable("/proc is not available")
    return f"{_PROC_FD_DIR}/{int(fd)}/."


def copy_tree_contents(source_fd: int, staging: Path) -> None:
    """Copy the contents of the pinned directory ``source_fd`` into ``staging``.

    ``cp -R -P`` keeps symbolic links as links, never follows them, does not keep
    ownership, timestamps, ACLs or extended attributes, and (with umask 0) keeps
    the source permission bits so that executable bits can be normalized
    afterwards exactly like the Python copy does.
    """

    proc = _run(
        [_tool("cp"), "-R", "-P", "-T", "--", fd_path(source_fd), str(staging)],
        pass_fds=(source_fd,),
        umask=0,
    )
    if proc.returncode != 0:
        raise TreeOpUnavailable(f"cp failed: {_stderr(proc)}")


def scan_tree(root: str, *, pass_fds: tuple[int, ...] = ()) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Return (``.git`` entries, symbolic links with targets, special files) below ``root``.

    ``.git`` entries are pruned (never descended into), mirroring the Python copy,
    which skips any entry named ``.git`` at any depth. Paths are relative to ``root``.
    """

    proc = _run(
        [
            _tool("find"),
            root,
            "-mindepth",
            "1",
            "(",
            "-name",
            ".git",
            "-prune",
            "-printf",
            "G\\0%P\\0",
            ")",
            "-o",
            "(",
            "-type",
            "l",
            "-printf",
            "L\\0%P\\0%l\\0",
            ")",
            "-o",
            "(",
            "!",
            "-type",
            "f",
            "!",
            "-type",
            "d",
            "-printf",
            "S\\0%P\\0",
            ")",
        ],
        pass_fds=pass_fds,
    )
    if proc.returncode != 0:
        raise TreeOpUnavailable(f"find failed: {_stderr(proc)}")
    fields = [os.fsdecode(field) for field in proc.stdout.split(b"\0")]
    git_entries: list[str] = []
    links: list[tuple[str, str]] = []
    specials: list[str] = []
    index = 0
    while index < len(fields) and fields[index]:
        kind = fields[index]
        if kind == "G":
            git_entries.append(fields[index + 1])
            index += 2
        elif kind == "L":
            links.append((fields[index + 1], fields[index + 2]))
            index += 3
        elif kind == "S":
            specials.append(fields[index + 1])
            index += 2
        else:
            raise TreeOpUnavailable("find produced unexpected output")
    return git_entries, links, specials


def normalize_snapshot_modes(root: Path) -> None:
    """Directories 0755; files 0755 when any execute bit is set, else 0644; links untouched."""

    proc = _run(
        [
            _tool("find"),
            str(root),
            "(",
            "-type",
            "d",
            "-exec",
            "chmod",
            "0755",
            "--",
            "{}",
            "+",
            ")",
            "-o",
            "(",
            "-type",
            "f",
            "-perm",
            "/111",
            "-exec",
            "chmod",
            "0755",
            "--",
            "{}",
            "+",
            ")",
            "-o",
            "(",
            "-type",
            "f",
            "-exec",
            "chmod",
            "0644",
            "--",
            "{}",
            "+",
            ")",
        ]
    )
    if proc.returncode != 0:
        raise TreeOpUnavailable(f"chmod failed: {_stderr(proc)}")


def chown_tree(root: Path, uid: int, gid: int) -> bool:
    """``chown -R`` without following any symbolic link. Returns False to request the Python walk."""

    if not subprocess_tree_ops_enabled():
        return False
    try:
        proc = _run([_tool("chown"), "-R", "-P", "-h", "--", f"{int(uid)}:{int(gid)}", str(root)])
    except TreeOpUnavailable as exc:
        LOGGER.info("subprocess chown unavailable; using the Python walk: %s", exc)
        return False
    if proc.returncode != 0:
        # The Python walk skips entries it cannot change; let it finish the job.
        LOGGER.info("chown -R reported errors; finishing with the Python walk: %s", _stderr(proc))
        return False
    return True


def remove_tree(path: str | os.PathLike) -> None:
    """``shutil.rmtree(path, ignore_errors=True)`` with the bulk of the work in ``rm -rf``."""

    target = Path(path)
    if subprocess_tree_ops_enabled() and not target.is_symlink() and target.is_dir():
        try:
            proc = _run([_tool("rm"), "-rf", "--", str(target)])
            if proc.returncode != 0:
                LOGGER.info("rm -rf reported errors; finishing with shutil.rmtree: %s", _stderr(proc))
        except TreeOpUnavailable as exc:
            LOGGER.info("subprocess removal unavailable; using shutil.rmtree: %s", exc)
    shutil.rmtree(target, ignore_errors=True)
