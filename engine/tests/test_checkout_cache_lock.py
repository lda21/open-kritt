import threading
import time
from pathlib import Path

import open_kritt_engine.workspace as workspace_module


def test_concurrent_cold_cache_checkouts_of_same_entry_checkout_once(tmp_path, monkeypatch):
    """Regression: concurrent scans of one repo+commit raced on a cold cache.

    Each worker saw no ready marker, removed the cache entry and checked out
    again, deleting the other workers' in-progress git directories.
    """

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    calls = []
    calls_lock = threading.Lock()

    def slow_checkout_repo(repo_full, commit_sha, base_dir, token=None):
        with calls_lock:
            calls.append(base_dir)
        repo = Path(base_dir) / "repo"
        git_dir = repo / ".git"
        git_dir.mkdir(parents=True, exist_ok=True)
        (repo / "repo.txt").write_text(repo_full, encoding="utf-8")
        time.sleep(0.3)
        # A concurrent rmtree of the entry would remove this mid-checkout.
        if not git_dir.is_dir():
            raise RuntimeError(f"not a git repository: {git_dir}")
        return str(repo), "commit-repo"

    def fake_git_head(path):
        return "commit-repo" if (Path(path) / "repo.txt").is_file() else None

    monkeypatch.setattr(workspace_module, "checkout_repo", slow_checkout_repo)
    monkeypatch.setattr(workspace_module, "_git_head_commit", fake_git_head)

    workers = 10
    barrier = threading.Barrier(workers)
    results: list = [None] * workers
    errors: list = []

    def run(index):
        barrier.wait()
        try:
            results[index] = workspace_module._checkout_scan_repo_to_cache(
                cache_dir=cache_dir,
                kind="remote",
                repo_full="owner/repo",
                commit_sha="a" * 40,
                github_token=None,
                scan_id=index,
            )
        except Exception as exc:  # pragma: no cover - reported via assertion
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(index,)) for index in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert errors == []
    assert len(calls) == 1
    cache_base = workspace_module._checkout_cache_base(cache_dir, "owner/repo", "a" * 40)
    expected = (str(cache_base / "repo"), "commit-repo")
    assert results == [expected] * workers
    assert workspace_module._read_ready_cache_checkout(cache_base) == expected
    # The lock sits beside the entry (in cleanup-exempt .locks), never inside it.
    assert (cache_dir / ".locks" / f"{cache_base.name}.lock").is_file()
    assert not any(path.suffix == ".lock" for path in cache_base.rglob("*"))
