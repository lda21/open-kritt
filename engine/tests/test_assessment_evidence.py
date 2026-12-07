import os
import string
import subprocess

import pytest

from open_kritt_engine.assessments import evidence as evidence_module
from open_kritt_engine.assessments.evidence import (
    MAX_LOCATION_SPAN_LINES,
    MAX_PATTERN_CHARS,
    MAX_SNIPPET_CHARS,
    EvidenceRoot,
    evidence_shape_errors,
    failed_verification_messages,
    list_workspace_files,
    mask_secret_like_tokens,
    normalize_evidence_item,
    resolve_inside_root,
    snippet_in_window,
    validate_path_glob,
    validate_search_pattern,
    verified_count,
    verify_evidence,
)

SOURCE = "\n".join(
    [
        "import db",  # 1
        "",  # 2
        "def get_item(request):",  # 3
        '    item_id = request.args["id"]',  # 4
        '    return db.query("SELECT * FROM items WHERE id = " + item_id)',  # 5
        "",  # 6
        "def health():",  # 7
        '    return "ok"',  # 8
        "",  # 9
        "",  # 10
        "",  # 11
        "",  # 12
        "def unrelated():",  # 13
        "    return 42",  # 14
    ]
)


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "workspace"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(SOURCE + "\n", encoding="utf-8")
    (root / "config").mkdir()
    (root / "config" / "server.conf").write_text("listen 8080\nssl off\n", encoding="utf-8")
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / "node_modules" / "dep" / "index.js").write_text("eval(input)\n", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (root / "WORKSPACE.json").write_text("{}", encoding="utf-8")
    (root / "image.bin").write_bytes(b"\x00\x01binary\x00")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside content line\n", encoding="utf-8")
    os.symlink(outside / "secret.txt", root / "src" / "escape.txt")
    os.symlink(outside, root / "linked_dir")
    os.symlink(root / "src" / "app.py", root / "src" / "inside_link.py")
    return root


def location(path, start, end=None, snippet='db.query("SELECT * FROM items'):
    return {
        "kind": "location",
        "path": path,
        "line_start": start,
        "line_end": end if end is not None else start,
        "snippet": snippet,
        "pattern": "",
        "path_glob": "",
        "expectation": "match",
        "description": "cited code",
    }


def search(pattern, expectation, path_glob="**/*"):
    return {
        "kind": "search",
        "path": "",
        "line_start": 0,
        "line_end": 0,
        "snippet": "",
        "pattern": pattern,
        "path_glob": path_glob,
        "expectation": expectation,
        "description": "search",
    }


def status_of(item):
    return item["verification"]["status"]


# ---------------------------------------------------------------------------
# Location evidence
# ---------------------------------------------------------------------------


def test_snippet_at_the_cited_line_is_verified(workspace):
    [item] = verify_evidence([location("src/app.py", 5)], EvidenceRoot(workspace))
    assert item["verified"] is True
    assert status_of(item) == "verified"


@pytest.mark.parametrize(("start", "verified"), [(2, True), (8, True), (9, False), (1, False)])
def test_snippet_window_is_three_lines_around_the_range(workspace, start, verified):
    [item] = verify_evidence([location("src/app.py", start)], EvidenceRoot(workspace))
    assert item["verified"] is verified
    if not verified:
        assert status_of(item) == "not_verified"


def test_snippet_matching_ignores_whitespace_and_accepts_ellipsis_fragments(workspace):
    snippet = 'item_id   =\n  request.args["id"] ... return   db.query("SELECT'
    [item] = verify_evidence([location("src/app.py", 4, 5, snippet)], EvidenceRoot(workspace))
    assert item["verified"] is True
    [reordered] = verify_evidence(
        [location("src/app.py", 4, 5, 'db.query("SELECT ... item_id = request')], EvidenceRoot(workspace)
    )
    assert reordered["verified"] is False


def test_runner_display_paths_are_accepted(workspace):
    [item] = verify_evidence([location("/workspace/src/app.py:5", 5)], EvidenceRoot(workspace))
    assert item["verified"] is True
    assert item["path"] == "src/app.py"


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("../outside/secret.txt", "path escapes the workspace"),
        ("src/../../outside/secret.txt", "path escapes the workspace"),
        ("/etc/passwd", "absolute path outside the workspace"),
        ("/workspace/../etc/passwd", "path escapes the workspace"),
        ("src/escape.txt", "path resolves outside the workspace (symlink escape)"),
        ("linked_dir/secret.txt", "path resolves outside the workspace (symlink escape)"),
        (".git/config", "paths inside .git are not evidence"),
        ("src/missing.py", "file does not exist in the workspace"),
        ("src", "file does not exist in the workspace"),
        ("src/app.py\x00.txt", "path is empty or contains a NUL byte"),
        ("", "path is empty or contains a NUL byte"),
    ],
)
def test_paths_outside_the_root_are_rejected(workspace, path, reason):
    [item] = verify_evidence([location(path, 1, snippet="outside content line")], EvidenceRoot(workspace))
    assert item["verified"] is False
    assert status_of(item) == "rejected"
    assert item["verification"]["reason"] == reason


def test_symlink_that_stays_inside_the_root_is_followed(workspace):
    real, reason, relative = resolve_inside_root(str(workspace), "src/inside_link.py")
    assert reason is None
    assert real == os.path.realpath(workspace / "src" / "app.py")
    assert relative == "src/inside_link.py"


def test_root_itself_is_not_a_file(workspace):
    real, reason, _ = resolve_inside_root(str(workspace), "/workspace")
    assert real is None
    assert reason == "path escapes the workspace"


@pytest.mark.parametrize(
    ("item", "reason"),
    [
        (location("src/app.py", 0), "invalid line range"),
        (location("src/app.py", 5, 4), "invalid line range"),
        (location("src/app.py", 1, 2 + MAX_LOCATION_SPAN_LINES), "line range spans more than"),
        (location("src/app.py", 5, snippet="x" * (MAX_SNIPPET_CHARS + 1)), "snippet is longer than"),
    ],
)
def test_invalid_location_items_are_rejected(workspace, item, reason):
    [result] = verify_evidence([item], EvidenceRoot(workspace))
    assert status_of(result) == "rejected"
    assert result["verification"]["reason"].startswith(reason)


def test_binary_files_and_lines_past_the_end_are_not_verified(workspace):
    binary, beyond = verify_evidence(
        [location("image.bin", 1, snippet="binary stuff"), location("src/app.py", 400)], EvidenceRoot(workspace)
    )
    assert (status_of(binary), binary["verification"]["reason"]) == ("not_verified", "binary file")
    assert status_of(beyond) == "not_verified"
    assert beyond["verification"]["reason"] == "cited lines are beyond the end of the file"


def test_short_snippets_never_verify():
    assert not snippet_in_window("db", "db.query")
    assert not snippet_in_window("...", "anything at all")
    assert snippet_in_window("db.query(", "    return db.query(x)")


def test_unavailable_root_makes_every_item_unverifiable(tmp_path):
    root = EvidenceRoot(tmp_path / "missing")
    assert not root.available
    assert root.files() == []
    items = verify_evidence([location("src/app.py", 5), search("db", "match")], root)
    assert [status_of(item) for item in items] == ["unverifiable", "unverifiable"]
    assert root.unavailable_reason == "evidence workspace is not readable by the engine"
    assert EvidenceRoot(None).unavailable_reason == "evidence workspace is not available"
    explicit = EvidenceRoot(tmp_path, unavailable_reason="copy failed")
    assert not explicit.available
    assert explicit.unavailable_reason == "copy failed"


def test_item_count_is_capped(workspace):
    items = verify_evidence([location("src/app.py", 5)] * 30, EvidenceRoot(workspace), max_items=3)
    assert len(items) == 3


def test_unknown_kinds_are_rejected(workspace):
    items = verify_evidence(["text", {"kind": "url"}], EvidenceRoot(workspace))
    assert [status_of(item) for item in items] == ["rejected", "rejected"]


# ---------------------------------------------------------------------------
# Workspace listing
# ---------------------------------------------------------------------------


def test_workspace_listing_skips_vendored_vcs_generated_and_symlinked_entries(workspace):
    files = list_workspace_files(str(workspace))
    # Top-down walk: root files first, then directories in name order.
    assert files == ["image.bin", "config/server.conf", "src/app.py"]
    assert list_workspace_files(str(workspace), limit=1) == ["image.bin"]


def test_workspace_listing_skips_dotnet_build_output_only_next_to_a_project(tmp_path):
    root = tmp_path / "ws"
    for relative in (
        "src/Api/Api.csproj",
        "src/Api/Program.cs",
        "src/Api/bin/Debug/Api.dll",
        "src/Api/obj/project.assets.json",
        ".vs/config/applicationhost.config",
        "TestResults/run.trx",
        "tools/bin/www",
        "tools/obj/keep.txt",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    files = list_workspace_files(str(root))
    assert sorted(files) == ["src/Api/Api.csproj", "src/Api/Program.cs", "tools/bin/www", "tools/obj/keep.txt"]


# ---------------------------------------------------------------------------
# Search evidence
# ---------------------------------------------------------------------------


def test_match_search_is_verified_and_reports_paths(workspace):
    [item] = verify_evidence([search(r"db\.query\(", "match", "**/*.py")], EvidenceRoot(workspace))
    assert item["verified"] is True
    assert item["matched_paths"] == ["src/app.py"]
    assert item["files_scanned"] == 1


def test_no_match_search_needs_a_complete_search_over_scanned_files(workspace):
    absent, present, no_files = verify_evidence(
        [
            search(r"csrf_protect", "no_match", "**/*.py"),
            search(r"SELECT", "no_match", "**/*.py"),
            search(r"anything", "no_match", "**/*.rb"),
        ],
        EvidenceRoot(workspace),
    )
    assert status_of(absent) == "verified"
    assert status_of(present) == "not_verified"
    assert status_of(no_files) == "not_verified"
    assert "no workspace file matched path_glob" in no_files["verification"]["reason"]


def test_search_skips_vendored_directories(workspace):
    [item] = verify_evidence([search(r"eval\(input\)", "match")], EvidenceRoot(workspace))
    assert status_of(item) == "not_verified"


def test_bare_file_name_globs_match_any_directory(workspace):
    [item] = verify_evidence([search(r"ssl off", "match", "*.conf")], EvidenceRoot(workspace))
    assert item["verified"] is True


def test_exhausted_budget_is_incomplete_not_absent(workspace):
    absent, present = verify_evidence(
        [search(r"never-present", "no_match"), search(r"never-present", "match")],
        EvidenceRoot(workspace),
        budget_bytes=4,
    )
    assert status_of(absent) == "incomplete"
    assert status_of(present) == "incomplete"


def test_search_timeout_is_incomplete(workspace, monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="search", timeout=kwargs.get("timeout"))

    monkeypatch.setattr(evidence_module.subprocess, "run", timeout)
    [item] = verify_evidence([search(r"db", "no_match")], EvidenceRoot(workspace), timeout_seconds=0.1)
    assert status_of(item) == "incomplete"
    assert item["verification"]["reason"] == "search timed out"


def test_search_process_failure_is_incomplete(workspace, monkeypatch):
    monkeypatch.setattr(
        evidence_module.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 1, stdout="", stderr="boom"),
    )
    [item] = verify_evidence([search(r"db", "match")], EvidenceRoot(workspace))
    assert (status_of(item), item["verification"]["reason"]) == ("incomplete", "search process failed")


def test_search_worker_runs_isolated_without_inherited_environment(workspace, monkeypatch):
    seen = {}
    real_run = subprocess.run

    def spy(command, **kwargs):
        seen["command"] = command
        seen["env"] = kwargs["env"]
        return real_run(command, **kwargs)

    monkeypatch.setenv("EXAMPLE_PROVIDER_TOKEN", "placeholder")
    monkeypatch.setattr(evidence_module.subprocess, "run", spy)
    verify_evidence([search(r"db", "match")], EvidenceRoot(workspace))
    assert seen["command"][1:3] == ["-I", "-S"]
    assert set(seen["env"]) == {"PATH", "LC_ALL"}


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("", "search pattern is empty"),
        ("   ", "search pattern is empty"),
        ("a" * (MAX_PATTERN_CHARS + 1), "search pattern is longer than"),
        ("(unclosed", "search pattern does not compile"),
        (r"(a)\1", "search pattern uses a backreference"),
        (r"(?P<x>a)(?P=x)", "search pattern uses a backreference"),
        (r"(a+)+", "search pattern nests unbounded repetition"),
        (r"(a*)*b", "search pattern nests unbounded repetition"),
        (r"(?:x|y+)*", "search pattern nests unbounded repetition"),
        (r"((ab)*c)+", "search pattern nests unbounded repetition"),
    ],
)
def test_dangerous_or_invalid_patterns_are_rejected(pattern, reason):
    assert validate_search_pattern(pattern).startswith(reason)


@pytest.mark.parametrize("pattern", [r"db\.query\(", r"a{1,5}b+", r"(ab){2,3}", r"(?:x|y){1,10}z*", r"^import\s+\w+$"])
def test_safe_patterns_are_accepted(pattern):
    assert validate_search_pattern(pattern) is None


@pytest.mark.parametrize("glob", ["/etc/*", "../*", "src/../../x", "a\x00b", "x" * 201])
def test_unsafe_globs_are_rejected(glob):
    assert validate_path_glob(glob) is not None


def test_rejected_searches_do_not_run(workspace, monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("search must not run")

    monkeypatch.setattr(evidence_module.subprocess, "run", fail)
    items = verify_evidence(
        [search(r"(a+)+", "match"), search("db", "maybe"), search("db", "match", "/etc/*")], EvidenceRoot(workspace)
    )
    assert [status_of(item) for item in items] == ["rejected", "rejected", "rejected"]


# ---------------------------------------------------------------------------
# Shape feedback and helpers
# ---------------------------------------------------------------------------


def test_shape_errors_describe_each_problem():
    errors = evidence_shape_errors(
        [
            location("", 0, snippet="x"),
            search(r"(a)\1", "maybe"),
            {"kind": "url"},
        ]
    )
    assert errors == [
        "evidence[0]: location evidence needs a repository-relative path",
        "evidence[0]: line_start must be >= 1 and line_end >= line_start",
        "evidence[0]: snippet must quote at least 8 characters of the cited lines",
        "evidence[1]: search pattern uses a backreference",
        "evidence[1]: expectation must be match or no_match",
        "evidence[2]: kind must be location or search",
    ]
    assert evidence_shape_errors([location("src/app.py", 5)]) == []


def test_normalize_evidence_item_keeps_only_kind_fields():
    item = normalize_evidence_item({**location("src/app.py", "5"), "extra": 1})
    assert item == {
        "kind": "location",
        "path": "src/app.py",
        "line_start": 5,
        "line_end": 5,
        "snippet": 'db.query("SELECT * FROM items',
        "description": "cited code",
    }
    assert normalize_evidence_item("x") == {"kind": "invalid", "description": ""}


def test_counts_and_failure_messages(workspace):
    items = verify_evidence(
        [location("src/app.py", 5), location("src/missing.py", 1), search("db", "match")], EvidenceRoot(workspace)
    )
    assert verified_count(items) == 2
    assert verified_count(items, kind="search") == 1
    assert failed_verification_messages(items, field="evidence") == [
        "evidence[1] (location src/missing.py): file does not exist in the workspace"
    ]
    unverifiable = verify_evidence([location("src/app.py", 5)], EvidenceRoot(None))
    assert failed_verification_messages(unverifiable, field="evidence") == []


def test_secret_like_tokens_are_masked_but_paths_and_plain_words_are_not():
    alphabet = string.ascii_letters + string.digits
    token = "".join(alphabet[(index * 7) % len(alphabet)] for index in range(40))
    text = f"value {token} in src/app/settings/config.py and aaaaaaaaaaaaaaaaaaaa"
    masked = mask_secret_like_tokens({"summary": text, "items": [token], "count": 3})
    assert token not in str(masked)
    assert "[REDACTED]" in masked["summary"]
    assert "src/app/settings/config.py" in masked["summary"]
    assert "aaaaaaaaaaaaaaaaaaaa" in masked["summary"]
    assert masked["items"] == ["[REDACTED]"]
    assert masked["count"] == 3
