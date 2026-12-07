"""Deterministic inventory-completeness ("surface coverage") analysis.

Every first-party workspace file is classified (source, configuration,
manifest, infrastructure, ci, documentation, test, asset). A file counts as
covered when its path is mentioned by any member-scan step result (inventory
units, flows, any string value), member finding, validation evidence,
requirement evidence or tool finding. Mentions keep a leading dot (``.env``)
and include conventional extension-less names such as ``Dockerfile``. The result shows which parts of the
code base the member scans and the assessment never looked at.

Per member scan the inventory statistics count analysis units by origin. The
security-coverage workflows record depth-0 units as ``inventory_unit_*``
fields and depth-1 units (after the completeness check) as ``unit_*`` fields
with ``unit_origin`` ``inventory`` or ``completeness_check``.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from typing import Any

from .evidence import EvidenceRoot
from .paths import display_relative_path

CATEGORIES = (
    "source",
    "configuration",
    "manifest",
    "infrastructure",
    "ci",
    "documentation",
    "test",
    "asset",
)
UNCOVERED_REPORT_CATEGORIES = ("source", "configuration", "manifest", "infrastructure")
MAX_UNCOVERED_LISTED = 200
MAX_CORPUS_STRINGS = 2_000_000
MAX_STRING_CHARS = 200_000
MAX_DEPTH = 32
BINARY_SNIFF_BYTES = 8192

_MANIFEST_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "requirements.txt",
        "pipfile",
        "pipfile.lock",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "setup.py",
        "setup.cfg",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "gradle.lockfile",
        "gemfile",
        "gemfile.lock",
        "composer.json",
        "composer.lock",
        "packages.config",
        "paket.dependencies",
        "mix.exs",
        "mix.lock",
        "podfile",
        "podfile.lock",
        "pubspec.yaml",
        "pubspec.lock",
        "package.swift",
        "package.resolved",
        "deno.json",
        "deno.lock",
        "conanfile.txt",
        "vcpkg.json",
        # .NET / MSBuild central package and build configuration
        "directory.packages.props",
        "directory.build.props",
        "directory.build.targets",
        "packages.lock.json",
        "global.json",
        "nuget.config",
        "libman.json",
    }
)
_MANIFEST_PATTERNS = (
    re.compile(r"^requirements[-_.].*\.(txt|in)$"),
    re.compile(r".*\.(csproj|fsproj|vbproj|nuspec)$"),
    # MSBuild property and target files imported into project builds
    re.compile(r".*\.(props|targets)$"),
)
_CI_NAMES = frozenset(
    {
        ".gitlab-ci.yml",
        "jenkinsfile",
        "azure-pipelines.yml",
        ".travis.yml",
        "bitbucket-pipelines.yml",
        ".drone.yml",
        "cloudbuild.yaml",
        "cloudbuild.yml",
        "appveyor.yml",
        ".cirrus.yml",
    }
)
_CI_DIRECTORIES = (".github/workflows/", ".circleci/", ".buildkite/", ".gitlab/", ".github/actions/")
_INFRA_NAMES = frozenset(
    {"dockerfile", "containerfile", "vagrantfile", "procfile", "docker-compose.yml", "docker-compose.yaml"}
)
_INFRA_EXTENSIONS = frozenset({".tf", ".tfvars", ".hcl", ".bicep", ".bicepparam", ".nomad"})
_INFRA_DIRECTORIES = frozenset(
    {"k8s", "kubernetes", "helm", "charts", "terraform", "infra", "infrastructure", "deploy", "deployment", "ansible"}
)
_DOC_EXTENSIONS = frozenset({".md", ".mdx", ".rst", ".adoc", ".txt", ".rtf", ".org"})
_DOC_NAMES = frozenset({"license", "licence", "notice", "authors", "contributors", "changelog", "readme", "copying"})
_DOC_DIRECTORIES = frozenset({"docs", "doc", "documentation"})
_TEST_DIRECTORIES = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "e2e", "testdata", "fixtures", "__mocks__"}
)
# Test project directories such as ``Tests``, ``UnitTests``, ``IntegrationTest`` or ``MyApp.Tests``
# (path parts are lower-cased before matching).
_TEST_DIRECTORY_RE = re.compile(r"(^|\.)(unit|integration)?tests?$")
_TEST_NAME_RE = re.compile(
    r"(^test_.*\.py$|.*_test\.(py|go|rb|exs?)$|.*\.(test|spec)\.[cm]?[jt]sx?$|.*Tests?\.(java|kt|cs)$)"
)
_SOURCE_EXTENSIONS = frozenset(
    {
        ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".java", ".kt", ".kts",
        ".scala", ".groovy", ".rb", ".php", ".cs", ".fs", ".vb", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
        ".m", ".mm", ".rs", ".swift", ".dart", ".ex", ".exs", ".erl", ".hrl", ".clj", ".cljs", ".lua", ".pl",
        ".pm", ".r", ".jl", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vue", ".svelte", ".astro",
        ".html", ".htm", ".xhtml", ".erb", ".ejs", ".hbs", ".handlebars", ".mustache", ".jsp", ".jspx", ".asp",
        ".aspx", ".cshtml", ".razor", ".twig", ".jinja", ".jinja2", ".j2", ".njk", ".liquid", ".pug", ".haml",
        ".slim", ".sql", ".graphql", ".gql", ".proto", ".sol", ".zig", ".nim", ".v", ".elm", ".hs", ".ml", ".re",
        ".coffee", ".wasm", ".tpl", ".cfm", ".cfc",
    }
)  # fmt: skip
_CONFIG_EXTENSIONS = frozenset(
    {
        ".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config", ".properties",
        ".env", ".xml", ".plist", ".editorconfig", ".htaccess", ".npmrc", ".nvmrc", ".babelrc", ".eslintrc",
        ".prettierrc", ".gitattributes", ".gitignore", ".dockerignore", ".tmpl", ".nginx", ".service",
    }
)  # fmt: skip
_CONFIG_NAMES = frozenset({"makefile", "nginx.conf", "httpd.conf", "web.config", ".env", "caddyfile", "cmakelists.txt"})
_ASSET_EXTENSIONS = frozenset(
    {
        ".css", ".scss", ".sass", ".less", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp",
        ".tif", ".tiff", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm",
        ".pdf", ".zip", ".gz", ".tar", ".jar", ".map", ".lock",
    }
)  # fmt: skip
_TOKEN_RE = re.compile(r"[\w@+~\-./\\]+")
# Conventional file names without an extension (Dockerfile, Makefile, Jenkinsfile, Procfile, ...).
# Capitalized, so prose words such as "profile" do not count.
_EXTENSIONLESS_NAME_RE = re.compile(r"^(?:[A-Z][a-z]*file|makefile|justfile)$")


def classify_path(path: str) -> str:
    """Classify a repository-relative path. Deterministic; unknown file types are ``asset``."""

    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    lower = normalized.lower()
    name = lower.rsplit("/", 1)[-1]
    parts = lower.split("/")[:-1]
    _, extension = posixpath.splitext(name)
    if any(lower.startswith(prefix) or f"/{prefix}" in f"/{lower}" for prefix in _CI_DIRECTORIES) or name in _CI_NAMES:
        return "ci"
    if name in _MANIFEST_NAMES or any(pattern.match(name) for pattern in _MANIFEST_PATTERNS):
        return "manifest"
    if any(part in _TEST_DIRECTORIES or _TEST_DIRECTORY_RE.search(part) for part in parts) or _TEST_NAME_RE.match(
        normalized.rsplit("/", 1)[-1]
    ):
        return "test"
    if (
        name in _INFRA_NAMES
        or name.startswith(("dockerfile.", "docker-compose.", "compose."))
        or name.endswith(".dockerfile")
        or extension in _INFRA_EXTENSIONS
        or (parts and any(part in _INFRA_DIRECTORIES for part in parts) and extension in (".yml", ".yaml", ".json"))
    ):
        return "infrastructure"
    if name in _CONFIG_NAMES or name.startswith(".env"):
        return "configuration"
    stem = name.split(".", 1)[0]
    if extension in _DOC_EXTENSIONS or stem in _DOC_NAMES or (parts and parts[0] in _DOC_DIRECTORIES):
        if extension in _SOURCE_EXTENSIONS:
            return "source"
        return "documentation"
    if extension in _SOURCE_EXTENSIONS:
        return "source"
    if extension in _CONFIG_EXTENSIONS or name.startswith(".") and not extension:
        return "configuration"
    if extension in _ASSET_EXTENSIONS:
        return "asset"
    return "asset"


def is_binary_file(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return b"\x00" in handle.read(BINARY_SNIFF_BYTES)
    except OSError:
        return True


def iter_strings(value: Any, *, depth: int = 0) -> Iterator[str]:
    """Every string (and dict key) in a JSON-like value, bounded in depth and size."""

    if depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        yield value[:MAX_STRING_CHARS]
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key[:MAX_STRING_CHARS]
            yield from iter_strings(item, depth=depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from iter_strings(item, depth=depth + 1)


def mentioned_paths(strings: Iterable[str]) -> set[str]:
    """Normalized path-like tokens mentioned in ``strings`` (``path:line`` suffixes removed)."""

    out: set[str] = set()
    count = 0
    for text in strings:
        count += 1
        if count > MAX_CORPUS_STRINGS:
            break
        for token in _TOKEN_RE.findall(text):
            if "." not in token and "/" not in token and not _EXTENSIONLESS_NAME_RE.match(token):
                continue
            # Trailing punctuation only: a leading dot belongs to names such as ``.env``.
            path = display_relative_path(token.rstrip(".,;"))
            if path and path not in (".", ".."):
                out.add(path)
    return out


def covered_files(files: list[str], mentions: set[str]) -> set[str]:
    """Files whose path, or a suffix of at least two path segments, is mentioned.

    A bare file name counts only when no other workspace file has the same name.
    """

    basename_counts = Counter(path.rsplit("/", 1)[-1] for path in files)
    covered: set[str] = set()
    for path in files:
        if path in mentions:
            covered.add(path)
            continue
        segments = path.split("/")
        if any("/".join(segments[index:]) in mentions for index in range(1, len(segments) - 1)):
            covered.add(path)
            continue
        name = segments[-1]
        if basename_counts[name] == 1 and name in mentions and ("." in name or _EXTENSIONLESS_NAME_RE.match(name)):
            covered.add(path)
    return covered


def inventory_statistics(scan_id: int, step_answers: Iterable[Any]) -> dict[str, Any]:
    """Count inventory units for one member scan by ``unit_origin``."""

    depth0 = 0
    depth1 = 0
    by_origin: Counter[str] = Counter()

    def visit(value: Any, depth: int = 0) -> None:
        nonlocal depth0, depth1
        if depth > 4:
            return
        if isinstance(value, list):
            for item in value:
                visit(item, depth + 1)
            return
        if not isinstance(value, dict):
            return
        if "inventory_unit_id" in value:
            depth0 += 1
        if "unit_id" in value or "unit_origin" in value:
            depth1 += 1
            origin = str(value.get("unit_origin") or "").strip().lower()
            if not origin:
                origin = "unspecified"
            elif origin not in ("inventory", "completeness_check"):
                origin = "other"
            by_origin[origin] += 1
        for key in ("results", "items", "units"):
            if isinstance(value.get(key), list):
                visit(value[key], depth + 1)

    for answer in step_answers:
        visit(answer)
    return {
        "scan_id": int(scan_id),
        "inventory_units": depth0,
        "completeness_units": depth1,
        "units_by_origin": dict(sorted(by_origin.items())),
        "added_by_completeness_check": by_origin.get("completeness_check", 0),
    }


MAX_DIGEST_BYTES = 512 * 1024 * 1024


def workspace_digest(evidence_root: EvidenceRoot, *, max_bytes: int = MAX_DIGEST_BYTES) -> dict[str, Any]:
    """SHA-256 over every listed workspace file (path, size and content), to identify a snapshot.

    Files are read without following symlinks. ``complete`` is false when the
    byte budget ran out or a file could not be read; the digest then covers the
    files read so far.
    """

    root = evidence_root.root or ""
    digest = hashlib.sha256()
    total = 0
    files = 0
    complete = True
    for path in evidence_root.files():
        try:
            descriptor = os.open(os.path.join(root, path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            complete = False
            continue
        content = hashlib.sha256()
        size = 0
        with os.fdopen(descriptor, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                size += len(chunk)
                if total + size > max_bytes:
                    complete = False
                    break
                content.update(chunk)
        if not complete and total + size > max_bytes:
            break
        total += size
        files += 1
        digest.update(path.encode("utf-8", errors="surrogateescape") + b"\0")
        digest.update(str(size).encode() + b"\0" + content.digest())
    return {"algorithm": "sha256", "sha256": digest.hexdigest(), "files": files, "bytes": total, "complete": complete}


def build_surface(
    *,
    evidence_root: EvidenceRoot,
    corpus: Iterable[str],
    inventory: list[dict[str, Any]],
    max_uncovered: int = MAX_UNCOVERED_LISTED,
) -> dict[str, Any]:
    """Classify workspace files, compute coverage and attach inventory statistics."""

    if not evidence_root.available:
        return {
            "available": False,
            "reason": evidence_root.unavailable_reason or "evidence workspace unavailable",
            "inventory": inventory,
        }
    root = evidence_root.root or ""
    files = [path for path in evidence_root.files() if not is_binary_file(os.path.join(root, path))]
    mentions = mentioned_paths(corpus)
    covered = covered_files(files, mentions)
    by_category: dict[str, dict[str, int]] = {category: {"total": 0, "covered": 0} for category in CATEGORIES}
    uncovered: dict[str, list[str]] = {category: [] for category in UNCOVERED_REPORT_CATEGORIES}
    uncovered_counts: Counter[str] = Counter()
    for path in files:
        category = classify_path(path)
        by_category[category]["total"] += 1
        if path in covered:
            by_category[category]["covered"] += 1
        elif category in uncovered:
            uncovered_counts[category] += 1
            if len(uncovered[category]) < max_uncovered:
                uncovered[category].append(path)
    for stats in by_category.values():
        stats["coverage_percent"] = round(100.0 * stats["covered"] / stats["total"], 1) if stats["total"] else None
    return {
        "available": True,
        "files_total": len(files),
        "files_covered": len(covered),
        "by_category": by_category,
        "uncovered": uncovered,
        "uncovered_counts": {category: uncovered_counts.get(category, 0) for category in UNCOVERED_REPORT_CATEGORIES},
        "uncovered_truncated": any(uncovered_counts[category] > max_uncovered for category in uncovered_counts),
        "inventory": inventory,
        "snapshot": workspace_digest(evidence_root),
    }
