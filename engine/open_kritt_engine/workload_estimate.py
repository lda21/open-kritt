"""Pre-scan workload estimate for a repository snapshot folder.

Read-only and offline: walks the folder without following symbolic links,
skips build output and vendored dependency directories, and reads at most
``MAX_FILE_BYTES`` of each text file. Every figure it prints is a heuristic
ESTIMATE meant for planning job limits, concurrency and duration; the real
number of analysis units is decided by the inventory steps of each workflow.

Usage::

    python -m open_kritt_engine.workload_estimate /path/to/snapshot \\
        [--per-job-seconds 90] [--max-concurrency 16] [--findings-per-unit 0.5] [--json]
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024 * 1024
POST_PROCESS_BATCH_SIZE = 50  # anchored dedupe and ranker batch size

SKIPPED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "jspm_packages",
        "vendor",
        "vendors",
        "third_party",
        "third-party",
        "thirdparty",
        "dist",
        "build",
        "out",
        "target",
        "bin",
        "obj",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".angular",
        ".output",
        "coverage",
        ".nyc_output",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        ".gradle",
        ".mvn",
        ".idea",
        ".vs",
        ".vscode",
        "Pods",
        "Carthage",
        ".terraform",
        ".serverless",
        ".cache",
        ".parcel-cache",
        ".turbo",
        "DerivedData",
        "_build",
        "deps",
        "elm-stuff",
        ".dart_tool",
        ".pub-cache",
        "packages_cache",
    }
)
SKIPPED_FILE_SUFFIXES = (".min.js", ".min.css", ".map", ".bundle.js", ".chunk.js")

LANGUAGES = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".groovy": "Groovy",
    ".cs": "C#",
    ".fs": "F#",
    ".vb": "Visual Basic",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".m": "Objective-C",
    ".mm": "Objective-C",
    ".c": "C",
    ".h": "C/C++ header",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".hpp": "C/C++ header",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".clj": "Clojure",
    ".hs": "Haskell",
    ".lua": "Lua",
    ".pl": "Perl",
    ".pm": "Perl",
    ".r": "R",
    ".sol": "Solidity",
    ".move": "Move",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
    ".proto": "Protocol Buffers",
    ".graphql": "GraphQL",
    ".gql": "GraphQL",
    ".html": "HTML",
    ".cshtml": "Razor",
    ".razor": "Razor",
    ".tf": "Terraform",
    ".bicep": "Bicep",
}

PROJECT_FILES = frozenset(
    {
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "go.mod",
        "Cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "Gemfile",
        "mix.exs",
        "Package.swift",
        "pubspec.yaml",
        "CMakeLists.txt",
        "deno.json",
        "Project.toml",
        "stack.yaml",
        "rebar.config",
    }
)
PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".vcxproj", ".gemspec", ".cabal")
SOLUTION_SUFFIXES = (".sln", ".slnx")
LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "pdm.lock",
        "go.sum",
        "Cargo.lock",
        "composer.lock",
        "Gemfile.lock",
        "packages.lock.json",
        "gradle.lockfile",
        "mix.lock",
        "Package.resolved",
        "pubspec.lock",
    }
)
REQUIREMENTS_RE = re.compile(r"^requirements[\w.-]*\.(txt|in)$", re.IGNORECASE)

CI_FILES = frozenset(
    {
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
        "bitbucket-pipelines.yml",
        ".travis.yml",
        "cloudbuild.yaml",
    }
)
CONFIG_FILE_RE = re.compile(
    r"^(appsettings[\w.-]*\.json|application[\w.-]*\.(ya?ml|properties)|web\.config|settings\.py|"
    r"config\.(ya?ml|json|toml|js|ts|ini)|[\w.-]*\.(ini|conf|cfg|properties)|\.env[\w.-]*|[\w.-]*\.env)$",
    re.IGNORECASE,
)
KUBERNETES_RE = re.compile(r"^\s*apiVersion:\s*\S+", re.MULTILINE)
KUBERNETES_KIND_RE = re.compile(r"^\s*kind:\s*[A-Z]\w+", re.MULTILINE)

# Route, controller and handler registrations across common ecosystems. Each
# matching line counts as one entry point; the figure is deliberately rough.
ENTRY_POINT_PATTERNS = [
    # Python: Flask/FastAPI/Starlette/Sanic decorators, Django URL patterns.
    re.compile(r"@\w+\.(get|post|put|patch|delete|head|options|route|websocket|api_route)\(", re.IGNORECASE),
    re.compile(r"^\s*(re_)?path\(\s*r?['\"]"),
    # Java/Kotlin: Spring and JAX-RS.
    re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b"),
    re.compile(r"^\s*@(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*$"),
    # .NET: attribute routing and minimal APIs.
    re.compile(r"\[Http(Get|Post|Put|Patch|Delete|Head|Options)\b"),
    re.compile(r"\.Map(Get|Post|Put|Patch|Delete|Methods|Hub|GrpcService)\s*[<(]"),
    # JavaScript/TypeScript: Express/Koa/Fastify/Hono style and NestJS decorators.
    re.compile(r"\b\w+\.(get|post|put|patch|delete|all|options|head)\(\s*['\"`]/"),
    re.compile(r"@(Get|Post|Put|Patch|Delete|All|Options|Head)\(\s*(['\"`]|\))"),
    # Go: net/http, gorilla, gin, echo, chi, fiber.
    re.compile(r"\.(HandleFunc|Handle)\(\s*\"/"),
    re.compile(r"\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*\"/"),
    # Ruby on Rails routes and Sinatra.
    re.compile(r"^\s*(get|post|put|patch|delete|resources?|match)\s+['\":]"),
    # PHP: Laravel and Symfony attributes.
    re.compile(r"Route::(get|post|put|patch|delete|any|match|resource|apiResource)\("),
    re.compile(r"#\[Route\("),
    # Rust: actix/rocket attributes and axum routers.
    re.compile(r"#\[(get|post|put|patch|delete|head|options)\("),
    re.compile(r"\.route\(\s*\"/"),
    # RPC and messaging definitions.
    re.compile(r"^\s*rpc\s+\w+\s*\("),
    # Serverless and function handlers.
    re.compile(r"(exports\.handler\s*=|def\s+lambda_handler\s*\(|\[FunctionName\(|@app\.function_name\()"),
]
# Declarative or data languages: their lines are never route registrations.
NO_ENTRY_POINT_LANGUAGES = frozenset({"Terraform", "Bicep", "SQL", "HTML", "Shell", "PowerShell"})
GRAPHQL_FIELD_RE = re.compile(r"^\s*(type|extend\s+type)\s+(Query|Mutation|Subscription)\b")
AUTH_RE = re.compile(r"(login|logout|signin|sign_in|signup|register|password|session|oauth|jwt|token|mfa|totp)", re.I)
CRYPTO_RE = re.compile(
    r"\b(crypto|hashlib|bcrypt|scrypt|argon2|pbkdf2|hmac|Cipher|MessageDigest|SecureRandom|"
    r"jsonwebtoken|jwt\.|sha1|sha256|md5|aes|rsa|ecdsa|random\.|Math\.random|nacl|sodium|ssl\.|tls\.)",
    re.IGNORECASE,
)
ENTITY_RE = re.compile(
    r"(@Entity\b|^\s*class\s+\w+\(.*\b(Model|Base|Document|SQLModel)\)|^\s*model\s+\w+\s*\{|"
    r"CREATE\s+TABLE\b|DbSet<|^\s*type\s+\w+\s+struct\s*\{.*gorm|ActiveRecord::Base|ApplicationRecord|"
    r"mongoose\.Schema|@Table\()",
    re.IGNORECASE,
)


@dataclass
class RepositoryInventory:
    root: str
    files_scanned: int = 0
    files_skipped_large_or_binary: int = 0
    directories_skipped: int = 0
    languages: dict[str, dict[str, int]] = field(default_factory=dict)
    project_files: int = 0
    solution_files: int = 0
    lockfiles: int = 0
    container_files: int = 0
    compose_files: int = 0
    iac_files: int = 0
    kubernetes_manifests: int = 0
    ci_files: int = 0
    config_files: int = 0
    entry_points: int = 0
    graphql_root_types: int = 0
    auth_files: int = 0
    crypto_files: int = 0
    entity_definitions: int = 0

    @property
    def total_loc(self) -> int:
        return sum(entry["loc"] for entry in self.languages.values())

    @property
    def code_files(self) -> int:
        return sum(entry["files"] for entry in self.languages.values())


def _is_binary(sample: bytes) -> bool:
    return b"\0" in sample[:4096]


def _classify_file(inventory: RepositoryInventory, relative: Path, text: str | None) -> None:
    name = relative.name
    lower = name.lower()
    parts = [part.lower() for part in relative.parts]
    suffix = relative.suffix.lower()

    if name in PROJECT_FILES or lower.endswith(PROJECT_SUFFIXES) or REQUIREMENTS_RE.match(name):
        inventory.project_files += 1
    if lower.endswith(SOLUTION_SUFFIXES):
        inventory.solution_files += 1
    if name in LOCKFILES:
        inventory.lockfiles += 1
    if lower.startswith(("dockerfile", "containerfile")) or lower.endswith(".dockerfile"):
        inventory.container_files += 1
    if re.match(r"^(docker-)?compose[\w.-]*\.ya?ml$", lower):
        inventory.compose_files += 1
    if suffix in {".tf", ".tfvars", ".bicep", ".hcl"} or lower in {"chart.yaml", "pulumi.yaml", "serverless.yml"}:
        inventory.iac_files += 1
    in_workflow_dir = len(parts) >= 3 and parts[-3] == ".github" and parts[-2] == "workflows"
    if name in CI_FILES or in_workflow_dir or (".circleci" in parts and suffix in {".yml", ".yaml"}):
        inventory.ci_files += 1
    elif suffix in {".yml", ".yaml"} and text and KUBERNETES_RE.search(text) and KUBERNETES_KIND_RE.search(text):
        inventory.kubernetes_manifests += 1
    if CONFIG_FILE_RE.match(name) and name not in LOCKFILES:
        inventory.config_files += 1


def _scan_code(inventory: RepositoryInventory, text: str, language: str) -> None:
    lines = text.splitlines()
    loc = sum(1 for line in lines if line.strip())
    entry = inventory.languages.setdefault(language, {"files": 0, "loc": 0})
    entry["files"] += 1
    entry["loc"] += loc
    for line in lines:
        if len(line) > 2000:
            continue
        if language not in NO_ENTRY_POINT_LANGUAGES and any(pattern.search(line) for pattern in ENTRY_POINT_PATTERNS):
            inventory.entry_points += 1
        if GRAPHQL_FIELD_RE.search(line):
            inventory.graphql_root_types += 1
        if ENTITY_RE.search(line):
            inventory.entity_definitions += 1
    if AUTH_RE.search(text):
        inventory.auth_files += 1
    if CRYPTO_RE.search(text):
        inventory.crypto_files += 1


def scan_repository(root: str | os.PathLike[str]) -> RepositoryInventory:
    base = Path(root).resolve()
    if not base.is_dir():
        raise NotADirectoryError(str(root))
    inventory = RepositoryInventory(root=str(base))
    for directory, dirnames, filenames in os.walk(base, followlinks=False):
        kept = []
        for dirname in sorted(dirnames):
            path = Path(directory) / dirname
            if dirname in SKIPPED_DIRECTORIES or path.is_symlink():
                inventory.directories_skipped += 1
            else:
                kept.append(dirname)
        dirnames[:] = kept
        for filename in sorted(filenames):
            path = Path(directory) / filename
            if path.is_symlink() or filename.lower().endswith(SKIPPED_FILE_SUFFIXES):
                continue
            relative = path.relative_to(base)
            language = LANGUAGES.get(path.suffix.lower())
            needs_text = language is not None or path.suffix.lower() in {".yml", ".yaml"}
            text = None
            if needs_text:
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        inventory.files_skipped_large_or_binary += 1
                        _classify_file(inventory, relative, None)
                        continue
                    raw = path.read_bytes()
                except OSError:
                    continue
                if _is_binary(raw):
                    inventory.files_skipped_large_or_binary += 1
                    continue
                text = raw.decode("utf-8", errors="ignore")
            inventory.files_scanned += 1
            _classify_file(inventory, relative, text)
            if language is not None and text is not None:
                _scan_code(inventory, text, language)
    return inventory


@dataclass(frozen=True)
class WorkflowEstimate:
    workflow: str
    depth_units: tuple[int, ...]
    basis: str

    @property
    def units(self) -> int:
        return sum(self.depth_units)

    @property
    def widest_depth(self) -> int:
        return max(self.depth_units)


def _coverage(name: str, units: int, basis: str) -> WorkflowEstimate:
    # Inventory (1 job) -> completeness check over the whole inventory (1 job) -> one job per unit.
    return WorkflowEstimate(name, (1, 1, max(1, int(units))), basis)


def estimate_workflows(inventory: RepositoryInventory, *, flows_per_entry_point: float = 2.0) -> list[WorkflowEstimate]:
    projects = max(1, inventory.project_files + inventory.solution_files)
    entry_points = inventory.entry_points + inventory.graphql_root_types * 5
    auth_mechanisms = min(8, max(1, math.ceil(inventory.auth_files / 4)))
    entities = inventory.entity_definitions
    infra = inventory.container_files + inventory.compose_files + inventory.iac_files
    infra += inventory.kubernetes_manifests + inventory.ci_files
    entry_jobs = max(1, entry_points)
    return [
        WorkflowEstimate(
            "external-flow-analysis",
            (1, entry_jobs, max(1, math.ceil(entry_jobs * flows_per_entry_point))),
            f"1 entrypoint map, 1 job per entry point ({entry_jobs}), ~{flows_per_entry_point:g} flows per entry point",
        ),
        _coverage(
            "security-coverage-authn-authz",
            entry_points + auth_mechanisms,
            f"{entry_points} routes/operations + ~{auth_mechanisms} authentication mechanisms",
        ),
        _coverage(
            "security-coverage-business-logic",
            max(1, math.ceil(entities * 0.6)),
            f"~60% of {entities} entity/model definitions have a lifecycle",
        ),
        _coverage(
            "security-coverage-config-secrets",
            4 + inventory.config_files + inventory.container_files + inventory.compose_files,
            "4 code-level sources + configuration, container and compose files",
        ),
        _coverage(
            "security-coverage-dependencies",
            inventory.project_files + inventory.lockfiles + inventory.container_files,
            "manifests + lockfiles + base images",
        ),
        _coverage(
            "security-coverage-cryptography",
            inventory.crypto_files,
            f"one per file using cryptography or randomness ({inventory.crypto_files})",
        ),
        _coverage("security-coverage-availability", 8 + projects, f"8 resource classes + {projects} projects"),
        _coverage("security-coverage-controls-logging", 9 + projects, f"9 control families + {projects} projects"),
        _coverage("security-coverage-infrastructure", infra, f"{infra} container/IaC/orchestration/CI files"),
        _coverage(
            "security-coverage-cross-component",
            1 + entities + 5,
            f"data-store map + ~{entities} write/read pairs + ~5 chains",
        ),
    ]


def estimate(
    root: str | os.PathLike[str],
    *,
    per_job_seconds: float = 90.0,
    max_concurrency: int = 16,
    findings_per_unit: float = 0.5,
    flows_per_entry_point: float = 2.0,
) -> dict[str, Any]:
    inventory = scan_repository(root)
    workflows = estimate_workflows(inventory, flows_per_entry_point=flows_per_entry_point)
    concurrency = max(1, int(max_concurrency))
    per_job = max(1.0, float(per_job_seconds))
    rows = []
    for workflow in workflows:
        analysis_units = workflow.depth_units[-1]
        findings = math.ceil(analysis_units * max(0.0, findings_per_unit))
        post_jobs = 2 * math.ceil(findings / POST_PROCESS_BATCH_SIZE) if findings else 0
        recommended = min(concurrency, workflow.widest_depth)
        # Depths run one after another; post-processing dedupe and ranking batches are serial per scan.
        waves = sum(math.ceil(units / recommended) for units in workflow.depth_units) + post_jobs
        rows.append(
            {
                "workflow": workflow.workflow,
                "estimated_units_by_depth": list(workflow.depth_units),
                "estimated_analysis_units": workflow.units,
                "estimated_findings": findings,
                "estimated_post_processing_jobs": post_jobs,
                "recommended_job_limit": math.ceil((workflow.units + post_jobs) * 1.2) + 2,
                "recommended_workers_per_scan": recommended,
                "estimated_duration_minutes": round(waves * per_job / 60.0, 1),
                "basis": workflow.basis,
            }
        )
    total_units = sum(row["estimated_analysis_units"] + row["estimated_post_processing_jobs"] for row in rows)
    serial_minutes = total_units * per_job / 60.0
    return {
        "label": "ESTIMATE - heuristic counts for planning only; real unit counts come from each workflow's inventory",
        "root": inventory.root,
        "parameters": {
            "per_job_seconds": per_job,
            "max_concurrency": concurrency,
            "findings_per_unit": findings_per_unit,
            "flows_per_entry_point": flows_per_entry_point,
        },
        "inventory": {
            **{key: value for key, value in asdict(inventory).items() if key not in {"root", "languages"}},
            "code_files": inventory.code_files,
            "total_loc": inventory.total_loc,
            "languages": dict(sorted(inventory.languages.items(), key=lambda item: (-item[1]["loc"], item[0]))),
        },
        "workflows": rows,
        "totals": {
            "estimated_jobs_all_workflows": total_units,
            "estimated_serial_hours": round(serial_minutes / 60.0, 2),
            "estimated_hours_all_workflows_at_max_concurrency": round(serial_minutes / 60.0 / concurrency, 2),
            "note": "hours at max concurrency assume every workflow runs as a concurrent scan sharing the budget",
        },
    }


def _format_text(result: dict[str, Any]) -> str:
    inventory = result["inventory"]
    lines = [
        result["label"],
        f"Repository: {result['root']}",
        f"Code files: {inventory['code_files']}  Non-blank LOC: {inventory['total_loc']}",
        "Languages (files / LOC): "
        + ", ".join(f"{name} {entry['files']}/{entry['loc']}" for name, entry in inventory["languages"].items()),
        (
            f"Projects/manifests: {inventory['project_files']}  Solutions: {inventory['solution_files']}  "
            f"Lockfiles: {inventory['lockfiles']}"
        ),
        f"Estimated entry points (routes/controllers/handlers): {inventory['entry_points']}",
        (
            f"Config files: {inventory['config_files']}  Container: {inventory['container_files']}  "
            f"Compose: {inventory['compose_files']}  IaC: {inventory['iac_files']}  "
            f"Kubernetes: {inventory['kubernetes_manifests']}  CI: {inventory['ci_files']}"
        ),
        f"Skipped directories (vendored/build output): {inventory['directories_skipped']}",
        "",
        f"{'workflow':38} {'units by depth':>18} {'job limit':>10} {'workers':>8} {'~minutes':>9}",
    ]
    for row in result["workflows"]:
        depth = "/".join(str(value) for value in row["estimated_units_by_depth"])
        lines.append(
            f"{row['workflow']:38} {depth:>18} {row['recommended_job_limit']:>10} "
            f"{row['recommended_workers_per_scan']:>8} {row['estimated_duration_minutes']:>9}"
        )
    totals = result["totals"]
    lines += [
        "",
        f"Estimated jobs, all workflows: {totals['estimated_jobs_all_workflows']}",
        f"Estimated serial hours: {totals['estimated_serial_hours']}  "
        f"at max concurrency {result['parameters']['max_concurrency']}: "
        f"{totals['estimated_hours_all_workflows_at_max_concurrency']} h",
        "All figures are estimates.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m open_kritt_engine.workload_estimate",
        description="Estimate scan workload for a repository snapshot (read-only, offline; outputs are estimates).",
    )
    parser.add_argument("path", help="repository snapshot folder")
    parser.add_argument("--per-job-seconds", type=float, default=90.0, help="average job duration (default 90)")
    parser.add_argument("--max-concurrency", type=int, default=16, help="host-wide concurrent jobs (default 16)")
    parser.add_argument("--findings-per-unit", type=float, default=0.5, help="expected findings per unit")
    parser.add_argument("--flows-per-entry-point", type=float, default=2.0)
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        result = estimate(
            args.path,
            per_job_seconds=args.per_job_seconds,
            max_concurrency=args.max_concurrency,
            findings_per_unit=args.findings_per_unit,
            flows_per_entry_point=args.flows_per_entry_point,
        )
    except NotADirectoryError:
        print(f"not a directory: {args.path}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else _format_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
