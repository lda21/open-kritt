import json
import os

import pytest

from open_kritt_engine.workload_estimate import estimate, main, scan_repository


def write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    write(
        root,
        "api/app.py",
        "from flask import Flask\napp = Flask(__name__)\n\n@app.get('/items')\ndef items():\n    return []\n\n"
        "@app.route('/login', methods=['POST'])\ndef login():\n    import hashlib\n    return hashlib.sha256(b'x')\n",
    )
    write(root, "api/models.py", "class User(Model):\n    pass\n\nclass Order(Model):\n    pass\n")
    write(root, "api/requirements.txt", "flask==3.0.0\n")
    write(
        root,
        "web/server.ts",
        "import express from 'express';\nconst router = express.Router();\nrouter.get('/health', h);\n"
        "router.post('/orders', create);\n\n",
    )
    write(root, "web/package.json", '{"name": "web"}\n')
    write(root, "web/package-lock.json", "{}\n")
    write(
        root,
        "svc/Controllers/OrdersController.cs",
        "[ApiController]\npublic class OrdersController {\n  [HttpGet]\n  public void List() {}\n  [HttpPost]\n"
        "  public void Create() {}\n}\n",
    )
    write(root, "svc/Svc.csproj", "<Project />\n")
    write(root, "Solution.sln", "\n")
    write(root, "go/main.go", 'package main\nfunc main() { http.HandleFunc("/ping", ping) }\n')
    write(root, "Dockerfile", "FROM python:3.12-slim\n")
    write(root, "docker-compose.yml", "services:\n  api:\n    build: .\n")
    write(root, ".github/workflows/ci.yml", "on: push\njobs: {}\n")
    write(root, "deploy/k8s.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n")
    write(root, "infra/main.tf", 'resource "null_resource" "x" {}\n')
    write(root, "config/appsettings.json", "{}\n")
    # Vendored dependencies and build output must be skipped.
    write(root, "web/node_modules/lib/index.js", "app.get('/vendored', h)\n" * 50)
    write(root, "web/dist/bundle.js", "router.get('/built', h)\n" * 50)
    write(root, "vendor/pkg/x.go", 'http.HandleFunc("/vendored", h)\n')
    write(root, "web/static/app.min.js", "app.get('/min', h)\n")
    (root / "bin.dat").write_bytes(b"\0\1\2" * 100)
    return root


def test_scan_counts_languages_projects_entry_points_and_infrastructure(repo):
    inventory = scan_repository(repo)
    assert set(inventory.languages) >= {"Python", "TypeScript", "C#", "Go"}
    assert inventory.languages["Python"]["files"] == 2
    assert inventory.entry_points == 7  # 2 Flask + 2 Express + 2 ASP.NET + 1 Go
    assert inventory.project_files == 3  # requirements.txt, package.json, .csproj
    assert inventory.solution_files == 1
    assert inventory.lockfiles == 1
    assert (inventory.container_files, inventory.compose_files, inventory.ci_files) == (1, 1, 1)
    assert (inventory.iac_files, inventory.kubernetes_manifests, inventory.config_files) == (1, 1, 1)
    assert inventory.entity_definitions == 2
    assert inventory.crypto_files >= 1 and inventory.auth_files >= 1
    assert inventory.directories_skipped >= 3


def test_scan_skips_vendored_build_output_and_symlinks(repo, tmp_path):
    outside = tmp_path / "outside"
    write(outside, "evil.py", "@app.get('/outside')\n" * 100)
    os.symlink(outside, repo / "linked")
    inventory = scan_repository(repo)
    assert inventory.entry_points == 7
    assert "JavaScript" not in inventory.languages  # only vendored, built and minified JavaScript exists


def test_scan_is_read_only(repo):
    before = {path: path.stat().st_mtime_ns for path in repo.rglob("*") if path.is_file()}
    scan_repository(repo)
    after = {path: path.stat().st_mtime_ns for path in repo.rglob("*") if path.is_file()}
    assert before == after


def test_estimate_produces_labelled_per_workflow_units_and_recommendations(repo):
    result = estimate(repo, per_job_seconds=60, max_concurrency=4)
    assert result["label"].startswith("ESTIMATE")
    rows = {row["workflow"]: row for row in result["workflows"]}
    assert len(rows) == 10
    authz = rows["security-coverage-authn-authz"]
    assert authz["estimated_units_by_depth"][:2] == [1, 1]
    assert authz["estimated_units_by_depth"][2] >= 7
    assert authz["recommended_workers_per_scan"] == 4
    assert authz["recommended_job_limit"] > authz["estimated_analysis_units"]
    flows = rows["external-flow-analysis"]["estimated_units_by_depth"]
    assert flows == [1, 7, 14]
    infra = rows["security-coverage-infrastructure"]["estimated_units_by_depth"][2]
    assert infra == 5
    assert all(row["estimated_duration_minutes"] > 0 for row in rows.values())
    assert result["totals"]["estimated_jobs_all_workflows"] >= sum(r["estimated_analysis_units"] for r in rows.values())


def test_more_concurrency_never_lengthens_the_estimate(repo):
    slow = estimate(repo, max_concurrency=1)
    fast = estimate(repo, max_concurrency=32)
    for a, b in zip(slow["workflows"], fast["workflows"], strict=True):
        assert b["estimated_duration_minutes"] <= a["estimated_duration_minutes"]


def test_empty_repository_still_estimates_minimum_units(tmp_path):
    result = estimate(tmp_path)
    assert all(min(row["estimated_units_by_depth"]) >= 1 for row in result["workflows"])


def test_cli_prints_text_and_json(repo, capsys, tmp_path):
    assert main([str(repo), "--max-concurrency", "8"]) == 0
    text = capsys.readouterr().out
    assert "ESTIMATE" in text and "security-coverage-infrastructure" in text and "estimates" in text
    assert main([str(repo), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["parameters"]["max_concurrency"] == 16
    assert main([str(tmp_path / "missing")]) == 2
