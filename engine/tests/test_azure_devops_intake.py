"""Azure DevOps intake, tested against a local bare repository.

No real Azure DevOps organization is contacted: ``azure_devops._transport`` is
replaced so the canonical https URL is fetched from a local file:// fixture.
Production keeps ``protocol.file.allow=never``.
"""

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from open_kritt_engine import azure_devops, harnesses, job_audit, job_transcripts, scan_isolation, workspace
from open_kritt_engine.repository import RepoError, normalize_repo_full, resolve_remote_head

TOKEN = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst"
BASIC = "Basic " + base64.b64encode(f":{TOKEN}".encode()).decode()
URL = "https://dev.azure.com/contoso/My%20Project/_git/api"


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture(autouse=True)
def _clear_runtime_secrets():
    yield
    with job_transcripts._RUNTIME_SECRET_LOCK:
        job_transcripts._RUNTIME_SECRET_VALUES.clear()


@pytest.fixture
def remote(tmp_path):
    """A bare 'remote' with a tag, a branch, a submodule entry, an LFS pointer and a hook-looking file."""

    work = tmp_path / "work"
    _git("init", "-q", "-b", "main", str(work))
    (work / "src").mkdir()
    (work / "src" / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (work / ".gitmodules").write_text('[submodule "vendor/lib"]\n\tpath = vendor/lib\n\turl = https://x/y\n')
    (work / "assets").mkdir()
    (work / "assets" / "big.bin").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 1234\n", encoding="utf-8"
    )
    (work / ".gitattributes").write_text("*.bin filter=lfs diff=lfs merge=lfs -text\n", encoding="utf-8")
    (work / "hooks").mkdir()
    (work / "hooks" / "post-checkout").write_text("#!/bin/sh\ntouch /tmp/never\n", encoding="utf-8")
    _git("add", ".", cwd=work)
    _git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/lib", cwd=work)
    _git("commit", "-qm", "one", cwd=work)
    first = _git("rev-parse", "HEAD", cwd=work)
    _git("tag", "-a", "v1", "-m", "v1", cwd=work)
    (work / "src" / "app.py").write_text("print('v2')\n", encoding="utf-8")
    _git("commit", "-qm", "two", "src/app.py", cwd=work)
    second = _git("rev-parse", "HEAD", cwd=work)
    bare = tmp_path / "remote.git"
    _git("clone", "-q", "--bare", str(work), str(bare))
    return {"bare": bare, "first": first, "second": second}


@pytest.fixture
def file_transport(monkeypatch, remote):
    monkeypatch.setattr(azure_devops, "_transport", lambda canonical: (f"file://{remote['bare']}", True))


@pytest.fixture
def recorded_git(monkeypatch):
    calls = []
    real_run = subprocess.run

    def run(cmd, *args, **kwargs):
        calls.append({"argv": list(cmd), "env": dict(kwargs.get("env") or {})})
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(azure_devops.subprocess, "run", run)
    return calls


def _all_text_under(root: Path) -> str:
    chunks = []
    for current, _dirs, files in os.walk(root):
        for name in files:
            path = Path(current) / name
            if not path.is_symlink():
                chunks.append(path.read_bytes().decode("utf-8", errors="replace"))
    return "\n".join(chunks)


# ------------------------------------------------------------------ URLs / allowlist


@pytest.mark.parametrize(
    "value",
    [
        URL,
        "https://contoso@dev.azure.com/contoso/My%20Project/_git/api",
        "https://contoso.visualstudio.com/My%20Project/_git/api",
        "https://contoso.visualstudio.com/DefaultCollection/My%20Project/_git/api/",
        "https://DEV.AZURE.COM/contoso/My Project/_git/api",
    ],
)
def test_accepted_urls_normalize_to_the_backend_canonical_form(value):
    assert azure_devops.parse_url(value).canonical_url == URL
    assert normalize_repo_full(value) == URL


@pytest.mark.parametrize(
    "value",
    [
        "http://dev.azure.com/contoso/p/_git/r",
        "https://user:pat@dev.azure.com/contoso/p/_git/r",
        "https://sometoken@dev.azure.com/contoso/p/_git/r",
        "https://dev.azure.com.evil.example/contoso/p/_git/r",
        "https://evil.example/dev.azure.com/contoso/p/_git/r",
        "https://dev.azure.com:444/contoso/p/_git/r",
        "https://dev.azure.com/contoso/p/_git/r?x=1",
        "https://dev.azure.com/contoso/p/_git/r#x",
        "https://dev.azure.com/contoso/../_git/r",
        "https://dev.azure.com/contoso/p%2F../_git/r",
        "https://dev.azure.com/contoso/p/_git/%2e%2e",
        "file:///tmp/x",
    ],
)
def test_unsafe_urls_are_rejected(value):
    with pytest.raises(azure_devops.AzureDevOpsError):
        azure_devops.parse_url(value)


def test_allowlist_allows_case_and_encoding_variants_and_denies_lookalikes():
    allowlist = ["contoso/My Project/api", "fabrikam/tools/*"]
    assert azure_devops.repository_allowed(URL, allowlist)
    assert azure_devops.repository_allowed("https://dev.azure.com/CONTOSO/my%20project/_git/API", allowlist)
    assert azure_devops.repository_allowed("https://dev.azure.com/fabrikam/Tools/_git/x", allowlist)
    for denied in (
        "https://dev.azure.com/contoso/My%20Project/_git/api-evil",
        "https://dev.azure.com/contoso/My%20Project2/_git/api",
        "https://dev.azure.com/contoso2/My%20Project/_git/api",
        "https://dev.azure.com/fabrikam/tools2/_git/x",
        "https://dev.azure.com.evil.example/contoso/My%20Project/_git/api",
    ):
        assert not azure_devops.repository_allowed(denied, allowlist), denied
    assert azure_devops.parse_allowlist_entry("contoso/*/*") is None
    assert azure_devops.parse_allowlist_entry("contoso/proj") is None


def test_token_is_refused_outside_the_allowlist_and_when_missing():
    stored = {"record": {}, "allowlist": ["contoso/My Project/other"]}
    with pytest.raises(azure_devops.AzureDevOpsError, match="allowlist"):
        azure_devops.token_for_repository(URL, loader=lambda: stored, decryptor=lambda record: TOKEN)
    with pytest.raises(azure_devops.AzureDevOpsError, match="No Azure DevOps token"):
        azure_devops.token_for_repository(URL, loader=lambda: None, decryptor=lambda record: TOKEN)
    stored["allowlist"] = ["contoso/my project/API"]
    assert azure_devops.token_for_repository(URL, loader=lambda: stored, decryptor=lambda record: TOKEN) == TOKEN


# ------------------------------------------------------------------ decryption


def _encrypt_with_node(key_path: Path, plaintext: str, aad: str) -> dict:
    script = r"""
const { createCipheriv, createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs');
const [keyPath, plaintext, aad] = process.argv.slice(1);
const key = Buffer.from(fs.readFileSync(keyPath, 'utf8').trim(), 'base64');
const nonce = randomBytes(12);
const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
cipher.setAAD(Buffer.from(aad));
const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
process.stdout.write(JSON.stringify({ algorithm: 'aes-256-gcm',
  keyId: createHash('sha256').update(key).digest('hex').slice(0, 16),
  nonce: nonce.toString('base64'), ciphertext: ciphertext.toString('base64'),
  authTag: cipher.getAuthTag().toString('base64') }));
"""
    out = subprocess.run(
        ["node", "-e", script, str(key_path), plaintext, aad], check=True, capture_output=True, text=True
    )
    return json.loads(out.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required for the decrypt helper")
def test_engine_decrypts_the_backend_format_and_fails_closed(tmp_path):
    key_path = tmp_path / "repository-credentials.key"
    key_path.write_text(base64.b64encode(os.urandom(32)).decode() + "\n")
    key_path.chmod(0o600)
    record = _encrypt_with_node(key_path, TOKEN, azure_devops.CREDENTIAL_AAD)
    assert TOKEN not in json.dumps(record)
    assert azure_devops.decrypt_record(record, key_path=str(key_path)) == TOKEN

    tampered = dict(record, ciphertext=base64.b64encode(b"x" * 52).decode())
    with pytest.raises(azure_devops.AzureDevOpsError, match="could not be decrypted") as tamper_error:
        azure_devops.decrypt_record(tampered, key_path=str(key_path))
    assert TOKEN not in str(tamper_error.value)

    other_key = tmp_path / "other.key"
    other_key.write_text(base64.b64encode(os.urandom(32)).decode())
    other_key.chmod(0o600)
    with pytest.raises(azure_devops.AzureDevOpsError, match="different key"):
        azure_devops.decrypt_record(record, key_path=str(other_key))

    key_path.chmod(0o644)
    with pytest.raises(azure_devops.AzureDevOpsError, match="0600"):
        azure_devops.decrypt_record(record, key_path=str(key_path))
    with pytest.raises(azure_devops.AzureDevOpsError):
        azure_devops.decrypt_record(record, key_path=str(tmp_path / "missing.key"))


# ------------------------------------------------------------------ clone hygiene


def test_checkout_exports_the_pinned_commit_without_git_metadata_or_credentials(
    tmp_path, remote, file_transport, recorded_git
):
    base = tmp_path / "cache" / "entry"
    tree, commit, report = azure_devops.checkout_to_cache(
        URL, remote["first"].upper(), str(base), token_provider=lambda url: TOKEN
    )

    assert commit == remote["first"]
    assert Path(tree, "src", "app.py").read_text() == "print('v1')\n"
    assert not Path(tree, ".git").exists()
    # Only the exported tree and the intake report remain: no git dir, config or credentials.
    assert sorted(path.name for path in base.iterdir()) == ["source-intake.json", "tree"]
    stored = _all_text_under(base)
    assert TOKEN not in stored and BASIC not in stored and "extraHeader" not in stored
    # Submodules and LFS objects are not fetched; they are reported.
    assert report["not_analysed"]["submodules"] == ["vendor/lib"]
    assert report["not_analysed"]["lfs_files"] == ["assets/big.bin"]
    assert not any(Path(tree, "vendor", "lib").iterdir()) if Path(tree, "vendor", "lib").exists() else True
    assert azure_devops.read_intake_report(tree)["commit"] == remote["first"]

    git_calls = [call for call in recorded_git if Path(call["argv"][0]).name == "git"]
    fetches = [call for call in git_calls if "fetch" in call["argv"]]
    assert fetches and fetches[0]["argv"][-1] == remote["first"] and "--depth=1" in fetches[0]["argv"]
    for call in git_calls:
        assert TOKEN not in " ".join(call["argv"])
        assert BASIC not in " ".join(call["argv"])
    env = fetches[0]["env"]
    config = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert config[f"http.file://{remote['bare']}.extraHeader"] == f"Authorization: {BASIC}"
    assert config["core.hooksPath"] == os.devnull
    assert config["credential.helper"] == ""
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_production_transport_never_allows_file_urls():
    fetch_url, allow_file = azure_devops._transport(URL)
    assert (fetch_url, allow_file) == (URL, False)
    env = azure_devops.git_environment(URL, TOKEN, home="/nonexistent")
    config = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert config["protocol.file.allow"] == "never"
    assert config["protocol.allow"] == "never"
    assert config["protocol.https.allow"] == "always"


def test_hooks_are_never_executed(tmp_path, remote, file_transport, monkeypatch):
    marker = tmp_path / "hook-ran"
    real_init = azure_devops._init_git_dir

    def init_with_malicious_hooks(git_dir, env):
        real_init(git_dir, env)
        hooks = Path(git_dir) / "hooks"
        hooks.mkdir(exist_ok=True)
        for name in ("post-checkout", "reference-transaction", "post-index-change"):
            hook = hooks / name
            hook.write_text(f"#!/bin/sh\necho {name} >> {marker}\n", encoding="utf-8")
            hook.chmod(0o755)

    monkeypatch.setattr(azure_devops, "_init_git_dir", init_with_malicious_hooks)
    azure_devops.checkout_to_cache(URL, remote["second"], str(tmp_path / "c"), token_provider=lambda url: TOKEN)
    assert not marker.exists()


def test_refused_sha_fetch_falls_back_to_a_branch_fetch(tmp_path, remote, file_transport, monkeypatch):
    real_git = azure_devops._git

    def refuse_depth(args, **kwargs):
        if "--depth=1" in args:
            raise azure_devops.AzureDevOpsError(
                "git fetch failed: Server does not allow request for unadvertised object"
            )
        return real_git(args, **kwargs)

    monkeypatch.setattr(azure_devops, "_git", refuse_depth)
    tree, commit, _ = azure_devops.checkout_to_cache(
        URL, remote["first"], str(tmp_path / "c"), token_provider=lambda url: TOKEN
    )
    assert commit == remote["first"]
    assert Path(tree, "src", "app.py").read_text() == "print('v1')\n"


def test_unpinned_or_unknown_revisions_fail_clearly(tmp_path, remote, file_transport):
    with pytest.raises(azure_devops.AzureDevOpsError, match="full 40-character"):
        azure_devops.checkout_to_cache(URL, "main", str(tmp_path / "a"), token_provider=lambda url: TOKEN)
    with pytest.raises(azure_devops.AzureDevOpsError, match="not found|failed"):
        azure_devops.checkout_to_cache(URL, "e" * 40, str(tmp_path / "b"), token_provider=lambda url: TOKEN)
    with pytest.raises(RepoError, match="pinned"):
        resolve_remote_head(URL)


def test_size_guard_reports_a_clear_error(tmp_path, remote, file_transport, monkeypatch):
    monkeypatch.setattr(azure_devops, "_tree_size_bytes", lambda root: 5 * 1024 * 1024)
    monkeypatch.setenv(azure_devops.MAX_REPO_MB_ENV, "1")
    with pytest.raises(azure_devops.AzureDevOpsError, match="above the 1 MB limit"):
        azure_devops.checkout_to_cache(URL, remote["first"], str(tmp_path / "c"), token_provider=lambda url: TOKEN)


def test_git_failure_text_is_redacted_before_it_is_raised_stored_or_logged(tmp_path, monkeypatch):
    def failing_run(cmd, *args, **kwargs):
        return subprocess.CompletedProcess(
            cmd, 128, "", f"fatal: unable to access: header Authorization: {BASIC} token={TOKEN}\n"
        )

    monkeypatch.setattr(azure_devops, "_transport", lambda canonical: (canonical, False))
    monkeypatch.setattr(azure_devops, "_init_git_dir", lambda git_dir, env: Path(git_dir).mkdir())
    monkeypatch.setattr(azure_devops.subprocess, "run", failing_run)
    with pytest.raises(azure_devops.AzureDevOpsError) as caught:
        azure_devops.checkout_to_cache(URL, "a" * 40, str(tmp_path / "c"), token_provider=lambda url: TOKEN)
    message = str(caught.value)
    assert TOKEN not in message
    assert BASIC.split(" ", 1)[1] not in message

    # Once decrypted, the token and its Basic forms are known to every redaction layer.
    azure_devops.token_for_repository(
        URL, loader=lambda: {"record": {}, "allowlist": ["contoso/My Project/api"]}, decryptor=lambda r: TOKEN
    )
    leaked = f"clone failed: Authorization: {BASIC} ({TOKEN}) {BASIC.split(' ', 1)[1]}"
    for redacted in (
        job_transcripts.redact_secrets(leaked),
        job_transcripts.redact_runtime_secrets(leaked),
        job_audit.sanitize_error_message(leaked),
        json.dumps(job_transcripts.redact_json_secrets({"error": leaked})),
    ):
        assert TOKEN not in redacted
        assert BASIC.split(" ", 1)[1] not in redacted
    assert TOKEN in job_transcripts.secret_values_from_env({})


# ------------------------------------------------------------------ workspace + runner isolation


def _scan(commit: str, repo_full: str = URL) -> dict:
    return {"id": 77, "repo_kind": "remote", "repo_full": repo_full, "commit_sha": commit, "dependencies": []}


def test_ado_workspace_has_files_only_and_the_runner_gets_no_token(tmp_path, remote, file_transport, monkeypatch):
    monkeypatch.setattr(azure_devops, "token_for_repository", lambda url: TOKEN)
    job_transcripts.register_runtime_secret(TOKEN, BASIC)
    data_dir = tmp_path / "engine-data"
    monkeypatch.setenv("ENGINE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ENGINE_DOCKER_DATA_DIR_HOST", str(tmp_path / "host-engine-data"))
    monkeypatch.setenv("ENGINE_SCAN_RUNNER_IMAGE", "runner-image")
    monkeypatch.setattr(harnesses.shutil, "which", lambda name, path=None: {"docker": "docker"}.get(name))

    prepared = workspace.prepare_dependency_workspace(
        data_dir=str(data_dir),
        checkout_cache_dir=str(tmp_path / "checkout-cache"),
        metadata_id=41,
        scan=_scan(remote["second"]),
        harness_name="codex",
        model_provider="codex",
    )
    repo_dir = Path(prepared.repo_dir)
    assert prepared.checked_out_commit == remote["second"]
    assert Path(repo_dir, "src", "app.py").read_text() == "print('v2')\n"
    assert not any(part == ".git" for path in repo_dir.rglob("*") for part in path.parts)
    assert prepared.manifest["primary"]["commit"] == remote["second"]
    assert prepared.manifest["primary"]["source_intake"]["not_analysed"]["submodules"] == ["vendor/lib"]

    job_root = Path(prepared.workspace.root_dir)
    on_disk = _all_text_under(job_root)
    assert TOKEN not in on_disk and BASIC not in on_disk and "extraHeader" not in on_disk
    assert all(TOKEN not in value and BASIC not in value for value in prepared.workspace.env.values())
    assert not any(key.startswith("GIT_CONFIG") for key in prepared.workspace.env)

    monkeypatch.setenv("ENGINE_SCAN_EGRESS_MODE", "proxy")
    policy = harnesses.codex_egress_policy("codex")
    ado_cmd = harnesses._scan_docker_command(
        ["codex", "exec"], str(repo_dir), prepared.workspace.env, egress_policy=policy
    )
    joined = "\n".join(ado_cmd)
    assert TOKEN not in joined and BASIC not in joined and BASIC.split(" ", 1)[1] not in joined
    assert "GIT_CONFIG" not in joined and "extraHeader" not in joined and "dev.azure.com" not in joined
    mounts = [ado_cmd[i + 1] for i, arg in enumerate(ado_cmd) if arg == "--mount"]
    assert all("secret-keys" not in mount and "credentials" not in mount for mount in mounts)

    # The runner's egress is selected by the model provider only, not by the source.
    github_like = tmp_path / "engine-data" / "jobs" / "metadata-42" / "workspace"
    github_like.mkdir(parents=True)
    github_cmd = harnesses._scan_docker_command(
        ["codex", "exec"], str(github_like), prepared.workspace.env, egress_policy=policy
    )
    egress = scan_isolation.scan_runner_egress_docker_args(policy)
    assert egress and _contains(ado_cmd, egress) and _contains(github_cmd, egress)
    assert _network_args(ado_cmd)[0] == _network_args(github_cmd)[0] == "--network"


def _contains(cmd: list[str], sub: list[str]) -> bool:
    return any(cmd[i : i + len(sub)] == sub for i in range(len(cmd) - len(sub) + 1))


def _network_args(cmd: list[str]) -> list[str]:
    index = cmd.index("--network")
    return cmd[index : index + 2]


def test_load_stored_credential_strips_prisma_schema_parameter(monkeypatch):
    """The engine's DATABASE_URL carries Prisma's ?schema=, which libpq rejects."""
    import sys
    import types

    seen = {}

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, *_args):
            return types.SimpleNamespace(fetchone=lambda: None)

    def connect(url, **_kwargs):
        seen["url"] = url
        return _Conn()

    fake = types.SimpleNamespace(connect=connect, Error=Exception)
    monkeypatch.setitem(sys.modules, "psycopg", fake)
    assert azure_devops.load_stored_credential("postgresql://u:p@db:5432/x?schema=public&sslmode=disable") is None
    assert seen["url"] == "postgresql://u:p@db:5432/x?sslmode=disable"
