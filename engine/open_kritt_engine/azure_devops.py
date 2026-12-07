"""Azure DevOps (Azure Repos, git over HTTPS) source intake.

Only the engine process talks to Azure DevOps, and only to ``dev.azure.com``:
legacy ``{org}.visualstudio.com`` URLs are stored as the canonical
``dev.azure.com`` URL by the backend and again here. The scan runner never
connects to Azure DevOps and never receives the token, a ``.git`` directory or
any git configuration: it gets an exported copy of the selected commit's files.

The Personal Access Token is stored encrypted (AES-256-GCM) in
``workflows.repository_credentials`` together with a repository allowlist. It is
decrypted in memory only for the fetch, after the allowlist check, by a small
Node helper (``secret_box_decrypt.mjs``; the engine has no Python AES-GCM
dependency). Git receives it only as an ``http.<url>.extraHeader`` Basic header
through ``GIT_CONFIG_COUNT``/``GIT_CONFIG_KEY_n``/``GIT_CONFIG_VALUE_n``: never
on the command line, in a remote URL or in a config file. The URL rules match
``backend/src/lib/azureDevOps.js``; keep both in sync.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from .job_transcripts import REDACTED, register_runtime_secret

LOGGER = logging.getLogger("open_kritt_engine.azure_devops")

PROVIDER = "azure-devops"
HOST = "dev.azure.com"
CREDENTIAL_AAD = "open-kritt/repository-credential/azure-devops/v1"
KEY_PATH_ENV = "OPEN_KRITT_REPOSITORY_CREDENTIAL_KEY_PATH"
DEFAULT_KEY_PATH = "/run/open-kritt-secrets/secret-keys/repository-credentials.key"
MAX_REPO_MB_ENV = "ENGINE_AZURE_DEVOPS_MAX_REPO_MB"
FETCH_TIMEOUT_ENV = "ENGINE_AZURE_DEVOPS_FETCH_TIMEOUT_SECONDS"
DEFAULT_MAX_REPO_MB = 2048
DEFAULT_FETCH_TIMEOUT_SECONDS = 900
LOCAL_GIT_TIMEOUT_SECONDS = 300
MAX_REPORTED_PATHS = 200
INTAKE_REPORT_FILENAME = "source-intake.json"
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ORG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$")
_LEGACY_HOST_RE = re.compile(r"^([a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?)\.visualstudio\.com$")
_URL_RE = re.compile(
    r"^https://(?:(?P<user>[^@/?#\s]*)@)?(?P<host>[^/?#:@\s]+)(?::(?P<port>[^/?#]*))?(?P<path>/[^?#]*)?"
    r"(?P<query>\?[^#]*)?(?P<fragment>#.*)?$",
    re.I,
)
_NAME_EDGE_PUNCTUATION = set("_()&'!~^@-")
_NAME_INNER_PUNCTUATION = _NAME_EDGE_PUNCTUATION | {" ", "."}
_MAX_NAME_LENGTH = 256
_LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/v1"
_GIT_ENV_PASSTHROUGH = (
    "PATH",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GIT_SSL_CAINFO",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)
_DECRYPT_SCRIPT = Path(__file__).with_name("secret_box_decrypt.mjs")


class AzureDevOpsError(RuntimeError):
    """A clear, already-redacted Azure DevOps intake error."""


@dataclass(frozen=True)
class AzureRepository:
    organization: str
    project: str
    repository: str
    canonical_url: str

    @property
    def display(self) -> str:
        return f"{self.organization}/{self.project}/{self.repository}"


# ------------------------------------------------------------------ URLs


def _encode(value: str) -> str:
    return quote(value, safe="")


def _decode(segment: str) -> str | None:
    if re.search(r"%(?![0-9A-Fa-f]{2})", segment):
        return None
    try:
        return unicodedata.normalize("NFC", unquote(segment, errors="strict"))
    except UnicodeDecodeError:
        return None


def _name_char_ok(character: str, *, edge: bool) -> bool:
    if character.isalnum() or unicodedata.category(character).startswith("M"):
        return True
    return character in (_NAME_EDGE_PUNCTUATION if edge else _NAME_INNER_PUNCTUATION)


def valid_name(value: str | None) -> bool:
    if not isinstance(value, str) or not value or len(value) > _MAX_NAME_LENGTH:
        return False
    if not (_name_char_ok(value[0], edge=True) and _name_char_ok(value[-1], edge=True)):
        return False
    return all(_name_char_ok(character, edge=False) for character in value[1:-1])


def valid_organization(value: str | None) -> bool:
    return isinstance(value, str) and bool(_ORG_RE.fullmatch(value))


def looks_like_azure_devops_url(value: Any) -> bool:
    raw = str(value or "").strip().lower()
    return "dev.azure.com" in raw or ".visualstudio.com" in raw


def parse_url(value: Any) -> AzureRepository:
    raw = str(value or "").strip()
    if not raw:
        raise AzureDevOpsError("A repository URL is required.")
    if len(raw) > 2048 or any(unicodedata.category(ch) == "Cc" for ch in raw) or "\\" in raw:
        raise AzureDevOpsError("The repository URL contains invalid characters.")
    if not raw.lower().startswith("https://"):
        raise AzureDevOpsError("Use an https:// Azure DevOps URL.")
    match = _URL_RE.match(raw)
    if not match:
        raise AzureDevOpsError("Use https://dev.azure.com/{organization}/{project}/_git/{repository}.")
    if match.group("query") is not None or match.group("fragment") is not None:
        raise AzureDevOpsError("Remove the query string or fragment from the repository URL.")
    if match.group("port") is not None:
        raise AzureDevOpsError("Remove the port from the repository URL.")
    host = match.group("host").lower()
    segments = (match.group("path") or "").split("/")[1:]
    if segments and segments[-1] == "":
        segments = segments[:-1]
    if any(segment == "" for segment in segments):
        raise AzureDevOpsError("The repository URL path is malformed.")
    decoded = [_decode(segment) for segment in segments]
    if any(segment is None for segment in decoded):
        raise AzureDevOpsError("The repository URL has invalid percent-encoding.")
    if any(segment in {".", ".."} or "/" in segment or "\\" in segment for segment in decoded):
        raise AzureDevOpsError("The repository URL must not contain path traversal.")
    if host == HOST:
        organization = decoded.pop(0) if decoded else ""
    else:
        legacy = _LEGACY_HOST_RE.fullmatch(host)
        if not legacy:
            raise AzureDevOpsError("Azure DevOps URLs must use dev.azure.com or {organization}.visualstudio.com.")
        organization = legacy.group(1)
        if len(decoded) == 4 and decoded[0].lower() == "defaultcollection":
            decoded.pop(0)
    user = match.group("user")
    if user is not None and (":" in user or (_decode(user) or "").lower() != organization.lower()):
        raise AzureDevOpsError(
            "Remove credentials from the repository URL. Set the Azure DevOps token in Settings instead."
        )
    if not valid_organization(organization):
        raise AzureDevOpsError("The Azure DevOps organization name is invalid.")
    if len(decoded) == 3 and decoded[1] == "_git":
        project, repository = decoded[0], decoded[2]
    elif len(decoded) == 2 and decoded[0] == "_git":
        project = repository = decoded[1]
    else:
        raise AzureDevOpsError("Use https://dev.azure.com/{organization}/{project}/_git/{repository}.")
    if not valid_name(project):
        raise AzureDevOpsError("The Azure DevOps project name is invalid.")
    if not valid_name(repository):
        raise AzureDevOpsError("The Azure DevOps repository name is invalid.")
    canonical = f"https://{HOST}/{_encode(organization)}/{_encode(project)}/_git/{_encode(repository)}"
    return AzureRepository(organization, project, repository, canonical)


def is_azure_devops_url(value: Any) -> bool:
    try:
        parse_url(value)
    except AzureDevOpsError:
        return False
    return True


def cache_name(value: Any) -> str:
    """A filesystem-safe, collision-resistant directory name for a repository."""

    repo = parse_url(value)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{repo.organization}__{repo.project}__{repo.repository}").strip("._-")
    digest = hashlib.sha256(repo.canonical_url.lower().encode("utf-8")).hexdigest()[:10]
    return f"ado__{safe[:120]}-{digest}"


# ------------------------------------------------------------------ allowlist


def _fold(value: str) -> str:
    return unicodedata.normalize("NFC", value).lower()


def parse_allowlist_entry(value: Any) -> tuple[str, str, str] | None:
    raw = str(value or "").strip()
    if not raw or "://" in raw or any(ch in raw for ch in "\\?#") or len(raw) > 3 * _MAX_NAME_LENGTH + 2:
        return None
    parts = raw.split("/")
    if len(parts) != 3:
        return None
    organization, project, repository = (_decode(part.strip()) for part in parts)
    if not valid_organization(organization) or not valid_name(project):
        return None
    if repository != "*" and not valid_name(repository):
        return None
    return organization, project, repository


def repository_allowed(url: Any, allowlist: Any) -> bool:
    try:
        repo = parse_url(url)
    except AzureDevOpsError:
        return False
    if not isinstance(allowlist, list):
        return False
    for value in allowlist:
        entry = parse_allowlist_entry(value)
        if entry is None:
            continue
        organization, project, repository = entry
        if _fold(organization) != _fold(repo.organization) or _fold(project) != _fold(repo.project):
            continue
        if repository == "*" or _fold(repository) == _fold(repo.repository):
            return True
    return False


# ------------------------------------------------------------------ credential


def load_stored_credential(database_url: str | None = None) -> dict[str, Any] | None:
    """Read the encrypted credential row (no decryption)."""

    import psycopg

    url = database_url or os.getenv("DATABASE_URL")
    if not url:
        raise AzureDevOpsError("DATABASE_URL is not set, so the Azure DevOps token cannot be read.")
    from .config import psycopg_database_url

    try:
        with psycopg.connect(psycopg_database_url(url), connect_timeout=10) as conn:
            row = conn.execute(
                "SELECT algorithm, key_id, nonce, ciphertext, auth_tag, allowlist "
                "FROM workflows.repository_credentials WHERE provider = %s",
                (PROVIDER,),
            ).fetchone()
    except psycopg.Error as exc:
        raise AzureDevOpsError("The stored Azure DevOps token could not be read from the database.") from exc
    if row is None:
        return None
    algorithm, key_id, nonce, ciphertext, auth_tag, allowlist = row
    return {
        "record": {
            "algorithm": algorithm,
            "keyId": key_id,
            "nonce": nonce,
            "ciphertext": ciphertext,
            "authTag": auth_tag,
        },
        "allowlist": allowlist if isinstance(allowlist, list) else [],
    }


def decrypt_record(record: dict[str, Any], *, key_path: str | None = None) -> str:
    """Decrypt with Node's built-in AES-256-GCM; the plaintext stays in memory."""

    node = shutil.which("node")
    if not node:
        raise AzureDevOpsError("Node.js is required in the engine image to decrypt the Azure DevOps token.")
    payload = json.dumps(
        {
            "keyPath": key_path or os.getenv(KEY_PATH_ENV) or DEFAULT_KEY_PATH,
            "aad": CREDENTIAL_AAD,
            "record": record,
        }
    )
    try:
        proc = subprocess.run(
            [node, str(_DECRYPT_SCRIPT)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AzureDevOpsError("The Azure DevOps token could not be decrypted.") from exc
    if proc.returncode != 0 or not proc.stdout:
        reason = (proc.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
        raise AzureDevOpsError(
            f"The stored Azure DevOps token could not be decrypted ({reason[0][:200]}). "
            "Enter the token again in Settings."
        )
    return proc.stdout


def basic_auth_value(token: str) -> str:
    return "Basic " + base64.b64encode(f":{token}".encode()).decode("ascii")


def token_for_repository(
    url: str,
    *,
    loader: Callable[[], dict[str, Any] | None] = load_stored_credential,
    decryptor: Callable[[dict[str, Any]], str] = decrypt_record,
) -> str:
    """The decrypted token for one allowlisted repository; fails closed otherwise."""

    stored = loader()
    if not stored:
        raise AzureDevOpsError("No Azure DevOps token is configured. Add one in Settings → Azure DevOps.")
    if not repository_allowed(url, stored.get("allowlist")):
        raise AzureDevOpsError(
            "This repository is not on the Azure DevOps allowlist. "
            "Add organization/project/repository in Settings → Azure DevOps."
        )
    token = decryptor(stored["record"])
    # Every redaction layer (errors, audit events, transcripts, stored results,
    # prompts) now knows the token and its Basic header form.
    register_runtime_secret(token, basic_auth_value(token), basic_auth_value(token).split(" ", 1)[1])
    return token


# ------------------------------------------------------------------ git


def redact(text: str, token: str | None) -> str:
    value = str(text or "")
    if token:
        header = basic_auth_value(token)
        for secret in sorted({token, header, header.split(" ", 1)[1]}, key=len, reverse=True):
            value = value.replace(secret, REDACTED)
    value = re.sub(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)\S+", r"\1" + REDACTED, value)
    return re.sub(r"(?i)\b(https?://[^\s/:@]+:)[^\s@/]+@", r"\1" + REDACTED + "@", value)


def git_environment(
    fetch_url: str,
    token: str | None,
    *,
    home: str,
    allow_file_protocol: bool = False,
) -> dict[str, str]:
    env = {key: value for key in _GIT_ENV_PASSTHROUGH if (value := os.environ.get(key))}
    config = [
        ("credential.helper", ""),
        ("core.hooksPath", os.devnull),
        ("core.fsmonitor", "false"),
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("protocol.file.allow", "always" if allow_file_protocol else "never"),
        ("http.followRedirects", "false"),
        ("submodule.recurse", "false"),
        ("fetch.recurseSubmodules", "false"),
    ]
    if token:
        config.append((f"http.{fetch_url}.extraHeader", f"Authorization: {basic_auth_value(token)}"))
    env.update(
        {
            "HOME": home,
            "XDG_CONFIG_HOME": home,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GCM_INTERACTIVE": "never",
            "GIT_CONFIG_COUNT": str(len(config)),
        }
    )
    for index, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return env


def _transport(canonical_url: str) -> tuple[str, bool]:
    """Where to fetch from and whether file:// is allowed. Production: the
    canonical https URL, file:// never. Tests replace this function only."""

    return canonical_url, False


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, "") or default))
    except ValueError:
        return default


def _git(args: list[str], *, env: dict[str, str], token: str | None, timeout: int, cwd: str | None = None) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AzureDevOpsError(f"git {args[0]} timed out after {timeout} seconds.") from exc
    if proc.returncode != 0:
        detail = redact((proc.stderr or proc.stdout or "").strip(), token)[-1500:]
        if re.search(
            r"authentication failed|could not read username|\b401\b|\b403\b|terminal prompts disabled", detail, re.I
        ):
            raise AzureDevOpsError(
                "Azure DevOps rejected the token for this repository "
                f"(check that it is valid, not expired, and has Code: Read): {detail}"
            )
        raise AzureDevOpsError(f"git {args[0]} failed: {detail or 'unknown error'}")
    return proc.stdout


def _tree_size_bytes(root: Path) -> int:
    total = 0
    for current, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            try:
                total += (Path(current) / name).lstat().st_size
            except OSError:
                continue
    return total


def _check_size(root: Path, limit_mb: int, what: str) -> None:
    size = _tree_size_bytes(root)
    if size > limit_mb * 1024 * 1024:
        raise AzureDevOpsError(
            f"The Azure DevOps {what} is {size // (1024 * 1024)} MB, above the {limit_mb} MB limit "
            f"({MAX_REPO_MB_ENV}). Raise the limit or scan a smaller repository."
        )


def _init_git_dir(git_dir: Path, env: dict[str, str]) -> None:
    # No template: no sample hooks or other template files.
    _git(["init", "--quiet", "--bare", "--template=", str(git_dir)], env=env, token=None, timeout=60)


def _submodule_paths(git_dir: Path, commit: str, env: dict[str, str]) -> list[str]:
    output = _git(
        ["--git-dir", str(git_dir), "ls-tree", "-r", "-z", "--full-tree", commit],
        env=env,
        token=None,
        timeout=LOCAL_GIT_TIMEOUT_SECONDS,
    )
    paths = []
    for entry in output.split("\0"):
        meta, _, path = entry.partition("\t")
        if meta.startswith("160000 commit "):
            paths.append(path)
    return sorted(paths)


def _lfs_pointer_paths(tree: Path) -> list[str]:
    paths = []
    for current, dirs, files in os.walk(tree, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            path = Path(current) / name
            try:
                if path.is_symlink() or path.stat().st_size > 1024:
                    continue
                with open(path, "rb") as handle:
                    if handle.read(len(_LFS_POINTER_PREFIX)) == _LFS_POINTER_PREFIX:
                        paths.append(str(path.relative_to(tree)))
            except OSError:
                continue
    return paths


def checkout_to_cache(
    repo_url: str,
    commit_sha: str,
    cache_base: str,
    *,
    token_provider: Callable[[str], str] | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Fetch one commit and export its files (no ``.git``) under ``cache_base``.

    Returns ``(tree_dir, commit, intake_report)``. The temporary git directory
    is deleted afterwards, so nothing kept on disk holds a remote URL, config
    or credential.
    """

    repo = parse_url(repo_url)
    commit = str(commit_sha or "").strip().lower()
    if not FULL_SHA_RE.fullmatch(commit):
        raise AzureDevOpsError(
            "Azure DevOps scans must be pinned to a full 40-character commit SHA. "
            "Create the scan from the web UI, which resolves the branch or tag first."
        )
    token = (token_provider or token_for_repository)(repo.canonical_url)
    fetch_url, allow_file = _transport(repo.canonical_url)
    limit_mb = _int_env(MAX_REPO_MB_ENV, DEFAULT_MAX_REPO_MB)
    fetch_timeout = _int_env(FETCH_TIMEOUT_ENV, DEFAULT_FETCH_TIMEOUT_SECONDS)
    base = Path(cache_base)
    base.mkdir(parents=True, exist_ok=True)
    tree = base / "tree"
    if tree.exists():
        shutil.rmtree(tree)

    with tempfile.TemporaryDirectory(prefix=".ado-git-", dir=base) as work:
        home = Path(work) / "home"
        home.mkdir(mode=0o700)
        git_dir = Path(work) / "repo.git"
        env = git_environment(fetch_url, token, home=str(home), allow_file_protocol=allow_file)
        _init_git_dir(git_dir, env)
        fetch = ["--git-dir", str(git_dir), "fetch", "--quiet", "--no-tags", "--no-recurse-submodules"]
        try:
            _git([*fetch, "--depth=1", fetch_url, commit], env=env, token=token, timeout=fetch_timeout)
        except AzureDevOpsError as exc:
            if "rejected the token" in str(exc):
                raise
            LOGGER.info("shallow fetch of %s@%s refused; fetching branches instead: %s", repo.display, commit, exc)
            _git(
                [*fetch, fetch_url, "+refs/heads/*:refs/remotes/origin/*"],
                env=env,
                token=token,
                timeout=fetch_timeout,
            )
        try:
            _git(
                ["--git-dir", str(git_dir), "cat-file", "-e", f"{commit}^{{commit}}"],
                env=env,
                token=None,
                timeout=60,
            )
        except AzureDevOpsError as exc:
            raise AzureDevOpsError(f"Commit {commit} was not found in {repo.display}.") from exc
        _check_size(git_dir, limit_mb, "repository download")
        tree.mkdir()
        _git(
            ["--git-dir", str(git_dir), "--work-tree", str(tree), "checkout", "--quiet", "--detach", "--force", commit],
            env=env,
            token=None,
            timeout=LOCAL_GIT_TIMEOUT_SECONDS,
        )
        submodules = _submodule_paths(git_dir, commit, env)
    _check_size(tree, limit_mb, "checkout")
    lfs_files = _lfs_pointer_paths(tree)
    report = {
        "provider": PROVIDER,
        "repository": repo.display,
        "url": repo.canonical_url,
        "commit": commit,
        "not_analysed": {
            "submodules": submodules[:MAX_REPORTED_PATHS],
            "submodule_count": len(submodules),
            "lfs_files": lfs_files[:MAX_REPORTED_PATHS],
            "lfs_file_count": len(lfs_files),
        },
    }
    if submodules or lfs_files:
        LOGGER.warning(
            "Azure DevOps %s@%s: %s submodule(s) and %s Git LFS file(s) are not analysed (not fetched)",
            repo.display,
            commit,
            len(submodules),
            len(lfs_files),
        )
    (base / INTAKE_REPORT_FILENAME).write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    return str(tree), commit, report


def read_intake_report(tree_dir: str) -> dict[str, Any] | None:
    try:
        value = json.loads((Path(tree_dir).parent / INTAKE_REPORT_FILENAME).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None
