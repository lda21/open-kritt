"""Gemini CLI harness for Google subscription logins (see subscription_providers.py)."""

from __future__ import annotations

import json
import os
from typing import Any

from . import scan_isolation, subscription_providers
from .harnesses import (
    HarnessError,
    HarnessResult,
    _base_env,
    _classified_harness_error,
    _parse_json_text,
    _process_output,
    _run_process,
    _scan_docker_command,
    normalize_model_provider,
)

HARNESS = subscription_providers.GEMINI_HARNESS
PROVIDER = subscription_providers.GEMINI_PROVIDER


def _gemini_executable(env: dict[str, str]) -> str:
    # The runner image provides the pinned CLI on PATH; the path is resolved inside the container.
    return env.get("GEMINI_CLI_BIN") or os.getenv("GEMINI_CLI_BIN") or "gemini"


def gemini_command(executable: str, *, model: str, policy_path: str) -> list[str]:
    return [
        executable,
        "--prompt",
        subscription_providers.HARNESS_INSTRUCTION,
        "--output-format",
        "json",
        "--model",
        model,
        "--approval-mode",
        "default",
        "--admin-policy",
        policy_path,
    ]


class GeminiHarness:
    name = HARNESS

    def __init__(
        self,
        timeout_seconds: int,
        model_provider: str | None = None,
        runner_memory_mb: int = 0,
        runner_memory_reservation_mb: int = 0,
    ):
        self.timeout_seconds = timeout_seconds
        self.model_provider = model_provider
        self.runner_memory_mb = max(0, int(runner_memory_mb))
        self.runner_memory_reservation_mb = max(0, int(runner_memory_reservation_mb))

    def _preflight(self, message: str, code: str = "configuration_error") -> HarnessError:
        error = HarnessError(message, code=code, public_message=message, harness=HARNESS)
        error.preflight = True
        return error

    def run(
        self,
        *,
        prompt: str,
        schema: dict[str, Any],
        repo_dir: str,
        model: str,
        thinking_effort: str | None = None,
        env: dict[str, str] | None = None,
        allow_tools: bool = True,
        runner_image: str | None = None,
    ) -> HarnessResult:
        if not allow_tools:
            raise self._preflight("The Gemini CLI harness does not support isolated tool-free generation.")
        if normalize_model_provider(self.model_provider) != PROVIDER:
            raise self._preflight("The Gemini CLI harness only runs with a Google (Gemini CLI) account.")
        actual_env = dict(env or _base_env())
        home = actual_env.get("HOME")
        if not subscription_providers.has_login_material(PROVIDER, home):
            raise self._preflight(
                "The Google login for this job has no credentials; sign the account in again in Accounts.",
                code="auth_failed",
            )
        policy_path = str(subscription_providers.gemini_admin_policy_path(home))
        cmd = gemini_command(_gemini_executable(actual_env), model=model, policy_path=policy_path)
        # Always enforced, not only when scan web tools are switched off: the runner
        # never starts without the canonical read-only policy.
        if not scan_isolation.gemini_command_restricts_tools(cmd):
            raise self._preflight("The Gemini CLI read-only tool policy is missing or was changed; nothing was sent.")
        scan_isolation.require_provider_egress_proxy(PROVIDER, harness=HARNESS)
        cmd = _scan_docker_command(
            cmd,
            repo_dir,
            actual_env,
            runner_image=runner_image,
            memory_limit_mb=self.runner_memory_mb,
            memory_reservation_mb=self.runner_memory_reservation_mb,
            egress_policy=PROVIDER,
            extra_container_env=subscription_providers.GEMINI_CONTAINER_ENV,
            workspace_readonly=True,
        )
        proc = _run_process(cmd, prompt, repo_dir, self.timeout_seconds, env=actual_env)
        process_output = _process_output(proc)
        response, usage, error_text = subscription_providers.parse_gemini_json(proc.stdout)
        if error_text and not response:
            raise _classified_harness_error(
                error_text, harness=HARNESS, exit_code=proc.returncode, output_artifact=process_output
            )
        try:
            if response is None:
                raise HarnessError("Gemini CLI returned no response text")
            payload = _parse_json_text(response, schema)
        except (HarnessError, json.JSONDecodeError) as exc:
            safety = subscription_providers.classify_output(response or proc.stdout or "", HARNESS)
            if safety == "cyber_safety_blocked":
                raise _classified_harness_error(
                    response or proc.stdout or "", harness=HARNESS, output_artifact=process_output
                ) from exc
            raise HarnessError(
                "Gemini CLI did not return a usable structured response.",
                output=process_output,
                code="invalid_output",
                harness=HARNESS,
                usage=usage,
            ) from exc
        usage = {**(usage or {}), "model_provider": PROVIDER}
        if thinking_effort:
            usage["thinking_effort"] = thinking_effort
        return HarnessResult(payload=payload, usage=usage, output=process_output)
