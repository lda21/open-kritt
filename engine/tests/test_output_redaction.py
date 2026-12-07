"""Secret redaction of stored model output (findings, step results, post-scripts, error artifacts)."""

import json
from types import SimpleNamespace

import pytest

from open_kritt_engine.harnesses import HarnessOutput
from open_kritt_engine.job_transcripts import REDACTED, redact_json_secrets, redact_secrets
from open_kritt_engine.model_output_artifacts import record_model_error_output

# Obviously fake values, assembled at runtime so no credential-shaped literal sits in the file.
FAKE_PASSWORD = "Fake" + "Pass" + "word-123!"
FAKE_ACCOUNT_KEY = "RkFLRS1L" + "RVktTk9U" + "LVJFQUw=" * 2
FAKE_SAS_SIG = "FAKEsig" + "0000" * 6 + "%3D"


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        (f"Server=db;Database=app;User Id=sa;Password={FAKE_PASSWORD};Encrypt=true", "User Id=sa;Password=[REDACTED];"),
        (f"Host=localhost;Username=app;Pwd={FAKE_PASSWORD}", "Username=app;Pwd=[REDACTED]"),
        (
            f"DefaultEndpointsProtocol=https;AccountName=fakeacct;AccountKey={FAKE_ACCOUNT_KEY};EndpointSuffix=x",
            "AccountName=fakeacct;AccountKey=[REDACTED];EndpointSuffix=x",
        ),
        (
            f"Endpoint=sb://ns.example.invalid/;SharedAccessKeyName=Root;SharedAccessKey={FAKE_ACCOUNT_KEY}",
            "SharedAccessKeyName=Root;SharedAccessKey=[REDACTED]",
        ),
        (
            f"https://acct.example.invalid/c/f?sv=2022-11-02&sp=r&sig={FAKE_SAS_SIG}",
            "sv=2022-11-02&sp=r&sig=[REDACTED]",
        ),
        (f"postgres://app:{FAKE_PASSWORD}@db:5432/app", "postgres://app:[REDACTED]@db:5432/app"),
        (f"postgresql://app:{FAKE_PASSWORD}@localhost/db", "postgresql://app:[REDACTED]@localhost/db"),
        (f"mssql://sa:{FAKE_PASSWORD}@sql.example.invalid", "mssql://sa:[REDACTED]@sql.example.invalid"),
        (f'"AdminPassword": "{FAKE_PASSWORD}"', '"AdminPassword": "[REDACTED]"'),
    ],
)
def test_connection_string_sas_and_settings_secrets_are_masked_keeping_the_key(text, kept):
    redacted = redact_secrets(text)

    assert FAKE_PASSWORD not in redacted
    assert FAKE_ACCOUNT_KEY not in redacted
    assert FAKE_SAS_SIG not in redacted
    assert kept in redacted


@pytest.mark.parametrize(
    "text",
    [
        "user.Password = hashedPassword;",
        'var pwd = Request.Form["pwd"];',
        "Password=${DB_PASSWORD};",
        "Password={0};Pwd=<secret>;AccountKey=%s",
        '"password": "{{password}}"',
        "The password field is validated; the sig is computed with HMAC.",
        "sig=short",
        "PasswordHash=column; PasswordPolicy=Strict",
        "See appsettings.json line 12, key ConnectionStrings:Default.",
        "Use the ORM's parameterised query API instead of string concatenation.",
    ],
)
def test_ordinary_text_and_placeholders_are_not_masked(text):
    assert redact_secrets(text) == text


def test_json_redaction_keeps_structure_location_and_key_names():
    finding = {
        "file_path": "src/Api/appsettings.json",
        "line": 12,
        "exploitable": True,
        "explanation": f"ConnectionStrings:Default contains Server=db;Password={FAKE_PASSWORD};",
        "trigger_flow": ["read config", f"postgres://app:{FAKE_PASSWORD}@db/app"],
        "nested": {"key_name": "ConnectionStrings:Default"},
    }

    redacted = redact_json_secrets(finding)

    assert FAKE_PASSWORD not in json.dumps(redacted)
    assert redacted["file_path"] == finding["file_path"]
    assert redacted["line"] == 12
    assert redacted["exploitable"] is True
    assert redacted["nested"] == finding["nested"]
    assert redacted["explanation"].endswith(f"Password={REDACTED};")
    assert finding["explanation"].endswith(f"Password={FAKE_PASSWORD};")  # input is not mutated


def test_json_redaction_masks_literal_environment_secret_values():
    value = "job-env-" + "Zx9Qw8Er7Ty6" * 2
    assert redact_json_secrets({"note": f"saw {value}"}, secret_values=[value]) == {"note": f"saw {REDACTED}"}


def test_model_error_artifacts_are_redacted(tmp_path):
    output = HarnessOutput(
        stdout=f"Password={FAKE_PASSWORD};",
        stderr=f"postgres://app:{FAKE_PASSWORD}@db/app",
        files={"last-message.txt": f"sig={FAKE_SAS_SIG}"},
        returncode=1,
    )

    artifact = record_model_error_output(
        str(tmp_path), scan_id=1, metadata_id=2, attempt=1, error=f"bad output Pwd={FAKE_PASSWORD}", output=output
    )

    assert artifact
    contents = "".join(
        path.read_text(encoding="utf-8")
        for path in sorted((tmp_path / "model-error-outputs").rglob("*"))
        if path.is_file()
    )
    assert FAKE_PASSWORD not in contents
    assert FAKE_SAS_SIG not in contents
    assert REDACTED in contents


def test_worker_stores_redacted_step_results(monkeypatch, tmp_path):
    from test_job_audit import VALID, ScriptedHarness, run_step

    runtime = tmp_path / "engine-runtime.env"
    runtime.write_text("ENGINE_RETRY_COUNT=0\nENGINE_CYBER_SAFETY_RETRY_COUNT=0\n", encoding="utf-8")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(runtime))
    payload = {**VALID, "results": [{"thing": f"Server=db;Password={FAKE_PASSWORD};"}]}

    db = run_step(monkeypatch, tmp_path, ScriptedHarness([payload]))

    assert db.step_results[0]["json_answer"] == {"thing": f"Server=db;Password={REDACTED};"}


def test_post_script_output_is_redacted_before_it_is_stored(monkeypatch):
    from open_kritt_engine import post_processing

    stored = {}

    class Conn:
        def execute(self, sql, _params=None):
            rows = [{"id": 5, "name": "Note", "content": "x", "output_format": '{"note":"string"}'}]
            if "post_scripts" in sql:
                return SimpleNamespace(fetchall=lambda: rows)
            return SimpleNamespace(fetchone=lambda: {"id": 9, "json_answer": {}})

        def commit(self):
            pass

    class Db:
        def connect(self):
            from contextlib import nullcontext

            return nullcontext(Conn())

        def load_scan(self, _conn, _scan_id):
            return {
                "id": 1,
                "workflow_id": 2,
                "status": "post_processing",
                "configuration": {"post_script_ids": [5]},
            }

        def claim_post_process_metadata(self, _conn, **_kwargs):
            return 3

        def upsert_vulnerability_enrichment(self, _conn, **kwargs):
            stored["result"] = kwargs["result"]

        def update_post_process_metadata(self, _conn, _metadata_id, **kwargs):
            if "output_json" in kwargs:
                stored["output_json"] = kwargs["output_json"]

    processor = post_processing.PostProcessor(SimpleNamespace(data_dir="/nonexistent"), Db())
    secret_payload = {"stub": False, "stub_explanation": "", "note": f"Pwd={FAKE_PASSWORD}"}
    monkeypatch.setattr(
        processor, "_run_harness_with_retries", lambda **_kwargs: (dict(secret_payload), None, None, "abc")
    )
    monkeypatch.setattr(post_processing, "post_script_context", lambda *_args: {})
    monkeypatch.setattr(post_processing, "validate_payload", lambda payload, *_a, **_k: [{"note": payload["note"]}])

    assert processor._run_next_post_script_or_complete({"id": 1}, harness=None)

    assert stored["result"] == {"note": f"Pwd={REDACTED}"}
    assert FAKE_PASSWORD not in json.dumps(stored["output_json"])


def test_every_step_and_post_script_prompt_carries_the_no_secrets_rule():
    from open_kritt_engine.prompting import NO_SECRETS_RULE, harness_prompt

    for multi_output in (True, False):
        prompt = harness_prompt("Investigate the flow.", multi_output=multi_output, schema={"type": "object"})
        assert prompt.startswith("Investigate the flow.")
        assert NO_SECRETS_RULE in prompt
    assert "key or setting name only" in NO_SECRETS_RULE


def test_dedupe_and_ranker_prompts_carry_the_no_secrets_rule(monkeypatch, tmp_path):
    from test_job_audit import ScriptedHarness, post_processor, scan_row

    from open_kritt_engine.prompting import NO_SECRETS_RULE

    runtime = tmp_path / "engine-runtime.env"
    runtime.write_text("ENGINE_RETRY_COUNT=0\nENGINE_CYBER_SAFETY_RETRY_COUNT=0\n", encoding="utf-8")
    monkeypatch.setenv("ENGINE_RUNTIME_CONFIG_PATH", str(runtime))
    processor, _db = post_processor(monkeypatch, tmp_path)
    harness = ScriptedHarness([{"clusters": []}])

    processor._run_harness_with_retries(
        metadata_id=9,
        scan=scan_row(),
        harness=harness,
        prompt="Cluster findings.",
        schema={},
        validator=lambda _payload: None,
        kind="dedupe",
    )

    assert NO_SECRETS_RULE in harness.calls[0]["prompt"]
