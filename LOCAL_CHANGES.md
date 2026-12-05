# Local changes on `feat/claude-subscription-mythos-on-main` (base: `main`, first written for `v1.4.1`)

## Purpose
Offer models that a Claude **subscription** login can use, including the verification-gated
Claude Mythos 5.2, in the scan form and scan API. The subscription login stays in use, with
no Anthropic API key.

## Design
- **Discovery (official mechanism):** the engine sends the Claude Agent SDK `initialize`
  control request to Claude Code and reads the reported `models` (resolved full IDs and
  `supportedEffortLevels`). No model request is made.
- **Verification-gated models:** opt-in through `ENGINE_CLAUDE_VERIFIED_ACCESS_MODELS`.
  - Each listed model is offered only if a minimal, tool-free Claude Code request is
    answered by that exact model (`modelUsage`) on every active Claude login (accounts
    switched off in Accounts are skipped, as they are for jobs).
  - A provider refusal keeps it out of the catalog. Quota or transport errors keep the
    previous answer.
  - Results are cached: 24 h for a success, 1 h for a refusal.
- **Credentials:** every check uses a disposable home with the credential snapshot that jobs
  use (`prepare_claude_job_credentials`). API-key, Bedrock, Vertex and Foundry variables
  are removed.
- **Compatibility:** the v1.4.1 built-in Claude list and its default (`claude-sonnet-5`)
  are always included, so existing scans and presets keep validating.
- **Backend:** unchanged. It already prefers a stored provider catalog over its built-in
  list and validates scans against it.
- **Frontend:** unchanged. It is catalog-driven.
- **Scan execution:** unchanged. The model ID and effort are passed to `claude --model …
  --effort …` as before.
- **Usage record:** each Claude job's stored token usage (`step_metadata.raw_token_usage`) now
  also keeps Claude Code's `modelUsage`, keyed by the model that actually answered. The
  OpenRouter path already kept it. This lets operators confirm that no job silently fell
  back to another model.
- **Unaffected:** the API-key catalog path and Codex.
- **Mythos effort levels:** low, medium, high, xhigh and max, as documented by Anthropic
  (the effort docs say the Fable 5.2 guidance applies to Mythos 5.2).

## Files
| File | Change |
|---|---|
| `engine/open_kritt_engine/claude_catalog.py` | New: discovery, verification, caching and catalog assembly |
| `engine/open_kritt_engine/model_catalog.py` | Refresher builds the subscription catalog when Claude logins exist and no API key is set |
| `engine/open_kritt_engine/worker.py` | Passes the configured Claude login homes to the refresher |
| `engine/open_kritt_engine/workspace.py` | Public `configured_claude_homes()`: the active Claude logins jobs rotate across |
| `engine/open_kritt_engine/harnesses.py` | Keeps `modelUsage` in the usage recorded for native Claude jobs |
| `engine/Dockerfile`, `engine/Dockerfile.claude-runner`, `backend/Dockerfile` | Claude Code 2.1.215 → 2.1.332 (Mythos 5.2 needs ≥ 2.1.290); Codex 0.145.0 → 0.174.0 |
| `docker-compose.yml`, `.env.example` | New engine settings (`ENGINE_CLAUDE_SUBSCRIPTION_DISCOVERY`, `ENGINE_CLAUDE_VERIFIED_ACCESS_MODELS`, TTLs) |
| `docs-site/ai-provider-setup/claude-code.mdx` | Documentation |
| `engine/tests/test_claude_catalog.py`, `backend/test/claudeSubscriptionCatalog.test.js` | New tests |
| `engine/tests/test_security_hardening.py` | Pinned-version assertions updated |
| `engine/tests/test_engine.py` | Test for the recorded `modelUsage` |

## Rollback
- **Code:** check out the previously deployed commit.
- **Images:** pre-change images are kept under `*:pre-mythos` tags; see the deployment
  notes in the operator report.
- **Runtime only:** setting `ENGINE_CLAUDE_SUBSCRIPTION_DISCOVERY=false` and
  `ENGINE_CLAUDE_VERIFIED_ACCESS_MODELS=` restores the v1.4.1 catalog behaviour without
  a code rollback.
