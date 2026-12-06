# Evaluation harness

Operator scripts for running an OpenKritt security-coverage evaluation on one self-hosted instance:
the External Flow Analysis (EFA) baseline, the nine coverage workflows (W1 to W9) and the portfolio
security assessment, with one model per run. They were used to compare GLM 5.3, GPT-6 Sol and
Mythos 5.2 on a local copy of a deliberately vulnerable Node.js application (`dvna-bench`), and they
are kept here so the same kind of run can be repeated on another target or with another model.

This directory is tooling, not product code, and is not proposed for upstream. The product changes
it relies on are on their own branches (neutral severity ranker, coverage workflows, job audit,
runner isolation, security assessments, subscription and access-program support), integrated on
`deploy/security-coverage`.

| Provider | Harness | Guard | Stops or pauses on |
| --- | --- | --- | --- |
| OpenRouter (for example GLM 5.3, Cloudflare only, zero data retention) | Claude Code | `glm/glm-guard.sh` | budget cap on the key usage, refusal, privacy or routing error, unexpected model |
| Codex subscription (for example GPT-6 Sol, Daybreak Blue) | Codex | `sol/codex-guard.py` | weekly quota cap, refusal or cyber block, unexpected model or access program |
| Claude subscription (for example Mythos 5.2) | Claude Code | `mythos/claude-guard.py` | pauses at the 5-hour and weekly caps and resumes after the reset; stops on refusal, wrong model or fallback credit |

## What is not here, and why

- **The ground truth and everything derived from it**: the answer key, the scoring decisions, the
  scoring scripts and the evaluation reports. Keep them on the evaluator's workstation; they must
  never reach the instance, so no scanning agent, ranker, prompt or scan configuration can see
  them. Nothing in this directory reads them.
- **Instance-specific files**: `.env`, `docker-compose.override.yml`, the instance id and network
  names. `common/port-forward.sh` takes the instance id from `INSTANCE`.
- **Run outputs**: logs, quota samples, scan exports and database backups.
- **One-off scripts** from the original runs (commit-specific deploys, recovery from incidents,
  hard-coded scan ids) are not kept here. They are in this branch's history, at commit `3170b04`.

## Assumptions

- Scripts run as root on the OpenKritt host, except `common/port-forward.sh`, which runs on the
  operator's computer.
- The deployment is at `/opt/open-kritt`. The compose stack includes `open-kritt-engine`,
  `open-kritt-db` and the egress proxies (`open-kritt-egress-proxy`,
  `open-kritt-egress-proxy-codex`, `open-kritt-egress-proxy-claude`).
- The API is at `http://127.0.0.1:3002/api` and is bound to loopback only.
- Working directories are under `/var/log/okbench`, mode 700. The scripts use the layout of the
  original instance (`sc/` for the OpenRouter arms, `sol/`, `mythos/`); copy each directory there
  or adjust the paths.
- The target repository is `/opt/open-kritt/local_repos/<name>`. The arm starters compare it with
  a frozen file manifest and refuse to start if any file differs.

## Adapting to another instance or target

- **Ids.** Workflow, scan and ranker ids refer to the original instance's history. The arm
  starters copy an existing EFA scan's configuration (`scan 3` there) and use a fixed severity
  ranker (`2` for the neutral ranker, `3` for ranker v2). Change them to your own.
- **Arms.** `arms.txt` lists the arms in run order. Each line is
  `<name> <workflow-id> [budget] [sca-config]`; the budget column is used by the OpenRouter runner
  only.
- **Deterministic tool input.** The dependency arm (W4) imports `glm/sca-config.json`, the
  `npm audit` output for `dvna-bench`. Replace it with your target's SCA output, or drop the
  column.
- **Egress.** The starters check that the egress mode is `proxy` and that each proxy's allowlist
  is exactly the provider's inference endpoint. Set those first; widening them defeats the
  isolation the comparison relies on.

## Layout

| Path | Purpose |
| --- | --- |
| `common/identity.py` | Reports which model actually answered each job: Claude `modelUsage`, or the Codex session `turn_context` and reroute events |
| `common/metrics.sql` | Per-scan job, token and runtime metrics, plus a listing of canonical findings |
| `common/export-compact.sh` | One TSV line per canonical finding of a scan, as input for scoring on the evaluator's workstation |
| `common/monitor.sh` | Read-only monitor: host and container resources, subscription usage, Codex session archives |
| `common/port-forward.sh` | SSM port forward to the web UI; no inbound ports are opened |
| `glm/openrouter-verify.sh`, `glm/glm-route-verify.sh` | Verify that OpenRouter routes the model only to the intended zero-data-retention provider before any run |
| `glm/glm-guard.sh`, `glm/glm-supervise.sh` | Budget and refusal guard for one scan; the supervisor also resumes a scan that failed only on schema validation |
| `glm/run-sc-arms.sh`, `glm/start-sc-arm.sh`, `glm/runtime-settings.json` | OpenRouter arm runner: one arm at a time under a per-arm and a global budget cap (`GLOBAL_CAP`, optionally lowered by `global-cap.txt`) |
| `glm/run-assessment.sh`, `glm/resume-assessment.sh` | Create and run, or resume, the portfolio assessment under the key-usage cap |
| `sol/` | Codex runs: quota guard, smoke test (one scan and one assessment), arm starter and full-portfolio runner (arms, then the assessment with 2 workers) |
| `mythos/` | Claude subscription runs: quota guard with pause and resume and its tests, smoke test, arm starter, full-portfolio runner and caps (`caps.env`) |
| `replay/` | Free replay of an existing assessment through the deployed deterministic assessment code, in a throwaway container with a read-only database session and no model calls |

## Guard behavior

Each provider's guard watches one scan or assessment. It **stops** the run on any of these:

- a provider refusal or cyber-safety block (`cyberSafetyRetryCount` stays 0, so blocked jobs are
  never retried);
- a privacy or routing error;
- a model other than the one requested, or Claude fallback credit;
- the budget cap for an OpenRouter key.

The subscription guards **pause** at the quota caps and resume after the window resets:

- A paused scan finishes its running jobs and starts no new ones. A stopped assessment keeps its
  completed jobs.
- Completed jobs are never run again.
- For Mythos, `caps.env` is re-read on every loop. A `PAUSE` file next to it pauses the run until
  it is removed.

The runners stop between arms when a `STOP` file is present in their directory. To change the
Codex cap during a run, create `STOP`, wait for the supervisor to exit after the current arm, remove
`STOP` and start `run-sol.sh` again with the new `CAP`; finished arms are skipped.

The arm starters refuse to start in these cases:

- the egress configuration, a proxy allowlist or the web-tools setting differs from what the run
  expects;
- the ranker text hash differs;
- the target repository differs from the frozen manifest.

No script prints credentials, API keys or account labels. The OpenRouter key is read inside the
engine container and used there only.

## Tests

```bash
python3 -m pytest -q mythos/test_claude_guard.py
```

The tests cover the Claude guard's stops (wrong model, billing or refusal errors, egress failures,
external stop), pause and resume at the 5-hour and weekly caps, the operator `PAUSE` file, unreadable
quota reads, assessment pauses and the weekly-window count.
