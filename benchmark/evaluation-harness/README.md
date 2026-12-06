# Evaluation harness

These are the operator scripts used to run the OpenKritt security-coverage evaluation on one
self-hosted instance. The evaluation runs the External Flow Analysis baseline, the nine coverage
workflows (W1 to W9) and the portfolio security assessment against a local copy of a deliberately
vulnerable Node.js application (`dvna-bench`).

The model arms are:

| Arm | Provider | Harness | Notes |
| --- | --- | --- | --- |
| GLM 5.3 | OpenRouter, Cloudflare only, zero data retention | Claude Code | budget guard on the key usage |
| GPT-6 Sol | Codex subscription | Codex | Daybreak Blue access program; quota guard |
| Mythos 5.2 | Claude subscription | Claude Code | quota guard that pauses and resumes across windows |

This directory is a record of how the runs were made, kept for reproducibility. It is not product
code and is not proposed for upstream. The product changes it relies on are on their own branches
(neutral severity ranker, coverage workflows, job audit, runner isolation, security assessments,
subscription and access-program support), integrated on `deploy/security-coverage`.

## What is not here, and why

- **The ground truth and everything derived from it**: the answer key, the frozen scoring inputs,
  the scoring decisions, the findings exports, the scoring scripts and the evaluation reports.
  They stay on the evaluator's workstation and never reach the instance, so no scanning agent,
  ranker, prompt or scan configuration can see them. Nothing in this directory reads them.
- **Instance-specific files**: `.env`, `docker-compose.override.yml`, the instance id and
  network names. `common/port-forward.sh` takes the instance id from `INSTANCE`.
- **Run outputs**: logs, quota samples, scan exports and database backups.

## Assumptions

- Scripts run as root on the OpenKritt host, except `common/port-forward.sh`, which runs on
  the operator's computer.
- The deployment is at `/opt/open-kritt`. The compose stack includes `open-kritt-engine`,
  `open-kritt-db` and the egress proxies (`open-kritt-egress-proxy`,
  `open-kritt-egress-proxy-codex`, `open-kritt-egress-proxy-claude`).
- The API is at `http://127.0.0.1:3002/api` and is bound to loopback only.
- Working directories are under `/var/log/okbench`, mode 700.
- The target repository is `/opt/open-kritt/local_repos/dvna-bench`. The arm starters compare
  it with a frozen file manifest and refuse to start if any file differs.
- Workflow, scan, assessment and ranker ids refer to that instance's history. For example,
  `scan 3` is the configuration every arm copies, and ranker `3` is the neutral ranker v2.
  Adjust them for another instance.

## Layout

| Path | Purpose |
| --- | --- |
| `common/start-benchmark.sh`, `common/start-sol-benchmark.sh` | First baseline runs (one scan per model) and their inputs (`*-scan.json`, `runtime-settings.json`) |
| `common/monitor.sh`, `common/sampler.sh` | Read-only monitors: host and container resources, subscription usage, Codex session archives |
| `common/identity.py` | Reports which model actually answered each job: Claude `modelUsage`, or the Codex session `turn_context` and reroute events |
| `common/metrics.sql` | Per-scan job, token and runtime metrics, plus a listing of canonical findings |
| `common/export-compact.sh` | One TSV line per canonical finding of a scan, as input for scoring on the evaluator's workstation |
| `common/port-forward.sh` | SSM port forward to the web UI; no inbound ports are opened |
| `deploy/` | Deploys of `deploy/security-coverage` commits, each with a database and code backup, health checks and a rollback path |
| `glm/` | GLM 5.3 arms on OpenRouter: route and zero-data-retention verification, a budget and refusal guard, an auto-resume supervisor, the arm runner and its settings (`runtime-settings.json`), and the assessment runner. `attach-arm.sh` re-attaches the guard to a running arm with a new cap; `launch-assess-after-arms.sh` starts the assessment only after every arm completed; `resume-assessment.sh` and `guard-assessment.sh` resume or guard an assessment under the key-usage cap |
| `sol/` | GPT-6 Sol arms: Codex quota guard, smoke test, arm starter and full-portfolio runner. `lift-cap.sh` restarts the supervisor with a new Codex cap between arms without interrupting work (used at the operator's request to run with `CAP=100`) |
| `mythos/` | Mythos 5.2 arms: Claude quota guard with pause and resume, its tests, smoke test, arm starter, full-portfolio runner and caps (`caps.env`) |
| `replay/` | Free replay of an existing assessment through the deployed deterministic assessment code. It runs in a throwaway container with a read-only database session and makes no model calls |

`arms.txt` lists the arms in run order. Each line is `<name> <workflow-id> [budget] [sca-config]`.
The W4 dependency arm imports `glm/sca-config.json`, the `npm audit` output for `dvna-bench`,
as a deterministic SCA input.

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
