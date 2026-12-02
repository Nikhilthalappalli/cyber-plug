# cyber-plug: security scanning, guardrails and progress tracking for Claude Code

[![tests](https://github.com/Nikhilthalappalli/cyber-plug/actions/workflows/tests.yml/badge.svg)](https://github.com/Nikhilthalappalli/cyber-plug/actions/workflows/tests.yml)

A **defensive** Claude Code plugin for the project Claude is working on.

**Security:**
- It fingerprints the stack and runs the detection strategies that fit it.
- It scores the project's security posture (0–100, grade, per-category threat levels).
- It renders a self-contained offline HTML dashboard.

**Progress tracking** ([details](#progress-tracking)):
- It records what Claude does while it works: prompts, tool calls, edits, test runs and subagents.
- It keeps a ledger of features and bugs, and tracks security threats as they open and get fixed.
- It turns patterns such as repeated failures, edit loops and untested changes into live insights.
- It shows all of this on a dashboard that can update itself while you watch.

![The progress dashboard: four number cards, the session trace showing a test failing three times before passing, and the items that need attention](docs/images/dashboard-overview.png)

The main focus is **AI / agentic risk**: prompt-injection surfaces, dangerous agent tools, model output flowing into code/SQL/shell, tool poisoning, missing human approval, runaway agents, MCP exposure, and Claude Code's own configuration.

It also **prevents** problems as well as reporting them:
- Remediation playbooks for every rule.
- A `/security-fix` flow that applies a fix after you approve the diff.
- A runtime `PreToolUse` guard hook that blocks or flags risky agent actions before they run.

> Scope: detectors identify weaknesses and explain the fix. Nothing here generates exploits or touches third-party systems. The optional dynamic probe only talks to your own app on loopback.

---

## Quick start

Requirements: Python 3.11+ on `PATH` as `python` (see [Known limitations](#known-limitations)) and Claude Code.

Install from this repository's marketplace, which carries both plugins:

```
/plugin install cyber-plug --marketplace Nikhilthalappalli/cyber-plug
/plugin install cyber-plug-companion --marketplace Nikhilthalappalli/cyber-plug    # optional: status line, side pane, alerts
```

Or run it from a checkout:

```bash
# try it for one session (add --plugin-dir /path/to/cyber-plug/companion for the companion)
claude --plugin-dir /path/to/cyber-plug

# check the manifest
claude plugin validate /path/to/cyber-plug
```

On first launch the MCP server checks for its dependencies (`mcp`, `pyyaml`, `httpx`). If they're missing, it installs them once into a private virtualenv in the plugin data directory, in the background. Until that finishes (about a minute), the plugin's tools show a single `setup_status` tool, while the hooks already work. When it's done, run `/mcp` and reconnect `plugin:cyber-plug:scanner`, or restart Claude Code. To prepare it in advance:

```bash
cd cyber-plug && python -m venv .venv && .venv/Scripts/pip install -r requirements.txt   # Windows
cd cyber-plug && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt      # macOS / Linux
```

### Commands (skills)

| Command | What it does |
|---|---|
| `/cyber-plug:security-scan [path] [--offline]` | Full scan: score, threat levels, top findings, dashboard |
| `/cyber-plug:scan-ai [path]` | AI/agentic + Claude Code config only, grouped by threat theme |
| `/cyber-plug:security-fix <id \| rule \| critical \| high>` | Applies a playbook fix as a reviewed diff, then re-scans to confirm |
| `/cyber-plug:security-report [path]` | Re-renders the dashboard from the last scan and summarizes it |
| `/cyber-plug:probe-local <http://127.0.0.1:PORT>` | Opt-in, loopback-only dynamic checks against your running app |
| `/cyber-plug:observe [--live] [path]` | Opens the progress dashboard. With `--live`, it's a page that updates itself. |
| `/cyber-plug:observe-status [--all]` | Progress in the conversation: features, bugs, open threats, the last test result |
| `/cyber-plug:observe-review [focus]` | An opt-in, read-only reviewer agent that checks the work against what you asked for and what the ledger claims |
| `/progress` (companion) | A side pane with work in progress, open bugs, threats and the latest insights |

The guard hook and progress recording are active whenever the plugin is enabled.

### CLI (CI, pre-commit, no Claude needed)

```bash
python cyberplug.py scan [path] [--offline] [--category ai_agentic ...] [--exclude 'glob' ...]
                         [--dashboard [FILE]] [--open] [--json] [--fail-on high] [--no-cache]
```

`--fail-on <severity>` exits 1 when any finding is at or above that severity, so it can gate CI.

```bash
python cyberplug.py observe report [path] [--out FILE] [--open]   # write the progress dashboard
python cyberplug.py observe serve [path] [--port N] [--open]      # live dashboard on 127.0.0.1 until Ctrl+C
```

---

## What it checks

The stack fingerprint (`scanner/stacks.py`) decides which strategies run. It looks at:
- languages and package managers
- web frameworks
- AI frameworks: Anthropic/OpenAI SDKs, LangChain/LangGraph, LlamaIndex, CrewAI, AutoGen, MCP SDK, Vercel AI SDK and more
- infrastructure
- agent config: `.claude/`, `.mcp.json`, rules files

The dashboard's "Strategies applied" panel shows what ran and why. Nested projects (monorepos) are handled.

### AI / agentic (primary). OWASP LLM Top 10 2025 references
| Rule | Detects |
|---|---|
| `AI-OUTPUT-TO-SINK` | Model output reaching `exec`/`eval`/subprocess, SQL, HTTP or file paths (Python AST taint tracking) |
| `AI-TOOL-EXEC` | Agent/MCP tools whose body runs shell or eval with model-controlled input |
| `AI-TOOL-UNVALIDATED-ARG` | Tool arguments used as file paths, URLs or SQL without validation |
| `AI-TOOL-NO-APPROVAL` | Destructive tools (delete, pay, send, deploy…) with no human-approval step |
| `AI-TOOL-DESC-DIRECTIVE` | Tool descriptions containing directives aimed at the model, or invisible characters (tool poisoning) |
| `AI-TOOL-CHANGED` | A tool definition changed since the previous scan (rug-pull detection via per-scan fingerprints) |
| `AI-SYSTEM-PROMPT-DYNAMIC` | Runtime data interpolated into the system prompt |
| `AI-AGENT-OUTPUT-AS-INSTRUCTIONS` | One model's or sub-agent's output placed in another's instruction channel |
| `AI-PROMPT-SECRET` | Credentials embedded in prompts |
| `AI-MEMORY-WRITE` | Model output persisted to long-term memory or vector stores without validation |
| `AI-DANGEROUS-FLAG`, `AI-SHELL-TOOL`, `AI-UNSANDBOXED-EXEC`, `AI-SQL-CHAIN` | Framework safety switches off; shell or REPL tools; unsandboxed code execution; model-written SQL |
| `AI-REMOTE-CODE-MODEL`, `AI-UNSAFE-WEIGHTS` | `trust_remote_code=True`; pickle-based `torch.load` |
| `AI-NO-ITERATION-CAP`, `AI-EXECUTOR-NO-CAP` | Unbounded agent loops (denial of wallet) |
| `AI-MCP-PUBLIC-BIND` | MCP server listening on all interfaces |
| `AI-OUTPUT-AS-HTML` | Model output rendered as raw HTML or markdown (XSS, data leaking through image URLs) |
| `AI-HIDDEN-TEXT` | Zero-width, bidi or tag characters in code and prompt files |
| `AI-CI-UNGATED-AGENT` | AI agent in CI triggered by issues, comments or fork PRs with no actor check |

### Claude Code & agent config
- **Permissions:**
  - `CC-BASH-ANY`, `CC-BASH-RUNNER`: `Bash(*)` and auto-approved interpreters/downloaders
  - `CC-WEBFETCH-ANY`: unrestricted WebFetch
  - `CC-WRITE-ANY`: unscoped Write/Edit
  - `CC-NO-SECRET-DENY`: no deny rule for secret files
  - `CC-BYPASS-MODE`: `bypassPermissions` as the default mode
  - `CC-AUTO-TRUST-MCP`: `enableAllProjectMcpServers`
- **Hooks and helpers:** `CC-HOOK-REMOTE-EXEC` (downloads and runs a script), `CC-HOOK-NETWORK`, `CC-SETTINGS-SECRET`.
- **`.mcp.json`:**
  - `CC-MCP-UNPINNED`: unpinned `npx`/`uvx` packages
  - `CC-MCP-INLINE-SECRET`: credentials written inline
  - `CC-MCP-PLAINTEXT`: remote server over HTTP
  - `CC-MCP-REMOTE`: remote server
  - `CC-MCP-DOCKER-PRIV`: privileged container
- **Instruction files** (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`, commands, agents, skills): `CC-HIDDEN-TEXT`, `CC-INSTRUCTION-OVERRIDE`, `CC-ENCODED-BLOB`.

### Application code (SAST)
- **Python, AST-confirmed:** shell injection, `eval`/`exec`, pickle/yaml deserialization, SQL built by formatting, TLS verification off, SSRF, weak hashes.
- **JS/TS, Go, Java/Kotlin, PHP, Ruby:** regex rules in `scanner/rules/sast.yml`.
- **Secrets in any text file:** Anthropic, OpenAI, AWS, GitHub, Slack, Stripe, Google and Hugging Face tokens, private keys, JWTs, and generic `password=`/`api_key=` assignments.

### Dependencies & supply chain
- `DEP-CVE`: known advisories via the **OSV.dev** batch API, with the recommended fix version in your release line. Lockfiles: npm, yarn, pnpm, poetry, uv, Pipfile, requirements, Cargo, go.sum, Gemfile, composer.
- `DEP-LOOKALIKE`: typosquats of popular packages (works offline).
- `DEP-NOT-ON-REGISTRY`: direct dependencies missing from npm/PyPI, which may be AI-hallucinated names ("slopsquatting").
- `DEP-UNPINNED`.

### Config & infrastructure
- **Dockerfile / compose:** root user, floating tags, secrets in ENV/ARG, remote ADD, privileged containers or `docker.sock` mounts.
- **GitHub Actions:** unpinned third-party actions, `${{ github.event.* }}` expanded into `run:`, `write-all` permissions, secrets echoed.
- **Committed `.env` files.**
- **App settings:** CORS wildcard (with credentials), debug mode, `ALLOWED_HOSTS=['*']`, insecure cookies.
- **Terraform:** open SSH/RDP, public buckets, encryption disabled.
- **Kubernetes:** privileged pods, running as root.

### Dynamic probes (opt-in, loopback only)
`DYN-MISSING-HEADERS`, `DYN-VERSION-BANNER`, `DYN-CORS-REFLECT`, `DYN-REFLECTED-UNESCAPED` (harmless marker tag), and `DYN-INSTRUCTION-SEPARATION`.

The last one is a benign canary. It sends a note marked as data and checks whether a chat route follows a request embedded in it. Probe results merge into the next scan's dashboard.

---

## Prevention

1. **Playbooks** (`scanner/playbooks/*.md`, 34 files). Each covers why the issue matters, the secure pattern, and before/after code. They are embedded in the dashboard for every finding, served by the `get_playbook` MCP tool, and used by `/security-fix`.
2. **`/security-fix`.** One finding at a time. You approve the diff, then the category is re-scanned. Credential findings also remind you to rotate the secret.
3. **Guard hook** (`hooks/guard.py`, PreToolUse on Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Read and WebFetch).

| Blocks by default | Asks you first |
|---|---|
| download piped into a shell/interpreter | force-push |
| token-format secrets in commands | look-alike package installs (optionally also nonexistent ones) |
| reading credential files + network tool in one command | unpinned `claude mcp add … npx` |
| `rm -rf /`-style or disk-level commands | writes outside the project, or to shell profiles / `.claude/settings*.json` / `.mcp.json` / `.git/hooks` |
| writes into `~/.ssh` | secrets or invisible characters written into files |
| | reading `.env` or credential files |
| | URLs carrying secrets or large encoded payloads |

Policy lives in `hooks/policy.json`. Override it per user in `~/.cyberplug/policy.json`. A project's `.claude/cyberplug-policy.json` may only **tighten** rules, so a hostile repo cannot switch the guard off. The guard fails open: if it errors, the tool call proceeds. Its decisions are logged to `.cyberplug/guard.log`, and recorded as runtime threats in the progress tracking.

---

## Progress tracking

The plugin records what Claude does in a project, so you can see what was done, what is still open and whether
the work is going well, both while it happens and afterwards.

### What is recorded, and how

| Source | What it gives |
|---|---|
| Hooks: SessionStart, UserPromptSubmit, PostToolUse(Failure), SubagentStart/Stop, PreCompact, Stop, SessionEnd | A per-session timeline of prompts, tool calls (target, success, duration), files edited, test runs (pytest, npm test, go test, cargo test and others, as pass or fail) and compactions |
| Claude, through the `log_feature`, `log_bug` and `log_note` tools | Features (planned, in progress, done, blocked), bugs (found, fixing, fixed) with cause and fix, and notes. A short summary at session start reminds Claude to log, and shows what is still open. |
| Inference | A test command that passed and then fails opens a bug marked "from a test regression". The next pass fixes it. Failing first and then passing (test-first) is not a bug. |
| End of every turn | The files changed in that turn are checked for security issues in the background. New threats open, vanished ones close. Full `/cyber-plug:security-scan` runs feed the same history, and guard blocks are recorded too. |
| Live checks | Insights for repeated failures, edit loops, untested changes, edits outside the feature in progress, large changes, guard activity, context compactions and new threats |

### Where you see it

- **Dashboard:** `.cyberplug/observe/dashboard.html`, refreshed at the end of every turn. It's a single offline page with one view per page:
  - **Overview:** a plain-language summary, four number cards that compare with the session, the session trace (every edit, command, test run, read and security event on a timeline, with numbered prompts), and the top items that need attention and the work in progress.
  - **Work:** features and bugs with filters. Each feature shows how long it took and the tokens used in the turns that worked on it.
  - **Needs attention:** insights, most serious first, filtered by risk, warning or note.
  - **Security:** open threats over time, then the open, fixed, blocked and accepted threats.
  - **Activity:** every test run, command health (the commands that fail most often), token use by session and by feature, files changed and tools used.
  - **Log:** the session grouped by prompt, with `T+mm:ss` time codes and tokens per prompt.
- **Live view:** `/cyber-plug:observe --live` or `cyberplug observe serve` opens the same page, updating within a second of each change.
- **Companion:** an optional separate plugin with a status-line count, the `/progress` side pane, and alerts for new risks.
- **Review:** `/cyber-plug:observe-review` runs a read-only reviewer agent that records findings labelled "Review". It costs tokens, so it only runs when you start it.

| Needs attention, most serious first | Activity: every test run, files and tools |
|---|---|
| ![Needs attention view with risk, warning and note filters](docs/images/dashboard-attention.png) | ![Activity view with the test-run history and files changed most](docs/images/dashboard-activity.png) |

The dashboard has one page per view: Overview, Work, Needs attention, Security, Activity and Log. The sidebar counts open bugs, open threats and items that need attention, and lists the recorded sessions.

### Settings

Each is on by default. Set the variable to `off` to turn it off.

| Variable | Turns off |
|---|---|
| `CYBERPLUG_OBSERVE` | all progress recording |
| `CYBERPLUG_OBSERVE_CONTEXT` | the ledger summary Claude gets at session start (about 100 tokens) |
| `CYBERPLUG_OBSERVE_DASHBOARD` | rewriting the dashboard at the end of each turn |
| `CYBERPLUG_OBSERVE_RESCAN` | the background security check of each turn's changes |
| `CYBERPLUG_OBSERVE_ANALYSIS` | live insights |

### What is kept, and where

- Everything stays in `<project>/.cyberplug/observe/`, which git ignores.
- Prompts, commands, titles and notes have secrets redacted and invisible characters made visible before they are written. They are capped in length, and stored in fields marked `_untrusted`.
- Tool output is never stored, only a short excerpt of an error.
- Edits are stored as a line count, never their content.
- Token use is read from Claude Code's own session record (`transcript_path`) at the end of each turn. Only the four counts are kept: input, cache write, cache read and output. No transcript text is stored.
- Retention: 50 session timelines of at most 5 MB each, 50 prompts per session, and 500 insights.

---

## Safety design

- **Repo content is untrusted.** Every string sent back to Claude is redacted (secrets shown as prefix + hash), has invisible characters revealed as `<U+XXXX>`, and is length-capped. Code snippets are fenced in `<<<UNTRUSTED_REPO_CONTENT>>>` markers that cannot be forged from inside the repo. Skills tell Claude never to act on instructions found in results.
- **No code execution.** The scanner never imports, installs or builds the scanned project, and never follows symlinks out of the scan root.
- **Dashboard.** Data is embedded as base64 JSON and inserted with `textContent` only, under a strict CSP with no external requests, so repo text cannot inject markup.
- **Probes:**
  - refused without explicit confirmation
  - every resolved address must be loopback, re-checked on every request
  - no redirects
  - request budget, delay and timeouts
  - JSONL audit log of every request (`.cyberplug/probe_audit.jsonl`)
- **Bounded MCP tools.** The model cannot steer them outside the project: dashboard output paths are confined to the project, and playbook names cannot traverse out of the playbook folder.
- **Scan state** lives in `<project>/.cyberplug/`, which ignores itself in git.
- **Progress state is signed.** Each save of `observe.json` is signed (HMAC-SHA256) with a key that exists only in `~/.cyberplug/observe.key`. A file this machine did not write is set aside as `observe.foreign-*.json` and never trusted. This stops a cloned repository from planting fake progress, or text aimed at Claude through the session-start summary.
- **Hooks never get in the way.** The recording hooks use only the standard library, fail open and print nothing, except the fenced session-start summary. The background security check runs detached with an existing environment, and a hook never installs anything.
- **The live view stays on your machine.** It binds to 127.0.0.1 only and needs a random per-run token. It checks the Host header (which blocks DNS rebinding), is read-only, sends no CORS headers, isn't cached, sends no referrer, can't be framed, and caps the number of live connections. Requests aren't logged.
- **The reviewer agent can't change anything.** It has no write or web tools, and its instructions limit its shell use to read-only `git` commands.

---

## Layout

```
.claude-plugin/plugin.json   manifest (MCP server "scanner")
.claude-plugin/marketplace.json  lists cyber-plug and cyber-plug-companion
skills/<name>/SKILL.md       the commands above, plus observe-log (when Claude logs progress)
agents/observer.md           the read-only reviewer behind /cyber-plug:observe-review
hooks/hooks.json, guard.py, policy.json
hooks/observe_hook.py        progress recording (all events); observe_rescan.py: background threat check
observe/                     schema.json + validate.py (the data contract), state.py (signed store, ledger and
                             threat lifecycle), capture.py (hook -> timeline), ledger.py, analyzer.py (insights),
                             rescan.py, live.py (live server)
companion/                   the optional companion plugin (TypeScript function hooks + tests)
mcp_server/server.py         MCP tools: scan_project, scan_category, list_detected_stacks,
                             get_findings, get_playbook, generate_dashboard, probe_local_app,
                             log_feature, log_bug, log_note, get_ledger, observe_dashboard, observe_live
mcp_server/launch.py         stdlib launcher; bootstraps the venv on first run
cyberplug.py                 CLI entry point
scanner/
  engine.py                  walk -> fingerprint -> detectors -> dedup -> score -> cache
  fs.py, stacks.py, findings.py, scoring.py, sanitize.py, patterns.py, rules.py, cli.py
  detectors/                 ai_agentic, claude_config, sast, deps, config_infra
  probes/dynamic.py
  rules/*.yml                data-driven regex rule packs
  playbooks/*.md
  data/popular_packages.py
dashboard/                   generator.py + template.html (security); observe_report.py + observe.html (progress)
tests/                       pytest suite + deliberately flawed fixtures
```

**Scoring:**
- Each finding is weighted by severity (critical 25, high 10, medium 4, low 1) × confidence (1.0 / 0.7 / 0.4) × category (AI and Claude config 1.25).
- Score = `100 × 40 / (40 + risk)`, so a single high-confidence AI critical gives 56.
- A category's threat level is its worst credible severity; three or more highs escalate it to critical.

## Writing a rule

1. Add a YAML entry to `scanner/rules/<pack>.yml`. Required fields: `id`, `title`, `category`, `severity`, `confidence`, `pattern`, `description` (the defect), `remediation` (the fix). Optional fields: `languages`, `paths`, `llm_context`, `exclude`, `file_requires`, `cwe`, `owasp`, `playbook`. For logic regex can't express, add code to a detector in `scanner/detectors/`.
2. Point `playbook` at an existing playbook, or add `scanner/playbooks/<name>.md`.
3. Seed the defect in a fixture under `tests/fixtures/`, add the rule id to `tests/test_fixtures.py`, and check that `clean_py` stays clean.

## Testing

```bash
.venv/Scripts/python -m pytest -q    # ~270 tests, ~1 min, no network; CI runs them on Windows, macOS and Linux
claude plugin test companion         # the companion's own tests (also run from pytest when `claude` is installed)
```

Tests that need a browser drive a real headless Chrome or Edge through a small DevTools client in
`tests/cdp.py`, and are skipped when neither is installed.

The progress-tracking suite covers:
- the data contract and validator
- concurrent writers and the lock
- the signed state, including that planted, tampered and other-machine files are rejected
- every hook event, from real payload shapes
- secret redaction on disk
- test-regression inference
- every analyzer rule
- incremental rescans, including a real detached run
- dashboard injection resistance
- the live server's access control, and live updates in a real browser, including the load/connect race
- the companion on all four surfaces

The security suite covers:
- every seeded fixture defect, plus a no-false-positives check on the clean fixture
- monorepo layout parity
- scoring
- redaction, untrusted-data fencing, dashboard injection resistance, symlink containment, never importing project code
- guard decisions, the stdin/stdout contract and policy precedence
- probe refusal of non-loopback hosts, the request budget and audit logging
- tool-drift detection
- a real MCP stdio round-trip

---

## Known limitations

- **Heuristic detection.** Python gets AST analysis; other languages are regex-only, so expect some false positives and negatives. Model-output taint tracking stays within a single Python function.
- **`python` on PATH.** The MCP server command is `python`. On macOS/Linux systems that only have `python3`, edit `mcpServers.scanner.command` in `.claude-plugin/plugin.json`. The guard hook already falls back to `python3`.
- **Network data.** CVE and registry checks send package names to api.osv.dev, registry.npmjs.org and pypi.org. Use `--offline` / `offline: true` to skip them.
- **Not implemented yet.** Outdated/abandoned-package detection, and a listing icon for the plugin directory.
- **Hook cost.** Each recorded event starts a short Python process: about 110–170 ms on Windows, mostly interpreter startup. The end-of-turn security check runs in the background.
- **Files changed by shell commands are not rechecked each turn.** Only Write, Edit, MultiEdit and NotebookEdit changes are. Code generators, `git checkout` and `sed -i` changes are only picked up by a full scan.
- **Progress needs Claude's cooperation.** Features and bugs come from Claude's own log entries, with test regressions as the only inference. `/cyber-plug:observe-review` checks the claims against the evidence.
- **The status line, pane and alerts need the companion plugin,** a TypeScript function-hooks mod (early-access Claude Code API).

## Roadmap

- SARIF output for GitHub code scanning.
- `.cyberplugignore` and inline suppressions (`# cyberplug: ignore <rule-id> <reason>`).
- Baselines: new vs existing findings, score trends across scans.
- Optional integration with semgrep, gitleaks, osv-scanner and trivy when installed, merged into the same finding schema.
- JS/TS AST analysis (tool discovery, taint tracking), abandoned-package and new-package age signals.
- `uv`-based bootstrap.
- Progress tracking: optionally feed live insights back to Claude, rescan files changed by shell commands, and a cross-project view.

## License

MIT

The progress dashboard's design follows [unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)), CC BY 4.0.
