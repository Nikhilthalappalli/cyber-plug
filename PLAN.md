# Plan: cyber-plug Observe, an observability layer for Claude Code

Status: all phases (P0–P7) built · v0.2.0 tagged 2026-12-01

## 1. Goal

A plugin that runs alongside Claude Code in every session and answers four questions, both live and afterwards:

1. **What did the agent do?** A timeline of prompts, tool calls, file edits, commands, subagents and test runs.
2. **What progress was made?** Features started, in progress and done. Bugs found and bugs fixed.
3. **What is risky right now?** Security threats that are open, and the ones that were fixed, with a trend over time.
4. **Is the work going well?** Live insights such as edit loops, repeated failing commands, untested changes, scope drift, guard hits, and time and token use per task.

The results appear in a dashboard built from a fixed template. The agent and the hooks only supply data; they never generate HTML.

## 2. Why build on cyber-plug

This repo already has most of the plumbing the plugin needs:

| Need | Already here |
|---|---|
| Hook into every tool call | `hooks/hooks.json` and `guard.py`: stdlib-only and fail-open |
| Threat detection plus open/fixed tracking | `scanner/` with detectors, scoring and cross-scan state in `.cyberplug/` |
| Tools the agent can call | `mcp_server/` with a self-bootstrapping venv |
| Template dashboard that takes data | `dashboard/`: base64 data injected into `template.html` |
| Safe handling of untrusted text | `scanner/sanitize.py` and the `snippet_untrusted` convention |

Alternative: ship Observe as a separate plugin that depends on cyber-plug. Decide this in §9.

## 3. What Claude Code exposes (research summary)

**Classic command hooks** work in every surface: terminal, desktop, IDE and `-p`. Each hook receives JSON on stdin with `session_id`, `transcript_path`, `cwd` and `hook_event_name`, plus fields specific to the event. The events we use:
- `SessionStart`, `UserPromptSubmit`, `SessionEnd`
- `PreToolUse` and `PostToolUse`. `PostToolUse` carries `tool_response`, which includes the exit code and the output.
- `SubagentStop`, `Stop`, `PreCompact`, `Notification`

A `SessionStart` or `UserPromptSubmit` hook can inject `additionalContext` into the model's context. This is how the agent gets told what the ledger already contains.

**Function-hook mods** (TypeScript, `hooks/hooks.json` → `{ "modules": [...] }`) unlock the UI pieces we want for live analysis:
- `$.ui.open` plus `ui.render` on `Pane`: a live panel beside the chat.
- `$.ui.status`: a status-line entry.
- `$.ui.toast` and `$.ui.notify`: alerts.
- `tool.call`: read every call and its result.
- `turn.complete` and `session.state`: the turn's usage, and whether the session is busy, idle or waiting.
- `$.model.complete` and `$.model.fork`: cheap LLM insight calls, billed to the session, so these must be opt-in.
- `$.clock.every`: background work.
- `$.session.usage()`: context and cost. Treat cost as an estimate.

Mods run in an isolated runtime with no Node. All file access goes through `$.fs`. → The core stays in Python and classic hooks, so it is portable. The mod is an optional **live companion**.

**Skills, agents and MCP**: skills become `/cyber-plug:*` commands. `agents/*.md` can define an `observer` subagent. MCP tools are the agent's write API into the ledger.

## 4. Architecture

```
 Claude Code session
   │  classic hooks (stdlib Python, fail-open, <50 ms, no network)
   ├─ SessionStart / UserPromptSubmit / Pre+PostToolUse / SubagentStop / Stop / SessionEnd
   ▼
 observe/capture.py ──append──▶ .cyberplug/observe/<session>/events.jsonl   (redacted, capped)
                                   │
   agent ──MCP: log_feature / log_bug / log_task / log_note──▶ ledger.json   (semantic state)
                                   │
 observe/analyzer.py  (rules over events + ledger, runs on Stop / on demand / in live server)
   ├─ derived facts: files touched, tests run + result, commands failed, guard decisions
   ├─ insights: loops, failing streaks, untested edits, scope drift, guard hits
   └─ threats: incremental offline scan of changed files → diff vs last → opened / fixed
                                   │
                                   ▼
 observe/state.py ──▶ observe.json (versioned schema) ──▶ dashboard/observe.html (template)
                                   │                         ├─ static snapshot (file://)
                                   │                         └─ live mode via 127.0.0.1 SSE server
                                   └──▶ optional TS mod: side pane + status line + toasts
```

### 4.1 Capture (hooks)
- Add a new script, `hooks/observe.py`. It is stdlib-only and imports `scanner/sanitize.py`. One entry point handles every event, switching on `hook_event_name`.
- Each event becomes one normalized JSON line: `{ts, session, event, tool, target (file/cmd, redacted), ok, exit_code, duration_ms, bytes}`.
- Never store full tool output. Store a short sanitized excerpt and a hash.
- Must be fast and silent: catch every exception and exit 0. Keep the existing guard as a separate hook entry so a failure in either one cannot affect the other.
- Guard decisions (block or warn) get written to the event stream as `guard` events. These are the runtime threats.
- Rotation: cap each session file, for example at 5 MB, and keep the last N sessions.

- **As built:**
  - The hook script is `hooks/observe_hook.py`.
  - `PreToolUse` isn't captured, because `PostToolUse` already carries `duration_ms`.
  - A failed shell command arrives as `PostToolUseFailure`, which a real headless session confirmed.
  - A command counts as a test run when it matches the `TEST_COMMAND` regex. It counts as failed when the call failed or its output shows a failure summary.
  - Opt out with `CYBERPLUG_OBSERVE=off`.
  - **Latency on Windows:** about 11 ms inside `handle()`, but about 110–150 ms for the whole hook process. Python startup plus importing `json` and `re` cost about 80 ms. This doesn't block the session's correctness, only its speed. If it becomes a problem, P5 can replace the per-call process with the live server acting as a collector.

### 4.2 Ledger (agent-reported progress)
New MCP tools:
- `log_feature(title, status, files?, notes?)`
- `log_bug(title, severity, status: found|fixing|fixed|wontfix, cause?, fix?, files?)`
- `log_task`
- `log_note`
- `get_ledger()`

Stable ids (`F-3`, `B-7`) let the agent update an entry rather than add a duplicate. Every status change is kept with a timestamp, so the history is preserved.

A skill (`observe-log`) and a short `SessionStart` context line tell the agent when to log. Logging happens when the agent starts or finishes a feature, finds a bug, or fixes one. The goal is not to log every step.

Inference backs up what the agent reports. Two examples:
- A test command that went from failing to passing becomes a "fix" candidate.
- An Edit that follows a failed test is linked to that failure.

Inferred items are labelled `inferred`, separate from items the agent `reported`.

- **As built:**
  - The tools are `log_feature`, `log_bug`, `log_note` and `get_ledger`. A separate `log_task` was dropped, because features cover tasks.
  - Inference only covers test regressions, meaning a command that passed and then fails. Failing first and then passing is not a bug.
  - The session-start summary costs about 100 tokens when the ledger is empty.
  - **Dogfood (headless session, no mention of logging in the prompt):** the agent logged `F-1 … done` with its files, from the session-start nudge alone.

### 4.3 Threats
- **Static:** on `Stop`, run `scan(categories=…, network=False)` on the files changed this turn, with the timing-sensitive detectors only. Compare the result with the previous threat set by finding fingerprint (rule + file + normalized snippet hash). Each threat moves through **opened → still open → fixed**, with the turn and session where each change happened.
- **Runtime:** guard blocks and warnings from §4.1.
- **Full scan:** stays on demand (`/cyber-plug:security-scan`). Its results are merged into the same threat history.

- **As built (P4):**
  - **How the check runs:** the incremental check runs as a detached background worker, so the turn never waits for it.
  - **How it was verified:** in a real headless session, writing `eval(...)` into `calc.py` produced `SAST-PY-EVAL` open, with a "1 new threat" timeline entry, a few seconds after the turn ended.
  - **Known gap:** files changed by shell commands (codegen, `git checkout`, `sed -i`) aren't in the changed-file list. Only Write, Edit, MultiEdit and NotebookEdit are. A full scan still catches those changes.

### 4.4 Live analysis
Rule-based first: deterministic, free, and testable. The first rules:

| Rule | Signal |
|---|---|
| `edit-loop` | the same file edited 5 or more times in one turn with no test run in between |
| `failing-streak` | the same command fails 3 or more times in a row |
| `untested-change` | source edits followed by `Stop` with no test command since |
| `scope-drift` | edits outside the directories touched by the current task or feature |
| `guard-hit` | any guard block or warning |
| `threat-opened` | the incremental scan found something new |
| `big-diff` | lines changed in one turn above a threshold |
| `context-pressure` | `PreCompact` fired, or many compactions in one session |

**Optional LLM review (opt-in):** an `agents/observer.md` subagent and a `/cyber-plug:observe-review` skill. The skill reads the ledger, the insights and `git diff` for the session, then writes a short review back as insights: risks, missed edge cases, and progress versus the original prompt. These calls cost money, so they never run automatically by default.

- **As built (P5):**
  - **Rules:** every rule in the table above is implemented. `threat-opened` fires from the background rescan.
  - **Live server:** `observe serve`, and `observe_live` in the MCP process.
  - **Verified in a real browser over CDP:** updates appear without a reload, expanded rows stay open, and a race between loading the page and connecting the stream was found and fixed. The test was confirmed to fail without the fix.
  - **Hook cost:** about 170 ms on edits and failed commands, about 130 ms on other tool calls.
  - **Not done:** insights are shown to the user only. They are not injected back into the agent through `additionalContext`. That stays an opt-in idea.

### 4.5 Dashboard
- Add a new `dashboard/observe.html` template, using the same base64 placeholder pattern and the same offline, single-file approach. Keep the security view as a tab or link.
- Sections:
  - **Overview:** KPI row with features done, bugs open and fixed, threats open and fixed, and tests passing.
  - **Timeline:** turns, with tool calls grouped under them.
  - **Features:** a board.
  - **Bugs:** found and fixed, with the cause and the fix.
  - **Threats:** open and fixed, plus a trend sparkline.
  - **Insights feed.**
  - **Files touched:** a heat list.
  - **Tool and command health.**
- **Live mode:** `python cyberplug.py observe serve` binds **127.0.0.1 only** on a random port. It requires a random token in the URL and streams `observe.json` diffs over SSE. The same page works from `file://` as a snapshot.
- **Design process:** use the `frontend-design` skill for visual direction and the `dataviz` skill for KPI tiles, sparklines and chart colors, in both light and dark themes. Run a design pass before writing HTML. Avoid a generic "AI dashboard" look.

- **As built (P3):**
  - **Lead:** a written summary sentence ("In the last session, Claude finished one feature and fixed one bug. Still open: …"). A ledger beside it shows one thin segmented bar per kind. There is no row of KPI tiles.
  - **Sections:** Features (Working on / Planned / Done), Bugs (open vs closed), Security threats (an open-threats step line with a table view, plus lists), Timeline (one session at a time, grouped by prompt), Activity (test-run strip, tools, files), Insights.
  - **Checked by screenshot** in light, dark, a 390 px phone width and the empty state.
  - **Refresh:** re-rendered at every Stop, which costs about 50 ms per turn.

### 4.6 Live companion mod (optional, later)
A TypeScript function-hook module:
- A status line such as `▲2 features · ●1 bug open · ⚠0 high`.
- A side pane with the insights feed and the current task.
- A toast on `threat-opened` and `guard-hit`.
- It reads `observe.json` through `$.fs`, or listens to `tool.call` directly.

It lives in `companion/` with its own `plugin.json` so that the Python plugin keeps working without it.

### 4.7 As built (P6)

- **Companion mod (`companion/`):**
  - **What it shows:** the status line, for example `1 done, 1 in progress | 1 open bug | 2 threats (high) | tests failing`. `/progress` opens a pane with work in progress, open bugs, security and the latest insights. Toasts appear for new risk-level and failing-streak insights.
  - **Checks:** it type-checks clean, its 5 tests pass on terminal, desktop, VS Code and mobile, and it validates.
  - **In a real session:** it loaded with no hook errors and computed its status from real data.
- **Observer review:**
  - **How it runs:** `/cyber-plug:observe-review` starts the read-only `observer` agent. It only runs when the user starts it.
  - **Real-session result:** on the P2 dogfood project it flagged "F-1 marked done but the only test run failed (pytest missing)", citing the timeline lines as evidence. It also recorded an edge-case gap, and changed no files.

## 5. Data contract (`observe.json`, schema_version 1)

Defined in `observe/schema.json` and checked by `observe/validate.py`, a stdlib validator that supports only the keywords the schema uses. State lives in `<project>/.cyberplug/observe/observe.json`. Keys are snake_case, matching the scanner's JSON.

| Key | Holds |
|---|---|
| `sessions[]` | id, start and end, source, model, turns, tool calls and failures, compactions, the last 50 prompts (`text_untrusted`) |
| `features[]` | `F-n`, `title_untrusted`, status `planned/in_progress/done/blocked/dropped`, `source` reported or inferred, files, notes, `history[]` |
| `bugs[]` | `B-n`, title, severity, status `found/fixing/fixed/wontfix`, `cause_untrusted`, `fix_untrusted`, files, `history[]` |
| `threats[]` | 16-hex fingerprint (rule + file + snippet, line-independent), `origin` static or runtime, `state` `open/fixed/accepted/blocked`, opened and fixed timestamps and sessions, `seen_count`, `history[]` |
| `insights[]` | `I-n`, rule, level `info/warn/risk`, `message_untrusted`, `evidence_untrusted[]` |
| `activity` | files touched, tool counts, commands run and failed, test runs and their last status |
| `counters` | the next id per kind, so ids are never reused |

Every free-text field ends in `_untrusted` and is sanitized on the way in. Caps: 100 sessions, 50 prompts per session, 50 history entries per item, 500 insights, 2000 files touched.

## 6. Security and privacy

Recording an agent is sensitive data. These rules are not negotiable:
- All captured text passes through `sanitize`. Secrets are redacted before anything touches disk.
- Fields that contain prompt or repo text use the `_untrusted` suffix.
- Store excerpts, not full output. Ship with a retention limit.
- All data lives under `.cyberplug/`, which is git-ignored by default.
- Context injected back into the agent (ledger summary at `SessionStart`) is fenced as data. A ledger entry must never act as an instruction. This blocks the path "prompt injection → ledger → next session".
- The live server binds to loopback only, requires a token, is read-only, and has no CORS.
- Hooks fail open and never make network calls.
- Run `/security-review` on each phase's diff, then `cyber-plug` itself on the repo, before tagging a phase.

## 7. Phases

| Phase | Scope | Done when |
|---|---|---|
| **P0 Contract** ✅ | `observe/schema.json`, `state.py` load/save/merge, fixtures of real hook payloads | schema tests pass |
| **P1 Capture** ✅ | `hooks/observe_hook.py` for all events, guard → event bridge, rotation | hook payload fixtures → expected jsonl; <50 ms per call |
| **P2 Ledger** ✅ | MCP `log_*`/`get_ledger`, `observe-log` skill, SessionStart summary, inference (test fail→pass) | an end-to-end session shows features and bugs in `observe.json` |
| **P3 Dashboard** ✅ | design pass, `observe.html`, `observe report` CLI and the `/cyber-plug:observe` skill | the snapshot opens offline and renders every section from fixture data |
| **P4 Threat lifecycle** ✅ | incremental scan on Stop, fingerprint diff, merge with full scans | a fixture edit opens a threat, then a fix closes it |
| **P5 Live** ✅ | analyzer rules, `observe serve` with SSE, insights feed | rules unit-tested; the dashboard updates while a session runs |
| **P6 Companion and review** ✅ | TS mod (status, pane, toasts), `observer` agent and `observe-review` skill | `claude plugin validate` and `claude plugin test` pass |
| **P7 Ship** ✅ | README, `marketplace.json`, defaults review, first git commit and tag | installs with one `/plugin install` line |

### 7.1 As built (P7)

- **Self-scan:** the scan of the plugin's own code found a literal zero-width space in a test (true positive). After fixing it the scan scores 100/100.
- **Security review:** the `/security-review` skill needs a base branch, so the review was done by hand. It found that a repository could plant `.cyberplug/observe/observe.json` and inject text through the session-start summary. **Fixed:** the state is HMAC-signed with a per-machine key, and unsigned, tampered or other-machine files are set aside as foreign. Also hardened: `..` paths are excluded from rescans, and the companion strips control characters.
- **Shipping files:** README sections, `.claude-plugin/marketplace.json` listing both plugins, version 0.2.0, and a settings table in which every feature is on by default and has its own `off` switch.
- **Commit and publish:** `v0.2.0`, published at https://github.com/Nikhilthalappalli/cyber-plug, with the README install lines filled in.

### 7.2 Follow-up audit and 0.3.0

An audit against this plan, after publishing, found these gaps. All are closed in 0.3.0:
- **Threat trend:** dropped in the unslop redesign, now back as the Security view's chart.
- **Time and tokens per task:** feature time comes from its history. Tokens are read from the session transcript (`observe/tokens.py`).
- **Command health:** shown on the Activity view.
- **Fix edits:** the edits between a test failure and the next pass are recorded on the inferred bug.
- **Docs:** they described the old dashboard and are updated.
- **Install from GitHub:** tested in an isolated config, including the README's one-step form.
- **CI:** added for Windows, macOS and Linux on Python 3.11 and 3.13.
- **Security review:** `/security-review` ran on the 0.3.0 branch and found nothing.

## 8. Skills to use while building

| Area | Skill / tool |
|---|---|
| Dashboard look | `frontend-design`, `artifact-design` |
| Charts, KPI tiles, sparklines | `dataviz` |
| Security of each phase | `/security-review`, plus cyber-plug's own scan |
| Code quality after each phase | `/simplify`, `/code-review` |
| Live pane, status line, toasts | `plugin-authoring` |
| Hook wiring and permissions while dogfooding | `update-config` |

The "Cloudflare security audit" and "unslop" skills you mentioned are not installed in this environment. Install them as plugins, or the rows above stand in for them.

## 9. Decisions needed

1. **Packaging:** extend `cyber-plug` (recommended, because it shares the hooks, sanitizer and scanner), or ship a separate plugin `observe` that depends on it?
2. **LLM insights:** keep them opt-in only (recommended), or run an automatic cheap review on every `Stop`?
3. **Scope of history:** per project only (recommended), or also a global cross-project view under `~/.cyberplug/`?
4. **Live UI priority:** the browser dashboard first (works everywhere, recommended), or the in-terminal pane first?
