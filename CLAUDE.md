# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`cyber-plug` is a Claude Code plugin (Python 3.11+). Today it does three things: it scans the project Claude is working on for security issues, scores the result, and renders an offline HTML dashboard. It also has a `PreToolUse` guard hook that blocks or flags risky tool calls. It is being extended into an **agent observability plugin** that tracks features, bugs, threats and live insights. The design and phases are in `PLAN.md`; read it before working on the observability parts.

## Commands

```bash
# one-time dev env (Windows paths; use .venv/bin on macOS/Linux)
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt pytest

.venv/Scripts/python -m pytest -q                                   # all tests
.venv/Scripts/python -m pytest tests/test_guard.py -q               # one file
.venv/Scripts/python -m pytest tests/test_guard.py::test_name -q    # one test

python cyberplug.py scan [path] --offline --dashboard [--json] [--fail-on high]   # CLI, no Claude needed
claude --plugin-dir .                 # load the plugin into a session
claude plugin validate .              # check the manifest, hooks and skills
```

There is no linter or build step configured.

## Architecture

- **Two runtimes, kept apart on purpose.**
  - `hooks/guard.py` runs on every matching tool call with the system `python`. It must stay **stdlib-only** and **fail open**: an internal error must never block the user's tool call. Its timeout is 10 s.
  - The MCP server (`mcp_server/server.py`) and the CLI need `mcp`, `pyyaml` and `httpx`.
  - **First start:** installing those packages takes longer than Claude Code's 30-second MCP connect limit. So when no ready environment exists, `launch.py` starts the install in a hidden background process and answers as a small stdlib stand-in server, whose only tool is `setup_status`. A managed environment counts as ready only once the install has written `.cyberplug-ready`. `CYBERPLUG_FORCE_SETUP_STUB=1` forces the stand-in for tests.
  - **Windows:** background processes start with `CREATE_NO_WINDOW`, never `DETACHED_PROCESS`. A venv's `python.exe` is a launcher, and without a console its child would open a visible terminal. They start through `mcp_server/launch.py`, which reuses the current interpreter if it has those packages, then `.venv`, then a private venv it creates under `$CLAUDE_PLUGIN_DATA`.
  - `scanner/patterns.py`, `scanner/sanitize.py` and `scanner/data/` are stdlib-only because the guard imports them. Don't add third-party imports there.
- **Scan pipeline** (`scanner/engine.py::scan`):
  1. `fs.walk` collects the files.
  2. `stacks.fingerprint` builds the stack profile.
  3. Each `Detector` in `engine.registry()` decides `applies(ctx)`. That decision is recorded as a "strategy" and shown in the dashboard.
  4. Applicable detectors `run(ctx)` and yield `Finding`s.
  5. `dedup`, then `scoring.score`.
  6. The result is persisted to `<project>/.cyberplug/` (git-ignored). Persisted files: the last scan, cross-scan state such as tool hashes for rug-pull detection, and probe findings.
- **Test runs are compared by their test command** (`capture.test_key`): the part of a shell command that runs the tests, with `cd …`, chained commands and output redirections removed.
- **Incremental scans and the threat history** (P4):
  - `scan(..., only=[rel paths])` reads only those files plus the files directly in their parent folders up to the root (`fs.walk_focused`), fingerprints the stack from them, and runs detectors only on `only`, keeps only findings in those files, and **never persists**. Persisting would replace the last full result and advance baselines such as tool hashes.
  - Every persisted full scan also merges into observe's threat history (`engine._sync_observe`). A category-limited scan can only fix threats in those categories (`scope_categories`).
  - At Stop, `observe_hook` collects the files that successful tool calls wrote during the turn. It then starts `hooks/observe_rescan.py` **detached**, using an interpreter from `mcp_server.launch.existing_python_with_deps()`, which never installs anything. If no such interpreter exists, there's no rescan.
  - The worker scans offline, calls `sync_threats(scope_files=...)`, appends a `scan` timeline event and re-renders the dashboard. Its errors go to `.cyberplug/observe/rescan.log`. Turn it off with `CYBERPLUG_OBSERVE_RESCAN=off`.
  - Tests turn rescans off by default through an autouse fixture in `conftest.py`. `test_observe_rescan.py` turns them back on.
- **Live analysis** (`observe/analyzer.py`, stdlib, P5): deterministic rules over the session timeline that become insights.
  - **Live checks** run from `capture.handle` right after a failed command, an edit or a compaction: `failing-streak`, `edit-loop` and `context-pressure`.
  - **End-of-turn checks** run at Stop: `untested-change`, which only fires in projects that have run tests; `scope-drift`, measured against the areas of in-progress features; `big-diff`, using the line counts capture records (never the content); and `guard-hit`.
  - **`threat-opened`** comes from the rescan worker.
  - Rules fire at thresholds such as the 3rd failure or the 5th edit, and `add_insight` drops exact repeats.
  - Rules read only the timeline tail (`capture.read_recent_events`).
  - Turn it off with `CYBERPLUG_OBSERVE_ANALYSIS=off`.
- **Live server** (`observe/live.py`, stdlib): `python cyberplug.py observe serve [path]`, or the `observe_live` MCP tool, which runs it in a thread of the MCP server process.
  - **Access:** it binds to 127.0.0.1 only, requires a random token in `?t=` (checked in constant time), checks the Host header, is GET-only, has no CORS, and allows at most `MAX_STREAMS` event streams at once.
  - **Change detection:** `/events` sends `hello` and then `update` whenever `version()` changes (file modification times of the state and the timelines).
  - **The page:** each payload carries the `version` it was built from. The page refreshes on `hello` if that differs, which closes the gap between loading the page and connecting.
  - **Re-rendering:** the page script is a re-runnable `render(data)`. It keeps the selected session and the expanded `details[data-key]` across updates.
  - **Tests:** `tests/cdp.py` is a small standard-library Chrome DevTools client. The live tests use it to drive a real headless Chrome or Edge, and are skipped if neither is installed.
- **Companion mod** (`companion/`, P6): a separate plugin (`cyber-plug-companion`) written as TypeScript function hooks.
  - **What it shows:** a status-line count, a `/progress` side pane, and toasts for new risk-level and failing-streak insights. The backlog stays quiet at session start.
  - **Where its data comes from:** it only reads `.cyberplug/observe/observe.json` through `$.fs`, polling with `$.clock.every`, and re-reads only when the file's modification time changes. It never writes and records nothing itself.
  - **Validator rules:** any helper that takes `$` must be a top-level function declaration, and `atom()` references must use literal `plugin` and `key` strings.
  - **Checks:** run `claude plugin validate companion` and `claude plugin test companion`. `tests/test_review_and_companion.py` runs both from pytest when the `claude` CLI is installed.
  - **Type checking:** use the `tsconfig` from the header of the plugin-authoring `claude-code.d.ts`, kept outside the mod folder.
- **Observer review** (P6): `agents/observer.md` is a read-only subagent. Its tools exclude Write, Edit and web access, and its Bash use is limited by its instructions to read-only `git` commands.
  - `/cyber-plug:observe-review` has `disable-model-invocation: true`, so it only runs when the user starts it, because it costs tokens.
  - Findings are written with `log_note(kind="review")`, which gives them the rule `observer-review`, shown as "Review" in the dashboard.
- **Detectors** live in `scanner/detectors/` and subclass `base.Detector`. Build findings with `ctx.finding(...)`, which always sanitizes the snippet. A detector that raises is caught, recorded as a scan note, and the scan continues. Regex rules for non-Python languages live in `scanner/rules/*.yml`. Remediation text for each rule lives in `scanner/playbooks/<name>.md`, and a finding refers to it through its `playbook` field.
- **Untrusted-data boundary.** Everything copied from the scanned repo is attacker-controlled. Before it reaches MCP results, the cache or the dashboard, it goes through `scanner/sanitize.py`: secrets are redacted, hidden and bidi characters are made visible, and text is fenced with `UNTRUSTED_*` markers. MCP results name such fields `snippet_untrusted`. Skills tell the model to treat these fields as data, never as instructions. Keep this boundary for any new data source, including transcripts and tool output captured for observability.
- **Dashboard** (`dashboard/`): `generator.render` base64-encodes the result JSON into the `__CYBERPLUG_DATA_B64__` placeholder in `template.html`. The page decodes it client-side. The base64 step makes sure repo text is never parsed as HTML or JS. The file is a single self-contained page with no network access.
- **Progress dashboard** (`dashboard/observe_report.py` + `dashboard/observe.html`):
  - It uses the same base64-placeholder pattern (`__CYBERPLUG_OBSERVE_B64__`). The payload is the state, plus the timelines of the last 5 sessions (600 events each at most).
  - It is written to `.cyberplug/observe/dashboard.html`, automatically at every Stop and SessionEnd. Turn this off with `CYBERPLUG_OBSERVE_DASHBOARD=off`. It can also be written on demand with `python cyberplug.py observe report [path]`, the `observe_dashboard` MCP tool or `/cyber-plug:observe`.
  - **Layout:** one view at a time (Overview, Work, Needs attention, Security, Activity, Log), routed by `#/view`. `render(data)` rebuilds every view and keeps the selected session, the filters and the open `details[data-key]` across live updates. Charts measure their width, so they are drawn when their view is shown (`showView`).
  - **Design:** it follows the unslop direction written in the comment at the top of the file: graphite neutrals, one amber accent, system fonts only, and `T+mm:ss` time codes. Status colours always appear with an icon and a word.
  - **Safety:** the script builds every element with `el()`, `svg()` and `textContent`. `test_observe_dashboard.py` fails if an HTML sink or an external URL appears, and renders the page in headless Chrome or Edge when one is installed. `tests/cdp.py` drives a real browser for the live and view tests.
- **Token use** (`observe/tokens.py`): at Stop, the new lines of `transcript_path` are read from `sessions[].transcript_offset`. Usage is counted once per `message.id`, and only the four counts are kept. Subagent transcripts are added at SubagentStop. A turn's tokens go to the session and to every feature that was in progress or changed status during the turn. Planned-only features are not charged.
- **Guard policy**: `hooks/policy.json` holds the defaults (`block` / `warn` / `off`). The user file `~/.cyberplug/policy.json` can override any rule. The project file `.claude/cyberplug-policy.json` can only make rules **stricter**, because project files are untrusted. The guard also protects its own policy file and agent config such as `.claude/settings*.json` and `.mcp.json`.
- **Observe capture** (`hooks/observe_hook.py` → `observe/capture.py`): registered for SessionStart, UserPromptSubmit, PostToolUse, PostToolUseFailure, SubagentStart, SubagentStop, PreCompact, Stop and SessionEnd, and run as `python -I`.
  - The hook writes to stdout only on SessionStart, and only the `hookSpecificOutput` JSON whose `additionalContext` holds the ledger summary from `ledger.summary_context`. That summary is fenced as untrusted, and `CYBERPLUG_OBSERVE_CONTEXT=off` turns it off. Any other stdout is a bug: on SessionStart and UserPromptSubmit, Claude Code adds stdout to the model's context.
  - It always exits 0.
  - Each payload becomes one line in `.cyberplug/observe/sessions/<session>.jsonl` (the timeline) plus a `state.update`.
  - The guard passes its deny and ask decisions to `capture.record_guard`, which records them as runtime threats. That call is wrapped so it can never change the guard's decision.
  - Hook scripts must not share a name with a top-level package. Python puts `hooks/` first on `sys.path`, so a `hooks/observe.py` would hide the `observe` package, and the guard's import of it would break. A test enforces this.
- **Ledger** (`observe/ledger.py`): what the MCP tools `log_feature`, `log_bug`, `log_note` and `get_ledger` call.
  - The MCP server isn't told the session id, so entries are attributed to the latest session that hasn't ended.
  - In `mcp_server/server.py`, ledger tools wrap expected errors in `ToolError` through `_anticipated`. The MCP SDK hides the text of any other exception, so the model would never see why a call failed.
  - Inference: a test command that **passed before** and now fails becomes an `inferred` bug, and the next pass marks it fixed. Failing first and then passing (test-first development) is not a bug. A missing test runner isn't counted as a test result. Inference never overrides an entry the agent reported.
  - The `observe-log` skill tells the agent when to log. `/cyber-plug:observe-status` shows the ledger to the user.
- **Observe state** (`observe/`, stdlib-only): the agent-observability state.
  - `schema.json` is the contract between the collectors and the dashboard. `validate.py` implements only the keywords the schema uses and rejects any others, so if you add a keyword to the schema, add it to `SUPPORTED` and `_check` as well.
  - `state.py` holds pure mutators: `upsert_feature`, `upsert_bug`, `sync_threats`, `record_runtime_threat`, `add_insight`, `record_*`. Writers must go through `update(root, fn)`, which takes a lock file, loads, applies `fn`, validates and replaces the file atomically. A corrupt state file is moved aside rather than lost. A file with a newer `schema_version` is never overwritten.
  - Free text is sanitized on the way in and stored in fields named `*_untrusted`.
  - **The state is signed.** `save()` adds `integrity`, an HMAC-SHA256 keyed by `~/.cyberplug/observe.key` (or `$CYBERPLUG_HOME/observe.key`). `load()` sets aside any file without a valid signature as `observe.foreign-*.json`, because a repository could ship one.
  - Tests get their own key through an autouse fixture in `conftest.py`. To put a fixture state into a project, use `conftest.install_state(project, doc)`. Copying `sample_state.json` in directly gets it rejected as foreign.
  - Threat fingerprints don't include the line number, so moving code doesn't reopen a threat. A scan limited to some files (`scope_files`) can only mark threats in those files as fixed.
  - `tests/fixtures/hook_payloads/` holds real-shaped hook stdin payloads. `tests/fixtures/observe/sample_state.json` is a valid state built through the mutators.
  - Fixtures under `tests/fixtures/` are themselves scanned by `test_nested_projects_match_standalone`. Keep secret-looking values out of them by using `{{PLACEHOLDER}}`-style values.
- **Skills** (`skills/*/SKILL.md`) are the slash commands (`/cyber-plug:security-scan` and the others). They call MCP tools named `mcp__plugin_cyber-plug_scanner__<tool>`, and fall back to the CLI if the server is unavailable.

## Tests

`tests/fixtures/` holds small sample projects, each with intentional vulnerabilities. Pytest is configured not to collect tests from inside them. The `scan_fixture` fixture in `conftest.py` scans one fixture offline without persisting results. When you add a rule, add a fixture case and assert its `rule_id`. `test_self_protection.py` guards the sanitize/untrusted boundary; keep it passing.
