---
name: observe
description: Open the agent progress dashboard, showing features, bugs found and fixed, security threats open and fixed, the session timeline, test runs and live insights. Use when the user asks to see the dashboard, a progress page, a live view of what Claude is doing, or what Claude did in visual form.
argument-hint: "[--live] [path]"
---

# Progress dashboard

Arguments: `$ARGUMENTS` (`--live` for a page that updates by itself, and an optional project path).

## Without `--live`: the offline file

1. Call `mcp__plugin_cyber-plug_scanner__observe_dashboard` with `path` set to the argument, or to the
   current project. If the MCP server is unavailable, run
   `python "${CLAUDE_PLUGIN_ROOT}/cyberplug.py" observe report <path>`.
2. Give the user the dashboard path. It is a single offline file, so it opens directly in a browser,
   and it is refreshed automatically at the end of every turn.

## With `--live`: the live page

1. Call `mcp__plugin_cyber-plug_scanner__observe_live` with the same `path`.
2. Give the user the returned link and say three things:
   - The page updates by itself as you work.
   - Only their own computer can open it.
   - It stops when this Claude Code session ends.

   The link contains a private token. Don't repeat it anywhere else, and don't fetch it yourself.
3. If the MCP server is unavailable, tell the user they can run
   `python "${CLAUDE_PLUGIN_ROOT}/cyberplug.py" observe serve <path> --open` in their own terminal.

## Either way

Add one or two sentences from the counts: features done and in progress, bugs open and fixed, open
threats. For details, suggest `/cyber-plug:observe-status`.
