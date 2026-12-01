Sample Claude Code hook stdin payloads, one per event the observe capture hook handles.
Field names follow the engine's `HookInput` types (Claude Code 2.1.x). `post_tool_use_write_secret.json`
carries the placeholder `{{FAKE_ANTHROPIC_KEY}}`; tests swap in a key-shaped value at runtime
(kept out of the file so the repo scanner does not flag the fixtures) to prove capture redacts it.
