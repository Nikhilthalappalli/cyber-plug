# Remove invisible and bidirectional characters

**Why it matters.** Zero-width, bidi-override and Unicode "tag" characters are invisible in editors and code review, but compilers and models read them. They can hide instructions in prompts, or make code behave differently from how it reads (Trojan Source, CVE-2021-42574).

**Fix**
- Delete the characters. The finding's snippet shows them as `<U+XXXX>`.
- Add a CI or pre-commit check. Running `cyberplug scan --category ai_agentic --fail-on high` reports `AI-HIDDEN-TEXT` and `CC-HIDDEN-TEXT` findings.
- Configure your editor to render invisible characters (VS Code: `editor.unicodeHighlight.invisibleCharacters`).

**References:** CWE-1007, OWASP LLM01:2025.
