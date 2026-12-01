# Keep credentials out of code, prompts and config

**Why it matters.** Anything in the repository is visible to everyone with read access and to every AI tool that reads the file. It also persists in git history, and system prompts are routinely extracted by users.

**Fix**
1. **Rotate the credential first.** Removing it from the file does not remove it from history.
2. Load it from the environment or a secret manager.
3. Give models capabilities through tools that hold the credential server-side, never the credential itself.
4. Add a secret scanner to CI and pre-commit (gitleaks, trufflehog, GitHub secret scanning).

```python
client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
```

**References:** CWE-798, OWASP LLM02:2025 Sensitive Information Disclosure, LLM07:2025 System Prompt Leakage.
