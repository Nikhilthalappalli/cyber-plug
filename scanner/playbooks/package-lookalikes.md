# Verify package names before installing

**Why it matters.**
- Look-alike names that sit a character away from popular packages are a common way to plant malware.
- AI assistants sometimes suggest packages that do not exist; once a name is suggested repeatedly, anyone can register it ("slopsquatting").

**Fix**
- Check the package page: publisher, repository link, download counts, first-release date.
- Replace look-alikes with the intended package; remove packages that do not exist.
- Private packages: use a scoped name and pin the scope to your registry (`.npmrc`: `@corp:registry=...`; pip: `--index-url`).
- The cyber-plug guard hook warns before installing names it flags.

**References:** CWE-1357, OWASP LLM03:2025.
