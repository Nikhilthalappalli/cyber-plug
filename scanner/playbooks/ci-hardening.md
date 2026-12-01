# Harden CI workflows, especially ones that run AI agents

**Fix**
- Default to read-only tokens: `permissions: contents: read`. Grant writes per job.
- Pin third-party actions to full commit SHAs.
- Never expand `${{ github.event.* }}` text directly in `run:`. Pass it through `env:` and quote it.
- Never echo secrets.
- **AI agents in CI** (issue, comment or PR bots):
  - only trigger for trusted authors (`author_association`)
  - restrict the agent's allowed tools
  - give the job no write secrets it does not need
  - avoid `pull_request_target` with a checkout of fork code

```yaml
on: issue_comment
permissions:
  contents: read
  issues: write
jobs:
  agent:
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "Triaging: $TITLE"
```

**References:** CWE-78, CWE-829, OWASP LLM01:2025.
