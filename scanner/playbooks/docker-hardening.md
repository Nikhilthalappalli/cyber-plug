# Harden container images

**Fix**
- Pin base images by tag and digest.
- Run as a non-root `USER`.
- Pass secrets with BuildKit secret mounts, never `ENV`/`ARG`.
- Use `COPY` instead of remote `ADD`, and add a `.dockerignore`.
- At runtime: no `--privileged`, no `docker.sock` mount, no host networking.

```dockerfile
FROM python:3.12.7-slim@sha256:<digest>
RUN useradd --create-home app
WORKDIR /app
COPY --chown=app:app . .
RUN --mount=type=secret,id=pip_token pip install --no-cache-dir -r requirements.txt
USER app
CMD ["python", "-m", "app"]
```

**References:** CWE-250, CWE-538, CIS Docker Benchmark.
