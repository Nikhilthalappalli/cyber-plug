"""Safe repository walker and per-scan file context.

Never executes or imports project code, never follows symlinks out of the
scan root, skips vendored/build directories, virtualenvs, binaries and huge files.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

DEFAULT_EXCLUDE_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".next", ".nuxt", ".svelte-kit", "target", ".gradle",
    ".terraform", "coverage", ".idea", "site-packages", ".cyberplug",
})

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 25_000

LANG_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".rb": "ruby", ".php": "php",
    ".rs": "rust", ".cs": "csharp", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".ps1": "powershell", ".psm1": "powershell",
    ".md": "markdown", ".mdc": "markdown", ".txt": "text", ".prompt": "prompt",
    ".j2": "template", ".jinja": "template", ".jinja2": "template", ".hbs": "template",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml",
    ".tf": "terraform", ".html": "html", ".htm": "html", ".vue": "javascript", ".svelte": "javascript",
    ".env": "dotenv", ".ini": "ini", ".cfg": "ini", ".xml": "xml", ".gradle": "gradle",
}

CODE_LANGUAGES = frozenset({
    "python", "javascript", "typescript", "go", "java", "kotlin", "ruby", "php",
    "rust", "csharp", "shell", "powershell",
})


def language_for(name: str) -> str | None:
    lower = name.lower()
    if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return "dockerfile"
    if lower == ".env" or lower.startswith(".env."):
        return "dotenv"
    return LANG_BY_EXT.get(os.path.splitext(lower)[1])


@dataclass
class SourceFile:
    path: Path
    rel: str
    language: str | None
    size: int
    _text: str | None = field(default=None, repr=False)
    _lines: list[str] | None = field(default=None, repr=False)

    @property
    def name(self) -> str:
        return PurePosixPath(self.rel).name

    def under(self, *prefixes: str) -> bool:
        """True if the file sits in one of these directories at any depth (monorepo friendly)."""
        rel = "/" + self.rel.lower()
        return any(("/" + p.lower().strip("/") + "/") in rel for p in prefixes)

    def matches(self, pattern: str) -> bool:
        """fnmatch against the path relative to the scan root or to any sub-project."""
        return fnmatch.fnmatch(self.rel, pattern) or fnmatch.fnmatch(self.rel, "*/" + pattern)

    def text(self) -> str:
        if self._text is None:
            try:
                self._text = self.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._text = ""
        return self._text

    def lines(self) -> list[str]:
        if self._lines is None:
            self._lines = self.text().splitlines()
        return self._lines

    def line_of(self, offset: int) -> int:
        return self.text().count("\n", 0, offset) + 1

    def line_text(self, lineno: int) -> str:
        lines = self.lines()
        return lines[lineno - 1] if 0 < lineno <= len(lines) else ""

    @property
    def minified(self) -> bool:
        if ".min." in self.name:
            return True
        lines = self.lines()
        return bool(lines) and len(lines) < 5 and self.size > 20_000


@dataclass
class WalkResult:
    files: list[SourceFile]
    skipped: list[str]
    truncated: bool


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return True


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except (ValueError, OSError):
        return False


def walk(root: str | os.PathLike, exclude_globs: list[str] | None = None,
         max_bytes: int = MAX_FILE_BYTES, max_files: int = MAX_FILES) -> WalkResult:
    root_path = Path(root).resolve()
    globs = exclude_globs or []
    files: list[SourceFile] = []
    skipped: list[str] = []
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        here = Path(dirpath)
        kept = []
        for d in dirnames:
            full = here / d
            if d in DEFAULT_EXCLUDE_DIRS or full.is_symlink() or (full / "pyvenv.cfg").exists():
                continue
            rel_dir = full.relative_to(root_path).as_posix()
            if any(fnmatch.fnmatch(rel_dir, g) for g in globs):
                continue
            kept.append(d)
        dirnames[:] = sorted(kept)

        for fname in sorted(filenames):
            full = here / fname
            rel = full.relative_to(root_path).as_posix()
            if any(fnmatch.fnmatch(rel, g) for g in globs):
                continue
            if full.is_symlink() and not _is_within(full, root_path):
                skipped.append(f"{rel} (symlink outside scan root)")
                continue
            try:
                size = full.stat().st_size
            except OSError:
                continue
            if size > max_bytes:
                skipped.append(f"{rel} (larger than {max_bytes} bytes)")
                continue
            if _is_binary(full):
                continue
            if len(files) >= max_files:
                truncated = True
                break
            files.append(SourceFile(path=full, rel=rel, language=language_for(fname), size=size))
        if truncated:
            break

    return WalkResult(files=files, skipped=skipped, truncated=truncated)


MAX_FILES_PER_DIR = 200


def walk_focused(root: str | os.PathLike, rels: list[str], max_bytes: int = MAX_FILE_BYTES) -> WalkResult:
    """The given project-relative files, plus the files directly inside each of their parent folders
    up to the root (where manifests such as package.json, pyproject.toml and .mcp.json live), plus
    the project's .claude/ folder. Enough to fingerprint the stack for an incremental scan without
    walking, or opening, the rest of a large project."""
    root_path = Path(root).resolve()
    seen: set[str] = set()
    files: list[SourceFile] = []
    skipped: list[str] = []

    def add(full: Path) -> None:
        try:
            rel = full.relative_to(root_path).as_posix()
        except ValueError:
            return
        if rel in seen:
            return
        seen.add(rel)
        if full.is_symlink() and not _is_within(full, root_path):
            skipped.append(f"{rel} (symlink outside scan root)")
            return
        try:
            if not full.is_file():
                return
            size = full.stat().st_size
        except OSError:
            return
        if size > max_bytes:
            skipped.append(f"{rel} (larger than {max_bytes} bytes)")
            return
        if _is_binary(full):
            return
        files.append(SourceFile(path=full, rel=rel, language=language_for(full.name), size=size))

    dirs: list[Path] = [root_path, root_path / ".claude"]
    for rel in rels:
        full = (root_path / rel).resolve()
        if not _is_within(full, root_path):
            continue
        add(full)
        parent = full.parent
        while _is_within(parent, root_path) and parent not in dirs:
            dirs.append(parent)
            if parent == root_path:
                break
            parent = parent.parent
    for d in dirs:
        try:
            entries = sorted(p for p in d.iterdir() if p.is_file())[:MAX_FILES_PER_DIR]
        except OSError:
            continue
        for p in entries:
            add(p)
    return WalkResult(files=files, skipped=skipped, truncated=False)
