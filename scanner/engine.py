"""Scan orchestration: walk -> fingerprint -> pick detectors -> run -> dedup -> score -> cache."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .detectors.base import Detector, ScanContext, ScanOptions
from .findings import CATEGORIES, Finding, dedup
from .fs import walk, walk_focused
from .scoring import ScoreCard, score
from .stacks import StackProfile, fingerprint

STATE_DIR = ".cyberplug"
LAST_SCAN = "last_scan.json"
STATE_FILE = "state.json"
PROBE_FINDINGS = "probe_findings.json"


def registry() -> list[Detector]:
    from .detectors.ai_agentic import AIAgenticDetector
    from .detectors.claude_config import ClaudeConfigDetector
    from .detectors.config_infra import ConfigInfraDetector
    from .detectors.deps import DependencyDetector
    from .detectors.sast import SastDetector

    return [AIAgenticDetector(), ClaudeConfigDetector(), SastDetector(), DependencyDetector(), ConfigInfraDetector()]


@dataclass
class Strategy:
    detector: str
    category: str
    ran: bool
    reason: str
    findings: int = 0
    seconds: float = 0.0


@dataclass
class ScanResult:
    root: str
    scanned_at: str
    duration: float
    files_scanned: int
    profile: StackProfile
    findings: list[Finding]
    scorecard: ScoreCard
    strategies: list[Strategy] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "tool": "cyber-plug",
            "version": __version__,
            "root": self.root,
            "scanned_at": self.scanned_at,
            "duration_seconds": round(self.duration, 2),
            "files_scanned": self.files_scanned,
            "stack": self.profile.to_dict(),
            "score": self.scorecard.to_dict(),
            "strategies": [s.__dict__ for s in self.strategies],
            "notes": self.notes,
            "findings": [f.to_dict() for f in self.findings],
        }


def state_dir(root: Path) -> Path:
    d = root / STATE_DIR
    d.mkdir(exist_ok=True)
    ignore = d / ".gitignore"
    if not ignore.exists():
        ignore.write_text("# cyber-plug scan cache; never commit\n*\n", encoding="utf-8")
    return d


def _load_probe_findings(path: Path) -> list[Finding]:
    try:
        return [Finding.from_dict(d) for d in json.loads(path.read_text(encoding="utf-8"))]
    except (OSError, ValueError, TypeError):
        return []


def _load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def scan(root: str | Path, categories: list[str] | None = None, network: bool = True,
         exclude: list[str] | None = None, persist: bool = True,
         detectors: list[Detector] | None = None, only: list[str] | None = None) -> ScanResult:
    """Scan a project.

    `only` (project-relative posix paths) makes an incremental scan: the stack is still
    fingerprinted from every file so strategies are chosen correctly, but detectors see only
    those files and only findings in them are kept. Incremental scans never persist: they
    must not replace the last full result or advance cross-scan baselines (tool hashes).
    """
    started = time.perf_counter()
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"not a directory: {root_path}")
    wanted = set(categories) if categories else None
    if wanted:
        unknown = wanted - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown categories: {sorted(unknown)}")
    only_set = {p.replace("\\", "/") for p in only} if only is not None else None
    if only_set is not None:
        persist = False

    # An incremental scan reads only the changed files and the folders above them, not the whole project.
    walked = walk(root_path, exclude_globs=exclude) if only_set is None else walk_focused(root_path, sorted(only_set))
    profile = fingerprint(walked.files)
    sdir = state_dir(root_path) if persist else None
    ctx = ScanContext(
        root=root_path,
        files=walked.files if only_set is None else [f for f in walked.files if f.rel in only_set],
        profile=profile,
        options=ScanOptions(network=network, categories=wanted),
        previous_state=_load_json(sdir / STATE_FILE) if sdir else {},
    )
    if walked.truncated:
        ctx.notes.append(f"File limit reached; scanned the first {len(walked.files)} files only.")
    ctx.notes.extend(f"Skipped {s}" for s in walked.skipped[:50])

    findings: list[Finding] = []
    strategies: list[Strategy] = []
    for det in detectors if detectors is not None else registry():
        if wanted and det.category not in wanted:
            continue
        ok, reason = det.applies(ctx)
        strat = Strategy(detector=det.name, category=det.category, ran=ok, reason=reason)
        if ok:
            t0 = time.perf_counter()
            try:
                produced = [f for f in det.run(ctx) if not wanted or f.category in wanted]
            except Exception as exc:  # one broken detector must not sink the scan
                produced = []
                ctx.notes.append(f"Detector {det.name} failed: {type(exc).__name__}: {exc}")
            strat.findings = len(produced)
            strat.seconds = round(time.perf_counter() - t0, 3)
            findings.extend(produced)
        strategies.append(strat)

    if not wanted or "dynamic" in wanted:
        probe_file = sdir / PROBE_FINDINGS if sdir else None
        probed = _load_probe_findings(probe_file) if probe_file else []
        findings.extend(probed)
        strategies.append(Strategy(
            detector="Dynamic probes (local, opt-in)", category="dynamic", ran=probe_file is not None and probe_file.exists(),
            reason=("merged results of the last local probe run" if probe_file and probe_file.exists()
                    else "not run; opt-in via probe_local_app against your own app on localhost"),
            findings=len(probed),
        ))

    if only_set is not None:  # a detector may still report on files it read itself; keep the scope exact
        findings = [f for f in findings if f.file in only_set]
    findings = dedup(findings)
    result = ScanResult(
        root=str(root_path), scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        duration=time.perf_counter() - started, files_scanned=len(ctx.files), profile=profile,
        findings=findings, scorecard=score(findings), strategies=strategies, notes=ctx.notes,
    )
    if sdir:
        (sdir / LAST_SCAN).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        if ctx.state:
            merged = {**ctx.previous_state, **ctx.state}
            (sdir / STATE_FILE).write_text(json.dumps(merged, indent=2), encoding="utf-8")
        _sync_observe(root_path, result, wanted)
    return result


def _sync_observe(root: Path, result: ScanResult, categories: set[str] | None) -> None:
    """Merge a full scan into the observe threat history. Best effort: never fails the scan."""
    try:
        from observe import capture, state as observe_state
        from observe.ledger import current_session

        if not capture.enabled():
            return
        findings = [f.to_dict() for f in result.findings]
        observe_state.update(root, lambda st: observe_state.sync_threats(
            st, findings, scope_categories=categories, session=current_session(st)), timeout=5)
    except Exception as exc:  # noqa: BLE001
        result.notes.append(f"Progress tracking not updated: {type(exc).__name__}: {exc}")


def load_last(root: str | Path) -> dict | None:
    data = _load_json(Path(root).resolve() / STATE_DIR / LAST_SCAN)
    return data or None
