import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))


@pytest.fixture
def scan_fixture():
    from scanner.engine import scan

    def _scan(name: str, **kw):
        kw.setdefault("network", False)
        kw.setdefault("persist", False)
        return scan(FIXTURES / name, **kw)

    return _scan


def rule_ids(result) -> set[str]:
    return {f.rule_id for f in result.findings}


@pytest.fixture(autouse=True)
def _no_background_rescans(monkeypatch):
    """The Stop hook starts a detached rescan; tests opt in explicitly (test_observe_rescan.py)."""
    monkeypatch.setenv("CYBERPLUG_OBSERVE_RESCAN", "off")


@pytest.fixture(autouse=True)
def _private_signing_key(tmp_path_factory, monkeypatch):
    """The observe state is signed with a per-machine key; tests use their own, never the user's."""
    monkeypatch.setenv("CYBERPLUG_HOME", str(tmp_path_factory.getbasetemp() / "cyberplug-home"))


def install_state(project, fixture_state: dict):
    """Write a fixture state into a project the way the plugin would (signed), so load() trusts it."""
    from observe import state as S

    data = dict(fixture_state)
    data.pop("integrity", None)
    S.save(project, data)
