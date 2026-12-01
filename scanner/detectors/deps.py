"""Dependency & supply-chain checks: known CVEs (OSV.dev), look-alike names,
packages missing from the public registry, and unpinned versions."""

from __future__ import annotations

import json
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from ..data.popular_packages import lookalike_of
from ..findings import Finding
from ..fs import SourceFile
from .base import Detector, ScanContext

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
REGISTRY_URL = {"npm": "https://registry.npmjs.org/{}", "PyPI": "https://pypi.org/pypi/{}/json"}
MAX_VULN_DETAILS = 60
MAX_REGISTRY_CHECKS = 150
TIMEOUT = 10.0

_SEV_MAP = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _version_key(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else -1 for p in re.split(r"[.\-+]", v.lstrip("v")))


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    source: str  # lockfile rel path


# --- lockfile parsers ---------------------------------------------------------

def _npm_lock(f: SourceFile) -> list[Package]:
    data = json.loads(f.text())
    out = []
    for path, meta in (data.get("packages") or {}).items():
        if not path or "version" not in meta or meta.get("link"):
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        out.append(Package("npm", name, meta["version"], f.rel))
    if not out:  # lockfile v1
        def walk(deps):
            for name, meta in (deps or {}).items():
                if "version" in meta:
                    out.append(Package("npm", name, meta["version"], f.rel))
                walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def _yarn_lock(f: SourceFile) -> list[Package]:
    out, current = [], []
    for line in f.lines():
        if line and not line.startswith((" ", "#")):
            current = []
            for spec in line.rstrip(":").split(","):
                spec = spec.strip().strip('"')
                name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
                if name:
                    current.append(name)
        else:
            m = re.match(r'\s+version:?\s+"?([^"\s]+)"?', line)
            if m and current:
                out.extend(Package("npm", n, m.group(1), f.rel) for n in dict.fromkeys(current))
                current = []
    return out


def _pnpm_lock(f: SourceFile) -> list[Package]:
    out = []
    for m in re.finditer(r"^  /?((?:@[^/@\s]+/)?[^@\s:/]+)[@/]([0-9][^:(\s]*)", f.text(), re.M):
        out.append(Package("npm", m.group(1), m.group(2), f.rel))
    return out


def _toml_packages(f: SourceFile, ecosystem: str) -> list[Package]:
    data = tomllib.loads(f.text())
    return [Package(ecosystem, p["name"], str(p["version"]), f.rel)
            for p in data.get("package", []) if "name" in p and "version" in p]


def _pipfile_lock(f: SourceFile) -> list[Package]:
    data = json.loads(f.text())
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = str(meta.get("version", "")).lstrip("=")
            if ver:
                out.append(Package("PyPI", name, ver, f.rel))
    return out


def _requirements(f: SourceFile) -> list[Package]:
    out = []
    for line in f.lines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)", line)
        if m:
            out.append(Package("PyPI", m.group(1), m.group(2), f.rel))
    return out


def _go_sum(f: SourceFile) -> list[Package]:
    out = {}
    for line in f.lines():
        parts = line.split()
        if len(parts) >= 2 and not parts[1].endswith("/go.mod"):
            out[(parts[0], parts[1])] = Package("Go", parts[0], parts[1], f.rel)
    return list(out.values())


def _gemfile_lock(f: SourceFile) -> list[Package]:
    return [Package("RubyGems", m.group(1), m.group(2), f.rel)
            for m in re.finditer(r"^    ([A-Za-z0-9_\-.]+) \(([0-9][^)]*)\)", f.text(), re.M)]


def _composer_lock(f: SourceFile) -> list[Package]:
    data = json.loads(f.text())
    return [Package("Packagist", p["name"], str(p["version"]).lstrip("v"), f.rel)
            for key in ("packages", "packages-dev") for p in data.get(key) or [] if "name" in p]


LOCKFILES = {
    "package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock, "poetry.lock": lambda f: _toml_packages(f, "PyPI"),
    "uv.lock": lambda f: _toml_packages(f, "PyPI"), "Pipfile.lock": _pipfile_lock,
    "Cargo.lock": lambda f: _toml_packages(f, "crates.io"), "go.sum": _go_sum,
    "Gemfile.lock": _gemfile_lock, "composer.lock": _composer_lock,
}


def collect_packages(ctx: ScanContext) -> tuple[list[Package], list[str]]:
    pkgs: dict[tuple[str, str, str], Package] = {}
    errors = []
    for f in ctx.files:
        parser = LOCKFILES.get(f.name)
        if parser is None and f.name.startswith("requirements") and f.name.endswith(".txt"):
            parser = _requirements
        if parser is None:
            continue
        try:
            for p in parser(f):
                pkgs.setdefault((p.ecosystem, p.name.lower(), p.version), p)
        except (ValueError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"Could not parse {f.rel}: {type(exc).__name__}")
    return list(pkgs.values()), errors


# --- detector -----------------------------------------------------------------

class DependencyDetector(Detector):
    name = "Dependencies"
    category = "deps"
    summary = "Known CVEs via OSV.dev, look-alike package names, packages missing from the registry, unpinned versions."

    def applies(self, ctx):
        if ctx.profile.package_managers:
            return True, "package managers detected: " + ", ".join(sorted(ctx.profile.package_managers))
        return False, "no package manifests or lockfiles found"

    def run(self, ctx: ScanContext) -> list[Finding]:
        packages, errors = collect_packages(ctx)
        ctx.notes.extend(errors)
        findings = self._lookalikes(ctx) + self._unpinned(ctx)
        if not ctx.options.network:
            ctx.notes.append("Offline mode: skipped CVE lookups and registry existence checks.")
            return findings
        try:
            import httpx
        except ImportError:
            ctx.notes.append("httpx not installed: skipped CVE lookups.")
            return findings
        with httpx.Client(timeout=TIMEOUT, headers={"User-Agent": "cyber-plug-scanner"}) as client:
            try:
                findings += self._cves(ctx, client, packages)
            except httpx.HTTPError as exc:
                ctx.notes.append(f"OSV.dev unreachable ({type(exc).__name__}); CVE check skipped.")
            findings += self._missing_from_registry(ctx, client)
        return findings

    # Known vulnerabilities ------------------------------------------------------
    def _cves(self, ctx, client, packages: list[Package]) -> list[Finding]:
        if not packages:
            return []
        vulns_by_pkg: dict[Package, list[str]] = {}
        for i in range(0, len(packages), 500):
            chunk = packages[i:i + 500]
            body = {"queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                                for p in chunk]}
            resp = client.post(OSV_BATCH, json=body)
            resp.raise_for_status()
            for pkg, res in zip(chunk, resp.json().get("results", [])):
                ids = [v["id"] for v in res.get("vulns") or []]
                if ids:
                    vulns_by_pkg[pkg] = ids

        ids = sorted({v for ids in vulns_by_pkg.values() for v in ids})[:MAX_VULN_DETAILS]

        def detail(vid):
            try:
                r = client.get(OSV_VULN.format(vid))
                return vid, r.json() if r.status_code == 200 else {}
            except Exception:
                return vid, {}

        with ThreadPoolExecutor(max_workers=8) as pool:
            details = dict(pool.map(detail, ids))

        out = []
        for pkg, vids in vulns_by_pkg.items():
            sev = "medium"
            summaries = []
            fixed = set()
            for vid in vids:
                d = details.get(vid, {})
                s = _SEV_MAP.get(str((d.get("database_specific") or {}).get("severity", "")).upper())
                if s and _RANK[s] > _RANK[sev]:
                    sev = s
                if d.get("summary"):
                    summaries.append(f"{vid}: {d['summary']}")
                for aff in d.get("affected", []):
                    for rng in aff.get("ranges", []):
                        fixed.update(e["fixed"] for e in rng.get("events", []) if "fixed" in e)
            fix_hint = ""
            if fixed:
                # Prefer the highest fix in the installed major line (a non-breaking upgrade).
                cur = _version_key(pkg.version)
                newer = [v for v in fixed if _version_key(v) > cur]
                same_major = [v for v in newer if _version_key(v)[:1] == cur[:1]]
                pick = max(same_major, key=_version_key) if same_major else min(newer or fixed, key=_version_key)
                fix_hint = f" Target {pick} or later, which fixes the {len(vids)} advisories in your release line."
            lockfile = next((f for f in ctx.files if f.rel == pkg.source), None)
            out.append(ctx.finding(
                rule_id="DEP-CVE", title=f"Vulnerable dependency {pkg.name}@{pkg.version}",
                category="deps", severity=sev, confidence="high", file=pkg.source, line=self._line_of(lockfile, pkg.name),
                description=f"{len(vids)} known advisory(ies) affect {pkg.ecosystem} package {pkg.name} {pkg.version}: "
                            + "; ".join(summaries[:3] or vids[:5]),
                snippet=f"{pkg.name}@{pkg.version}", cwe="CWE-1395", owasp="LLM03:2025" if ctx.profile.has_ai else None,
                remediation=f"Upgrade {pkg.name} to a patched version.{fix_hint}", playbook="vulnerable-dependencies",
                advisories=vids, ecosystem=pkg.ecosystem,
            ))
        return out

    # Look-alike names (offline) ---------------------------------------------------
    def _lookalikes(self, ctx) -> list[Finding]:
        out = []
        for eco, names in ctx.profile.dependencies.items():
            for name in sorted(names):
                target = lookalike_of(name, eco)
                if target:
                    f = self._manifest_for(ctx, eco)
                    out.append(ctx.finding(
                        rule_id="DEP-LOOKALIKE", title=f"Package name '{name}' closely resembles '{target}'",
                        category="deps", severity="high", confidence="medium", file=f, line=self._line_of(f, name),
                        description=f"'{name}' is one or two characters away from the widely used '{target}'. "
                                    "Look-alike names are a common way to slip malicious packages into a project.",
                        remediation=f"Confirm '{name}' is the intended package; otherwise replace it with '{target}'.",
                        cwe="CWE-1357", owasp="LLM03:2025", playbook="package-lookalikes",
                    ))
        return out

    # Packages that do not exist on the public registry -------------------------------
    def _missing_from_registry(self, ctx, client) -> list[Finding]:
        targets = [(eco, n) for eco in ("npm", "PyPI") for n in sorted(ctx.profile.dependencies.get(eco, ()))]
        targets = targets[:MAX_REGISTRY_CHECKS]

        def exists(item):
            eco, name = item
            try:
                r = client.get(REGISTRY_URL[eco].format(name), headers={"Accept": "application/vnd.npm.install-v1+json"})
                return item, r.status_code != 404
            except Exception:
                return item, True  # unknown: don't report

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(exists, targets))
        out = []
        for (eco, name), ok in results:
            if ok:
                continue
            scoped = name.startswith("@")
            f = self._manifest_for(ctx, eco)
            out.append(ctx.finding(
                rule_id="DEP-NOT-ON-REGISTRY", title=f"Dependency '{name}' not found on the public {eco} registry",
                category="deps", severity="low" if scoped else "high", confidence="low" if scoped else "medium",
                file=f, line=self._line_of(f, name),
                description="The package does not exist publicly. If it is not a private package, the name may have been "
                            "suggested by an AI assistant and never verified; anyone could later register it.",
                remediation="Verify the package name. For private packages, pin the private registry/scope in config.",
                cwe="CWE-1357", owasp="LLM03:2025", playbook="package-lookalikes",
            ))
        return out

    # Unpinned versions ---------------------------------------------------------------
    def _unpinned(self, ctx) -> list[Finding]:
        out = []
        for f in ctx.named("package.json"):
            try:
                data = json.loads(f.text())
            except ValueError:
                continue
            for key in ("dependencies", "devDependencies"):
                for name, spec in (data.get(key) or {}).items():
                    if str(spec).strip() in {"*", "latest", "", "x"}:
                        out.append(ctx.finding(
                            rule_id="DEP-UNPINNED", title=f"Dependency '{name}' accepts any version",
                            category="deps", severity="medium", confidence="high", file=f, line=self._line_of(f, name),
                            description=f"'{name}' is declared as '{spec}', so any future release, including a compromised one, installs automatically.",
                            remediation="Pin a version range and commit a lockfile.", cwe="CWE-1104", playbook="unpinned-dependencies",
                        ))
        has_py_lock = any(f.name in {"poetry.lock", "uv.lock", "Pipfile.lock"} for f in ctx.files)
        for f in ctx.files:
            if not (f.name.startswith("requirements") and f.name.endswith(".txt")) or has_py_lock:
                continue
            loose = [i for i, line in enumerate(f.lines(), 1)
                     if re.match(r"^\s*[A-Za-z0-9][A-Za-z0-9._\-]*\s*(\[[^\]]*\])?\s*(;.*)?$", line.split("#")[0])]
            if loose:
                out.append(ctx.finding(
                    rule_id="DEP-UNPINNED", title=f"{len(loose)} unpinned Python requirement(s)",
                    category="deps", severity="low", confidence="high", file=f, line=loose[0],
                    description="Requirements without a version pin and no lockfile make builds non-reproducible.",
                    remediation="Pin versions (==) or adopt a lockfile (uv, poetry, pip-tools).", cwe="CWE-1104",
                    playbook="unpinned-dependencies",
                ))
        return out

    @staticmethod
    def _manifest_for(ctx, eco) -> SourceFile | None:
        names = {"npm": ("package.json",), "PyPI": ("pyproject.toml", "requirements.txt", "Pipfile")}.get(eco, ())
        for f in ctx.files:
            if f.name in names or (eco == "PyPI" and f.name.startswith("requirements") and f.name.endswith(".txt")):
                return f
        return None

    @staticmethod
    def _line_of(f: SourceFile | None, name: str) -> int:
        if f is None:
            return 0
        rx = re.compile(r"(^|[\"'\s/])" + re.escape(name) + r"([\"'\s=<>~!\[;@:]|$)")
        for i, line in enumerate(f.lines(), 1):
            if rx.search(line):
                return i
        return 0
