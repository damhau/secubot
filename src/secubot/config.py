"""`.secfix.yml` — the per-repository configuration file (about 10 lines in most repos)."""

from __future__ import annotations

import configparser
import datetime as dt
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Literal

import pathspec
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from secubot.models import Kind, Severity

DEFAULT_CONFIG_PATH = ".secfix.yml"
DEFAULT_MODEL = "claude-opus-5-5"
SCOPE_DIR = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./-]*")

# Paths the agent may never modify and the publish job refuses in a patch, whatever the
# repository configuration says. These either execute in CI, configure the agent, or
# configure this pipeline.
BUILTIN_PROTECTED_PATHS = [
    ".git/",
    ".github/",
    ".gitmodules",
    ".gitattributes",
    ".secfix.yml",
    ".secfix/",
    ".claude/",
    ".mcp.json",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "**/CLAUDE.md",
    "AGENTS.md",
    ".devcontainer/",
    ".vscode/",
    ".idea/",
    ".pre-commit-config.yaml",
    ".gitlab-ci.yml",
    "CODEOWNERS",
    "**/CODEOWNERS",
    # Package-manager configuration that can redirect the registry or run code on install.
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".yarn/",
    ".pnpmfile.cjs",
]

DEFAULT_SENSITIVE_PATHS = [
    "**/auth/**",
    "**/authn/**",
    "**/authz/**",
    "**/*auth*.*",
    "**/crypto/**",
    "**/*crypto*.*",
    "**/security/**",
    "**/session*/**",
    "**/*session*.*",
    "**/oauth*/**",
    "**/jwt*/**",
]

DEFAULT_SKIP_PATHS = [
    ".git/",
    "vendor/",
    "node_modules/",
    "third_party/",
    ".venv/",
    "venv/",
    "**/testdata/",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Paths(_Strict):
    skip: list[str] = Field(default_factory=lambda: list(DEFAULT_SKIP_PATHS))
    """gitignore-style patterns; findings under them are dropped and scanners skip them."""
    ignore_protected: bool = False
    """Drop findings in protected paths (GitHub Actions workflows, agent config) from secubot's
    report. They are still scanned and still uploaded to Code Scanning."""


class Commands(_Strict):
    setup: str | None = None
    """Runs once before the agent starts (e.g. `uv sync --frozen`, `go mod download`)."""
    build: str | None = None
    test: str | None = None
    timeout_minutes: int = Field(default=20, ge=1, le=120)


class SemgrepConfig(_Strict):
    enabled: bool = True
    configs: list[str] = Field(default_factory=lambda: ["p/default"])


class TrivyImageConfig(_Strict):
    enabled: bool = False
    dockerfile: str = "Dockerfile"
    context: str = "."
    target: str | None = Field(default=None, pattern=r"^[A-Za-z][A-Za-z0-9_.-]*$")
    """Stage to build (`docker build --target`), e.g. the one you deploy when it isn't the
    Dockerfile's last stage. Unset builds the last stage. Fix checks rebuild the same stage."""


class ClaudeSecurityConfig(_Strict):
    """The Claude Security plugin's codebase scan: costly, so it runs every few days and its
    result is reused by the runs in between."""

    enabled: bool = False
    every_days: int = Field(default=7, ge=1, le=90)
    effort: Literal["low", "medium", "high"] = "medium"
    scope: list[str] = Field(default_factory=list)
    """Directories to scan, repository-relative. Empty scans the whole repository."""
    model: str = DEFAULT_MODEL
    budget_usd: float = Field(default=50.0, gt=0, le=1000)
    timeout_minutes: int = Field(default=180, ge=10, le=330)

    @field_validator("scope")
    @classmethod
    def _plain_directories(cls, value: list[str]) -> list[str]:
        # The scope goes into the agent's prompt, so only plain relative paths.
        cleaned = []
        for entry in value:
            path = entry.strip().strip("/")
            if not SCOPE_DIR.fullmatch(path) or ".." in path.split("/"):
                raise ValueError(f"scope: {entry!r} is not a relative directory")
            cleaned.append(path)
        return cleaned


class Scanners(_Strict):
    trivy: bool = True
    trivy_image: TrivyImageConfig = Field(default_factory=TrivyImageConfig)
    govulncheck: bool = True
    gosec: bool = True
    bandit: bool = True
    pip_audit: bool = True
    semgrep: SemgrepConfig = Field(default_factory=SemgrepConfig)
    claude_security: ClaudeSecurityConfig = Field(default_factory=ClaudeSecurityConfig)


class Policy(_Strict):
    min_severity: Severity = Severity.MEDIUM
    max_triage: int = Field(default=5, ge=0, le=50)
    """How many clusters are triaged per run (top N by severity and reachability)."""
    max_prs: int = Field(default=3, ge=0, le=20)
    """How many fix attempts (and therefore PRs) per run."""
    kinds: list[Kind] = Field(
        default_factory=lambda: [Kind.CODE, Kind.DEPENDENCY, Kind.IAC, Kind.SECRET]
    )
    skip_unreachable: bool = True
    """Drop dependency findings that govulncheck proved are not called."""
    dependencies: Literal["all", "breaking-only", "none"] = "breaking-only"
    """`breaking-only` leaves simple bumps to Renovate/Dependabot and only takes upgrades that
    cross a major version (or 0.x minor) or have no fixed version but are reachable."""
    bump_uncertain_dependencies: bool = True
    """When triage can't settle a dependency finding, still try the upgrade (draft PR, verified
    by build/test/rescan) if it is non-breaking and has a fixed version. Otherwise: an issue."""
    challenge: bool = True
    """Run the adversarial second triage pass. Off roughly halves triage cost, but a false
    positive is then suppressed on one pass's word, so only at high confidence (else: an
    issue)."""
    auto_suppress: bool = True
    """Record agreed false positives in the state branch instead of opening anything."""
    auto_suppress_max_severity: Severity = Severity.HIGH
    """False positives above this scanner severity become issues for a human, not suppressions."""
    suppression_ttl_days: int = Field(default=30, ge=1, le=365)
    cooldown_days: int = Field(default=90, ge=0, le=730)
    """After a secubot PR is closed unmerged (or its issue is closed), wait this long."""
    dismissed_ttl_days: int = Field(default=180, ge=1, le=730)
    """Closing a secubot issue as *not planned* (false positive, accepted risk) suppresses the
    finding this long, counted from the close date. Then it is examined again."""
    auto_close: bool = True
    """Close secubot's open issues and PRs whose finding a run no longer reports (fixed by
    Dependabot or by hand, or now excluded). Only when every scanner succeeded."""
    upstream_recheck_days: int = Field(default=30, ge=1, le=365)
    """A dependency finding with no fixed release waits on the state branch instead of
    becoming an issue. It is taken again as soon as a scanner reports a fixed version, or
    after this many days."""


class FixConfig(_Strict):
    max_attempts: int = Field(default=3, ge=1, le=5)
    extra_commands: list[str] = Field(default_factory=list)
    """Extra Bash commands the agent may run. Exact match, or `prefix:*` (no shell operators)."""
    allow_new_files: bool = False
    sensitive_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_SENSITIVE_PATHS))
    """Auth/crypto code: may only change when the finding itself is located there."""
    protected_paths: list[str] = Field(default_factory=list)
    """Added to the built-in protected list (.github/, .claude/, .secfix.yml, ...)."""
    max_changed_files: int = Field(default=10, ge=1, le=100)
    max_changed_lines: int = Field(default=400, ge=1, le=5000)


class Models(_Strict):
    triage: str = DEFAULT_MODEL
    fix: str = DEFAULT_MODEL
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    triage_budget_usd: float = Field(default=3.0, gt=0, le=50)
    """Per agent session (analysis and challenge are two sessions)."""
    fix_budget_usd: float = Field(default=10.0, gt=0, le=100)
    triage_max_turns: int = Field(default=40, ge=1, le=200)
    fix_max_turns: int = Field(default=60, ge=1, le=300)


class Suppression(_Strict):
    id: str | None = None
    """Cluster id (branch suffix) or finding fingerprint."""
    rule: str | None = None
    """Rule id, CVE/GHSA/GO id or CWE (e.g. `G404`, `CVE-2024-1234`, `CWE-338`)."""
    path: str | None = None
    """gitignore-style pattern matched against the cluster's paths."""
    reason: str = Field(min_length=10)
    expires: dt.date
    created: dt.date | None = None
    source: Literal["config", "triage", "upstream"] = "config"
    """`upstream`: a dependency waiting for a fixed release; it lapses once one exists."""

    @model_validator(mode="after")
    def _needs_selector(self) -> Suppression:
        if not (self.id or self.rule or self.path):
            raise ValueError("a suppression needs at least one of: id, rule, path")
        return self

    def active(self, today: dt.date) -> bool:
        return self.expires >= today


class SecfixConfig(_Strict):
    version: Literal[1] = 1
    languages: list[Literal["go", "python", "node"]] | None = None
    """Auto-detected from go.mod / pyproject.toml / requirements*.txt / package.json when
    omitted. `node` covers JavaScript and TypeScript."""
    paths: Paths = Field(default_factory=Paths)
    commands: Commands = Field(default_factory=Commands)
    scanners: Scanners = Field(default_factory=Scanners)
    policy: Policy = Field(default_factory=Policy)
    fix: FixConfig = Field(default_factory=FixConfig)
    models: Models = Field(default_factory=Models)
    labels: list[str] = Field(default_factory=lambda: ["security"])
    suppressions: list[Suppression] = Field(default_factory=list)

    @field_validator("labels")
    @classmethod
    def _labels(cls, v: list[str]) -> list[str]:
        return [label.strip() for label in v if label.strip()]

    # -- helpers -------------------------------------------------------------------------

    def skip_spec(self) -> pathspec.PathSpec:
        return pathspec.PathSpec.from_lines("gitignore", self.paths.skip)

    def protected_spec(self) -> pathspec.PathSpec:
        return pathspec.PathSpec.from_lines(
            "gitignore", BUILTIN_PROTECTED_PATHS + self.fix.protected_paths
        )

    def sensitive_spec(self) -> pathspec.PathSpec:
        return pathspec.PathSpec.from_lines("gitignore", self.fix.sensitive_paths)


def load_config(repo_root: Path, config_path: str | None = None) -> SecfixConfig:
    path = repo_root / (config_path or DEFAULT_CONFIG_PATH)
    if not path.is_file():
        return SecfixConfig()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping at the top level")
    return SecfixConfig.model_validate(data)


# -- language / project detection -----------------------------------------------------------


def iter_files(repo_root: Path, skip: pathspec.PathSpec, names: set[str]) -> list[Path]:
    """Find files by exact name or `requirements*.txt`, honouring the skip patterns."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = sorted(
            d for d in dirnames if not skip.match_file(f"{rel_dir}{d}/") and d != ".git"
        )
        for name in sorted(filenames):
            if name in names or (
                "requirements*.txt" in names
                and name.startswith("requirements")
                and name.endswith(".txt")
            ):
                rel = f"{rel_dir}{name}"
                if not skip.match_file(rel):
                    found.append(Path(dirpath) / name)
    return found


def go_modules(repo_root: Path, cfg: SecfixConfig) -> list[Path]:
    return [p.parent for p in iter_files(repo_root, cfg.skip_spec(), {"go.mod"})]


def go_version_file(repo_root: Path, cfg: SecfixConfig) -> str:
    """The go.mod actions/setup-go should read the Go version from ("" = latest stable).

    One toolchain scans every module, so this is the module that needs the newest.
    """

    def version(module: Path) -> tuple[int, ...]:
        text = (module / "go.mod").read_text(encoding="utf-8", errors="replace")
        found = re.findall(r"^(?:go\s+|toolchain\s+go)(\d+(?:\.\d+)*)", text, re.MULTILINE)
        return max((tuple(map(int, v.split("."))) for v in found), default=())

    modules = go_modules(repo_root, cfg)
    if not modules:
        return ""
    return (max(modules, key=version) / "go.mod").relative_to(repo_root).as_posix()


PYTHON_MARKERS = {"pyproject.toml", "setup.py", "setup.cfg", "uv.lock", "requirements*.txt"}


def read_pyproject(directory: Path) -> dict | None:
    """The parsed pyproject.toml, {} when it doesn't parse, None when there is none."""
    path = directory / "pyproject.toml"
    if not path.is_file():
        return None
    try:
        return tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError:
        return {}


def _declares_project(directory: Path) -> bool:
    # pyproject.toml and setup.cfg also hold settings for tools (ruff, semantic-release,
    # flake8) in directories with nothing to install; a uv.lock alone has no project.
    if (directory / "setup.py").is_file() or any(directory.glob("requirements*.txt")):
        return True
    pyproject = read_pyproject(directory)
    if pyproject is not None:
        tool = pyproject.get("tool") if isinstance(pyproject.get("tool"), dict) else {}
        uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
        if (
            pyproject == {}
            or any(k in pyproject for k in ("project", "dependency-groups", "build-system"))
            or "poetry" in tool
            or "workspace" in uv
        ):
            return True
    setup_cfg = configparser.ConfigParser(interpolation=None)
    try:
        setup_cfg.read(directory / "setup.cfg", encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError):
        return True
    return setup_cfg.has_section("metadata") or setup_cfg.has_section("options")


def python_projects(repo_root: Path, cfg: SecfixConfig) -> list[Path]:
    found = {p.parent for p in iter_files(repo_root, cfg.skip_spec(), PYTHON_MARKERS)}
    return sorted(d for d in found if _declares_project(d))


def node_projects(repo_root: Path, cfg: SecfixConfig) -> list[Path]:
    return sorted({p.parent for p in iter_files(repo_root, cfg.skip_spec(), {"package.json"})})


NODE_LOCKFILES = {
    "pnpm-lock.yaml": "pnpm",
    "yarn.lock": "yarn",
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "bun.lock": "bun",
}


def node_package_manager(project: Path, repo_root: Path) -> str:
    """npm, pnpm, yarn (classic), yarn-berry or bun: from the lock file in `project` or the
    nearest parent up to the repository root (workspaces keep one lock file at the top),
    else from package.json's `packageManager` field, else npm."""
    d = project
    while True:
        for lockfile, manager in NODE_LOCKFILES.items():
            if (d / lockfile).is_file():
                if manager == "yarn" and (d / ".yarnrc.yml").is_file():
                    return "yarn-berry"
                return manager
        if d == repo_root or d.parent == d:
            break
        d = d.parent
    try:
        manifest = json.loads((project / "package.json").read_text(encoding="utf-8"))
        declared = str(manifest.get("packageManager", "")) if isinstance(manifest, dict) else ""
    except (OSError, ValueError):
        declared = ""
    name, _, version = declared.partition("@")
    if name == "yarn":
        return "yarn" if version.startswith("1.") else "yarn-berry"
    return name if name in {"pnpm", "bun"} else "npm"


def node_version_file(repo_root: Path, cfg: SecfixConfig) -> str:
    """The file actions/setup-node should read the Node version from ("" = latest LTS).

    Looks in the top-most Node project: `.nvmrc`, `.node-version`, then a package.json that
    pins the version (`engines.node`, `volta.node`, `devEngines.runtime`).
    """
    projects = sorted(node_projects(repo_root, cfg), key=lambda p: len(p.parts))
    if not projects:
        return ""
    top = projects[0]
    for name in (".nvmrc", ".node-version"):
        if (top / name).is_file():
            return (top / name).relative_to(repo_root).as_posix()
    try:
        manifest = json.loads((top / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""

    def field(section: str, key: str) -> object:
        value = manifest.get(section) if isinstance(manifest, dict) else None
        return value.get(key) if isinstance(value, dict) else None

    if field("engines", "node") or field("volta", "node") or field("devEngines", "runtime"):
        return (top / "package.json").relative_to(repo_root).as_posix()
    return ""


def detect_languages(repo_root: Path, cfg: SecfixConfig) -> list[str]:
    if cfg.languages:
        return list(cfg.languages)
    langs = []
    if go_modules(repo_root, cfg):
        langs.append("go")
    if python_projects(repo_root, cfg):
        langs.append("python")
    if node_projects(repo_root, cfg):
        langs.append("node")
    return langs
