from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import shutil
import zipfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from secubot import claude_security as cs
from secubot.agent import TurnResult
from secubot.config import ClaudeSecurityConfig, SecfixConfig
from secubot.fix import NOT_RESCANNABLE, StepResult, make_verifier, recheck
from secubot.gate import ScanGate
from secubot.models import Kind, Severity
from secubot.normalise import normalise
from secubot.render import verification_section
from secubot.sarif import parse_sarif

FIXTURE = Path(__file__).parent / "fixtures" / "claude-security" / "claude-security.sarif"
NOW = dt.datetime(2026, 11, 20, 3, 0, tzinfo=dt.UTC)
ON = ClaudeSecurityConfig(enabled=True)
REPO = "acme/app"
WORKFLOW_REF = "acme/app/.github/workflows/secubot.yml@refs/heads/main"


def _meta(days_ago: int, **kw) -> cs.ScanMeta:
    when = NOW - dt.timedelta(days=days_ago)
    return cs.ScanMeta(
        **{"attempted_at": when, "scanned_at": when, "status": "ok", "effort": "medium", **kw}
    )


def test_config_is_off_by_default_and_checks_the_scope():
    cfg = SecfixConfig().scanners.claude_security
    assert not cfg.enabled and cfg.every_days == 7 and cfg.effort == "medium"
    cfg = SecfixConfig.model_validate(
        {"scanners": {"claude_security": {"enabled": True, "scope": ["backend/", "/api"]}}}
    )
    assert cfg.scanners.claude_security.scope == ["backend", "api"]
    for bad in ("../etc", "a b", "$(id)", "src;rm"):
        with pytest.raises(ValidationError):
            ClaudeSecurityConfig(scope=[bad])
    with pytest.raises(ValidationError):
        ClaudeSecurityConfig(every_days=0)


@pytest.mark.parametrize(
    ("cfg", "previous", "mode"),
    [
        (ClaudeSecurityConfig(), None, "off"),
        (ON, None, "scan"),
        (ON, _meta(3), "reuse"),
        (ON, _meta(7), "scan"),
        (ON, _meta(3, effort="high"), "scan"),
        (ON, _meta(3, scope=["api"]), "scan"),
        (ON, _meta(3, status="failed", scanned_at=None), "reuse"),
        (ON, _meta(0, status="failed", scanned_at=None, spent=False), "scan"),
        (ClaudeSecurityConfig(enabled=True, every_days=1), _meta(1), "scan"),
    ],
)
def test_decide(cfg, previous, mode):
    assert cs.decide(cfg, previous, NOW) == mode


def test_decide_counts_calendar_days():
    almost = cs.ScanMeta(
        attempted_at=NOW - dt.timedelta(days=7) + dt.timedelta(minutes=5),
        status="ok",
        effort="medium",
    )
    assert cs.decide(ON, almost, NOW) == "scan"


def test_workflow_path():
    assert cs.workflow_path(WORKFLOW_REF) == ".github/workflows/secubot.yml"


def _artifact(id_, created, *, run=1, branch="main", fork=False, expired=False):
    return {
        "id": id_,
        "created_at": created,
        "expired": expired,
        "size_in_bytes": 100,
        "workflow_run": {
            "id": run,
            "repository_id": 7,
            "head_repository_id": 8 if fork else 7,
            "head_branch": branch,
        },
    }


def _gh_json(artifacts, paths):
    calls = []

    def gh_json(path):
        calls.append(path)
        if "/actions/artifacts?" in path:
            return {"artifacts": artifacts}
        run = int(path.rsplit("/", 1)[1])
        return {"path": paths.get(run, ".github/workflows/secubot.yml")}

    return gh_json, calls


def test_find_artifact_trusts_only_this_workflow_on_this_branch():
    artifacts = [
        _artifact(1, "2026-11-19T01:00:00Z", run=11),
        _artifact(2, "2026-11-20T01:00:00Z", run=12, fork=True),
        _artifact(3, "2026-11-20T01:01:00Z", run=13, branch="feature"),
        _artifact(4, "2026-11-20T01:02:00Z", run=14),
        _artifact(5, "2026-11-20T01:03:00Z", run=15, expired=True),
        _artifact(6, "2026-11-20T01:04:00Z", run=99),
    ]
    gh_json, calls = _gh_json(artifacts, {14: ".github/workflows/other.yml"})
    found = cs.find_artifact(
        REPO, "secubot-claude-security", ".github/workflows/secubot.yml", "main", "99", gh_json
    )
    assert found == 1
    assert calls[0] == f"repos/{REPO}/actions/artifacts?name=secubot-claude-security&per_page=50"
    assert calls[1:] == [f"repos/{REPO}/actions/runs/14", f"repos/{REPO}/actions/runs/11"]


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buf.getvalue()


def test_extract_artifact_keeps_only_the_result_files(tmp_path):
    data = _zip({"meta.json": "{}", "claude-security.sarif": "{}", "../evil": "x", "x.sh": "x"})
    cs.extract_artifact(data, tmp_path / "out")
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "claude-security.sarif",
        "meta.json",
    ]
    assert not (tmp_path / "evil").exists()


def test_plan_downloads_the_last_result(tmp_path):
    previous = _meta(2, findings=4)
    zipped = _zip({"meta.json": previous.model_dump_json(), "claude-security.sarif": "{}"})

    def gh(*args):
        path = args[1]
        if path.endswith("/zip"):
            assert path == f"repos/{REPO}/actions/artifacts/1/zip"
            return zipped
        if "/actions/artifacts?" in path:
            return json.dumps({"artifacts": [_artifact(1, "2026-11-18T03:00:00Z")]}).encode()
        return json.dumps({"path": ".github/workflows/secubot.yml"}).encode()

    kw = dict(repo=REPO, instance="", workflow_ref=WORKFLOW_REF, branch="main", run_id="2", now=NOW)
    mode, meta = cs.plan(ON, tmp_path / "cs", gh=gh, **kw)
    assert mode == "reuse" and meta == previous
    assert (tmp_path / "cs" / "claude-security.sarif").is_file()
    summary = cs.plan_summary(mode, ON, meta)
    assert "2026-11-18" in summary and "4 findings" in summary and "2026-11-25" in summary

    def no_gh(*args):
        raise AssertionError("disabled: no API calls")

    assert cs.plan(ClaudeSecurityConfig(), tmp_path / "off", gh=no_gh, **kw) == ("off", None)


def test_scan_prompt_acknowledges_the_cost():
    prompt = cs.scan_prompt(ClaudeSecurityConfig(effort="high", scope=["api", "auth"]))
    assert prompt.startswith("/claude-security:claude-security ")
    assert "only these directories: api, auth" in prompt and "at high effort" in prompt
    assert "may take a long time and use a lot of tokens" in prompt
    assert "the whole repository at medium effort" in cs.scan_prompt(ON)


def _plugin(tmp_path: Path) -> Path:
    root = tmp_path / "plugin"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text('{"name": "x", "version": "0.12.0"}')
    return root


def _delivers(report: str = "CLAUDE-SECURITY-20261120-030102", sarif: str | None = None):
    async def session(options, prompt):
        out = Path(options.cwd) / report
        out.mkdir()
        (out / "CLAUDE-SECURITY-RESULTS.sarif").write_text(sarif or FIXTURE.read_text())
        (out / "CLAUDE-SECURITY-RESULTS.md").write_text("# Results\n")
        (out / "CLAUDE-SECURITY-REVISION-abc.json").write_text(
            '{"verification": {"status": "verified"}}'
        )
        return TurnResult(cost_usd=12.5)

    return session


def test_scan_keeps_the_report(project, tmp_path):
    directory = tmp_path / "cs"
    meta = cs.scan(
        ON, project, _plugin(tmp_path), directory, run_id="5", now=NOW, session=_delivers()
    )
    assert meta.status == "ok" and meta.scanned_at == NOW and meta.findings == 2
    assert meta.verification == "verified" and meta.cost_usd == 12.5
    assert meta.plugin_version == "0.12.0" and len(meta.revision) == 40
    assert cs.read_meta(directory) == meta
    assert json.loads((directory / "claude-security.sarif").read_text())["runs"]
    assert (directory / "CLAUDE-SECURITY-RESULTS.md").read_text() == "# Results\n"


def test_failed_scan_keeps_the_previous_result(project, tmp_path):
    directory = tmp_path / "cs"
    directory.mkdir()
    previous = _meta(8, findings=3, revision="a" * 40)
    cs.write_meta(directory, previous)
    (directory / "claude-security.sarif").write_text("{}")

    async def fails(options, prompt):
        return TurnResult(is_error=True, error="error_max_budget_usd", cost_usd=50.0)

    meta = cs.scan(ON, project, _plugin(tmp_path), directory, run_id="6", now=NOW, session=fails)
    assert meta.status == "failed" and "error_max_budget_usd" in meta.error
    assert meta.attempted_at == NOW and meta.scanned_at == previous.scanned_at
    assert meta.findings == 3 and meta.revision == "a" * 40
    assert (directory / "claude-security.sarif").read_text() == "{}"
    assert cs.decide(ON, cs.read_meta(directory), NOW + dt.timedelta(days=1)) == "reuse"


def test_a_report_already_in_the_repository_is_not_this_scans(project, tmp_path):
    shutil.copytree(project, tmp_path / "copy")
    old = tmp_path / "copy" / "CLAUDE-SECURITY-20250101-000000"
    old.mkdir()
    (old / "CLAUDE-SECURITY-RESULTS.sarif").write_text(FIXTURE.read_text())

    async def nothing(options, prompt):
        return TurnResult(text="The Workflow tool is required")

    meta = cs.scan(
        ON,
        tmp_path / "copy",
        _plugin(tmp_path),
        tmp_path / "cs",
        run_id="1",
        now=NOW,
        session=nothing,
    )
    assert meta.status == "failed" and "Workflow tool" in meta.error
    assert not meta.spent


def test_timeout_is_a_failed_attempt(project, tmp_path):
    async def hangs(options, prompt):
        raise TimeoutError

    meta = cs.scan(
        ON, project, _plugin(tmp_path), tmp_path / "cs", run_id="1", now=NOW, session=hangs
    )
    assert meta.status == "failed" and "timed out after 180 minutes" in meta.error
    assert meta.cost_usd == ON.budget_usd
    assert meta.spent


def test_a_session_error_is_a_failed_attempt(project, tmp_path):
    async def crashes(options, prompt):
        raise RuntimeError("Claude Code not found")

    meta = cs.scan(
        ON, project, _plugin(tmp_path), tmp_path / "cs", run_id="1", now=NOW, session=crashes
    )
    assert meta.status == "failed" and "RuntimeError: Claude Code not found" in meta.error
    assert cs.read_meta(tmp_path / "cs") == meta


def test_why_the_command_did_not_start():
    said = "<local-command-stderr>[Error]\nSandbox failed\n to start</local-command-stderr>"
    assert cs.command_error(said) == "[Error] Sandbox failed to start"
    assert cs.command_error("scan the repository") == ""


def test_a_report_with_the_api_key_is_discarded(project, tmp_path, monkeypatch):
    key = "sk-ant-api03-" + "x" * 40
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    leaky = FIXTURE.read_text().replace("A database password is committed", key)
    meta = cs.scan(
        ON,
        project,
        _plugin(tmp_path),
        tmp_path / "cs",
        run_id="1",
        now=NOW,
        session=_delivers(sarif=leaky),
    )
    assert meta.status == "failed" and "API key" in meta.error
    assert not (tmp_path / "cs" / "claude-security.sarif").exists()


def test_collect(project, tmp_path):
    directory, sarif_dir = tmp_path / "cs", tmp_path / "sarif"
    sarif_dir.mkdir()
    (sarif_dir / "status.json").write_text('{"semgrep": "ok"}')

    def collect(cfg=ON, run_id="9"):
        return cs.collect(cfg, project, directory, sarif_dir, run_id)

    assert collect(ClaudeSecurityConfig()) is None
    assert collect() == "failed: no Claude Security result"

    directory.mkdir()
    shutil.copy(FIXTURE, directory / "claude-security.sarif")
    cs.write_meta(directory, _meta(2))
    assert collect() == "ok"
    copied = json.loads((sarif_dir / "claude-security.sarif").read_text())
    assert "automationDetails" not in copied["runs"][0] and len(copied["runs"][0]["results"]) == 2
    statuses = json.loads((sarif_dir / "status.json").read_text())
    assert statuses == {"semgrep": "ok", "claude-security": "ok"}

    cs.write_meta(directory, _meta(0, status="failed", error="timed out", run_id="9"))
    assert collect() == "failed: timed out"
    assert collect(run_id="10") == "ok"


def test_collect_records_the_cost_only_in_the_run_that_scanned(project, tmp_path):
    directory, sarif_dir = tmp_path / "cs", tmp_path / "sarif"
    sarif_dir.mkdir()
    cs.write_meta(directory, _meta(0, status="failed", run_id="9", cost_usd=48.32))
    cs.collect(ON, project, directory, sarif_dir, "10")
    assert not (sarif_dir / "cost.json").exists()
    cs.collect(ON, project, directory, sarif_dir, "9")
    assert json.loads((sarif_dir / "cost.json").read_text()) == {"claude-security": 48.32}


def test_collect_drops_findings_whose_code_changed(project, tmp_path):
    directory, sarif_dir = tmp_path / "cs", tmp_path / "sarif"
    directory.mkdir()
    shutil.copy(FIXTURE, directory / "claude-security.sarif")
    cs.write_meta(directory, _meta(2))
    app = project / "pyapp" / "app.py"
    app.write_text("# moved down\n\n" + app.read_text().replace("    return", "        return"))
    cs.collect(ON, project, directory, sarif_dir, "1")
    assert (
        len(json.loads((sarif_dir / "claude-security.sarif").read_text())["runs"][0]["results"])
        == 2
    )

    app.write_text(app.read_text().replace("pickle.loads(blob)", "json.loads(blob)"))
    cs.collect(ON, project, directory, sarif_dir, "1")
    kept = json.loads((sarif_dir / "claude-security.sarif").read_text())["runs"][0]["results"]
    assert [r["ruleId"] for r in kept] == ["CWE-798"]

    app.unlink()
    cs.collect(ON, project, directory, sarif_dir, "1")
    assert json.loads((sarif_dir / "claude-security.sarif").read_text())["runs"][0]["results"] == []


def test_plugin_findings_keep_their_severity_title_and_kind(project):
    findings = parse_sarif(FIXTURE, project)
    rce, secret = findings
    assert rce.severity == Severity.CRITICAL and rce.kind == Kind.CODE
    assert rce.title == "restore() unpickles caller-supplied bytes"
    assert rce.path == "pyapp/app.py" and rce.start_line == 17 and rce.cwes == ["CWE-502"]
    assert secret.kind == Kind.SECRET and secret.snippet is None


def _gate(tmp_path: Path) -> ScanGate:
    root, plugin, scratch = (tmp_path / d for d in ("repo", "plugin", "tmp"))
    for d in (root / ".git", plugin, scratch):
        d.mkdir(parents=True)
    return ScanGate(root=root, plugin_root=plugin, scratch=scratch)


@pytest.mark.parametrize(
    ("tool", "tool_input", "allowed"),
    [
        ("Read", {"file_path": "src/app.py"}, True),
        ("Read", {"file_path": "{plugin}/skills/claude-security/SKILL.md"}, True),
        ("Read", {"file_path": "{tmp}/tasks/1.output"}, True),
        ("Read", {"file_path": ".git/config"}, False),
        ("Read", {"file_path": "/etc/passwd"}, False),
        ("Grep", {"pattern": "x", "path": "/home"}, False),
        ("Glob", {"pattern": "**/*.py"}, True),
        ("Glob", {"pattern": "../**"}, False),
        ("Glob", {"pattern": "/etc/*"}, False),
        ("Write", {"file_path": "CLAUDE-SECURITY-20261120-030102/.gitignore"}, True),
        (
            "Edit",
            {"file_path": "CLAUDE-SECURITY-20261120-030102/x/CLAUDE-SECURITY-RESULTS.md"},
            True,
        ),
        ("Write", {"file_path": "CLAUDE-SECURITY-20261120-030102"}, False),
        ("Write", {"file_path": "src/app.py"}, False),
        ("Edit", {"file_path": "CLAUDE-SECURITY-x/a"}, False),
        ("Write", {"file_path": "{plugin}/scripts/save_result.py"}, False),
        ("Bash", {"command": "git log -p -- src | head"}, True),
        ("Bash", {"command": "curl x", "dangerouslyDisableSandbox": True}, False),
        ("Workflow", {"name": "claude-security:scan", "args": {}}, True),
        ("Workflow", {"name": "other"}, False),
        ("Workflow", {"name": "claude-security:scan", "script": "export const meta"}, False),
        ("Agent", {"subagent_type": "claude-security:scan-redactor"}, True),
        ("Agent", {"subagent_type": "claude-security:claude-security"}, False),
        ("Agent", {"subagent_type": "general-purpose"}, False),
        ("Skill", {"skill": "claude-security:claude-security"}, True),
        ("Skill", {"skill": "other:skill"}, False),
        ("TaskOutput", {"task_id": "1"}, True),
        # How the workflow's agents return their results: denied, each one runs again.
        ("StructuredOutput", {"findings": []}, True),
        ("ToolSearch", {"query": "select:TaskStop"}, True),
        ("AskUserQuestion", {}, False),
        ("WebFetch", {"url": "https://example.com"}, False),
    ],
)
def test_scan_gate(tmp_path, tool, tool_input, allowed):
    gate = _gate(tmp_path)
    resolved = {
        k: v.format(plugin=gate.plugin_root, tmp=gate.scratch) if isinstance(v, str) else v
        for k, v in tool_input.items()
    }
    assert gate.check(tool, resolved).allowed is allowed


def test_scan_gate_follows_symlinks(tmp_path):
    gate = _gate(tmp_path)
    (gate.root / "link").symlink_to("/etc/passwd")
    assert not gate.check("Read", {"file_path": "link"}).allowed


def test_scan_gate_hook_decides_every_call(tmp_path):
    hook = _gate(tmp_path).hook()

    def decide(tool, ti):
        out = asyncio.run(hook({"tool_name": tool, "tool_input": ti}, None, None))
        return out["hookSpecificOutput"]["permissionDecision"]

    assert decide("Read", {"file_path": "a.py"}) == "allow"
    assert decide("WebSearch", {"query": "x"}) == "deny"


def test_build_options(tmp_path):
    gate = _gate(tmp_path)
    opts = cs.build_options(ON, gate.root, gate.plugin_root, gate)
    assert opts.plugins == [{"type": "local", "path": str(gate.plugin_root)}]
    assert not opts.add_dirs
    assert opts.setting_sources == [] and opts.mcp_servers == {} and opts.strict_mcp_config
    assert opts.sandbox["enabled"] and not opts.sandbox["allowUnsandboxedCommands"]
    assert opts.sandbox["network"] == {"allowedDomains": []}
    assert "AskUserQuestion" in opts.disallowed_tools and "Agent" not in opts.disallowed_tools
    assert opts.env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1"
    assert opts.env["CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS"] == "0"
    assert opts.max_budget_usd == 50.0 and opts.model == ON.model
    assert "restricted" not in opts.extra_args


def _plugin_report(project, tmp_path):
    sarif = tmp_path / "sarif" / "claude-security.sarif"
    sarif.parent.mkdir()
    shutil.copy(FIXTURE, sarif)
    report = normalise([sarif], project, SecfixConfig())
    return report, next(c for c in report.clusters if c.kind == Kind.CODE)


def test_a_plugin_finding_is_not_rescanned(project, tmp_path):
    report, cluster = _plugin_report(project, tmp_path)
    assert cluster.tools == ["claude-security"]

    verify = make_verifier(SecfixConfig(), project, report, tmp_path / "work")
    steps, problems = verify(cluster, 1)
    assert steps == [] and problems == [
        NOT_RESCANNABLE + " and no build or test command is configured"
    ]

    cfg = SecfixConfig.model_validate({"commands": {"test": "true"}})
    steps, problems = make_verifier(cfg, project, report, tmp_path / "work")(cluster, 1)
    assert [s.name for s in steps] == ["test"] and problems == []
    assert recheck(cluster, report, cfg, project).startswith(NOT_RESCANNABLE)


def test_pr_says_a_plugin_finding_was_not_rescanned():
    from secubot.fix import Attempt, FixResult

    fix = FixResult(
        cluster_id="c1",
        status="fixed",
        attempts=[Attempt(number=1, steps=[StepResult(name="test", command="pytest", ok=True)])],
    )
    assert "Not re-scanned" in verification_section(fix)
    fix.attempts[0].steps.append(StepResult(name="rescan", command="semgrep", ok=True))
    assert "Not re-scanned" not in verification_section(fix)
