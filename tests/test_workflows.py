import json
import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).parents[1] / ".github/workflows"
CENTRAL = yaml.safe_load((WORKFLOWS / "central.yml").read_text())
OWN = yaml.safe_load((WORKFLOWS / "secfix.yml").read_text())
# The only jobs that may ask the console for access to the target repository.
WITH_ACCESS = {"source", "publish"}
RUNS_REPOSITORY_CODE = ("secubot scan", "secubot fix", "secubot triage", "claude-security-scan")


def steps(workflow, job):
    return workflow["jobs"][job]["steps"]


def test_only_the_jobs_without_repository_code_can_get_access():
    for name, job in CENTRAL["jobs"].items():
        permissions = set(job["permissions"])
        assert ("id-token" in permissions) == (name in WITH_ACCESS), name
        if name not in WITH_ACCESS:
            assert permissions == set(), name
        commands = " ".join(s.get("run", "") for s in job["steps"])
        assert ("central-access" in commands) == (name in WITH_ACCESS), name
        if name in WITH_ACCESS:
            assert not any(c in commands for c in RUNS_REPOSITORY_CODE), name
            assert "ANTHROPIC_API_KEY" not in json.dumps(job), name


def test_no_token_reaches_another_job():
    for name, job in CENTRAL["jobs"].items():
        assert "token" not in " ".join(job.get("outputs", {}).values()), name
        if name not in WITH_ACCESS:
            assert "GH_TOKEN" not in json.dumps(job), name


def test_publish_reads_the_source_from_github():
    names = [s.get("with", {}).get("name") for s in steps(CENTRAL, "publish")]
    assert "source" not in names


def test_console_is_only_reachable_from_the_jobs_that_need_it():
    for name in CENTRAL["jobs"]:
        endpoints = steps(CENTRAL, name)[0]["with"]["allowed-endpoints"]
        assert ("inputs.console" in endpoints) == (name in WITH_ACCESS), name


@pytest.mark.parametrize("job", ["claude-security", "scan", "triage", "fix", "report"])
def test_central_and_own_runs_do_the_same_work(job):
    def commands(workflow):
        text = " ".join(s.get("run", "") for s in steps(workflow, job))
        return re.findall(r"secubot [a-z-]+(?: --[a-z-]+)*", text)

    own = [c for c in commands(OWN) if c != "secubot claude-security-plan --repo"]
    assert commands(CENTRAL) == own
    assert (
        steps(CENTRAL, job)[0]["with"]["allowed-endpoints"].split()
        == steps(OWN, job)[0]["with"]["allowed-endpoints"].split()
    )


def test_every_action_is_pinned_and_both_workflows_agree():
    used = {}
    for path in WORKFLOWS.glob("*.yml"):
        for action, ref in re.findall(r"uses: ([^\s@]+)@(\S+)", path.read_text()):
            assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{path.name}: {action}@{ref}"
            if path.name in {"central.yml", "secfix.yml"}:
                used.setdefault(action, set()).add(ref)
    assert all(len(refs) == 1 for refs in used.values()), used


def test_both_workflows_run_the_same_release():
    def ref(workflow):
        # YAML 1.1 reads the key `on` as true.
        return workflow[True]["workflow_call"]["inputs"]["secubot-ref"]["default"]

    assert ref(CENTRAL) == ref(OWN)
