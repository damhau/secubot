import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from secubot.cli import build_parser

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
    # A repository with its own workflow lists its registries in `extra-allowed-endpoints`.
    central = re.sub(
        r"\$\{\{ needs\.source\.outputs\.image == 'true' && .*?\}\}",
        "",
        steps(CENTRAL, job)[0]["with"]["allowed-endpoints"],
    )
    assert central.split() == steps(OWN, job)[0]["with"]["allowed-endpoints"].split()


def test_central_runs_reach_docker_hub_only_to_build_an_image():
    assert "image" in CENTRAL["jobs"]["source"]["outputs"]
    for name in CENTRAL["jobs"]:
        endpoints = steps(CENTRAL, name)[0]["with"]["allowed-endpoints"]
        guarded = "outputs.image == 'true' && 'registry-1.docker.io:443" in endpoints
        assert guarded == (name in {"scan", "fix"}), name
        assert endpoints.count("registry-1.docker.io") == int(guarded), name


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


def secubot_commands():
    for name, workflow in (("central", CENTRAL), ("secfix", OWN)):
        for job in workflow["jobs"]:
            for step in steps(workflow, job):
                script = step.get("run", "").replace("\\\n", " ")
                for line in re.findall(r"^\s*(secubot [a-z].*)$", script, re.MULTILINE):
                    yield pytest.param(
                        line, set(step.get("env", {})), id=f"{name}-{job}-{line[8:30]}"
                    )


@pytest.mark.parametrize("line,variables", secubot_commands())
def test_secubot_accepts_the_commands_of_the_workflows(line, variables):
    # An instance starts with a dash, so argparse takes it for an option without `=`.
    env = dict.fromkeys(variables, "value") | {"INSTANCE": "-api", "KEY": "octo-shop"}
    shell = 'secubot() { printf "%s\\0" "$@"; }; args=(); ' + line
    result = subprocess.run(["bash", "-c", shell], env=env, capture_output=True, check=True)
    argv = result.stdout.decode().split("\0")[:-1]

    args = build_parser().parse_args(argv)

    if "--instance" in line:
        assert args.instance in {"-api", "-octo-shop"}


@pytest.mark.parametrize("job", ["scan", "fix"])
def test_central_runs_find_the_go_module_themselves(job):
    (setup,) = (s for s in steps(CENTRAL, job) if "setup-go" in s.get("uses", ""))
    assert "outputs.go_version_file" in setup["with"]["go-version-file"]
    assert "stable" in setup["with"]["go-version"]
    assert "go_version_file" in CENTRAL["jobs"]["scan"]["outputs"]
