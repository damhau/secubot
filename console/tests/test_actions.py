import io
import tarfile
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import pytest
import yaml
from sqlalchemy import select

from demo import fill
from secubot_console.audit.models import AuditEntry
from secubot_console.connect.source import examine
from secubot_console.core.exceptions import ConflictError
from secubot_console.findings.models import Finding, FindingStatus
from secubot_console.repositories.config import ConfigChangeError, change_config
from secubot_console.repositories.models import Mode, Origin, Repository
from secubot_console.repositories.sync import RepositorySync
from secubot_console.runs.models import Run

REPO = "octo/app"
URL = f"/api/v1/repositories/{REPO}"
NEW = {
    "full_name": REPO,
    "commands": {"setup": "uv sync --frozen", "test": "uv run pytest -q"},
    "max_prs": 2,
    "monthly_limit_usd": 40,
}


@pytest.fixture
def source(fake_github):
    fake_github.add_repository(REPO, language="Python")
    fake_github.files[REPO] = {
        "pyproject.toml": '[project]\nname = "app"\ndependencies = ["pytest"]\n',
        "uv.lock": "version = 1\n",
        "tests/test_app.py": "def test_app(): pass\n",
        "Dockerfile": "FROM scratch\n",
    }
    return fake_github


@pytest.fixture
async def connected(source, admin):
    answer = await admin.post("/api/v1/repositories", json=NEW)
    assert answer.status_code == 201, answer.text
    return answer.json()


@pytest.fixture
async def finding(connected, sessions):
    async with sessions() as session, session.begin():
        repository = (await session.scalars(select(Repository))).one()
        now = datetime.now(UTC)
        made = [
            Finding(
                repository_id=repository.id,
                cluster_id=f"{n:012x}",
                kind="code",
                severity="high",
                severity_rank=3,
                title="Path built from a file name",
                path=f"app/{n}.py",
                tools=["bandit"],
                rules=["B1"],
                status=FindingStatus.CONFIRMED,
                first_seen_at=now,
                last_seen_at=now,
                status_since=now,
            )
            for n in (1, 2)
        ]
        session.add_all(made)
        await session.flush()
        return [f.id for f in made]


async def audited(sessions) -> list[str]:
    async with sessions() as session:
        return list(await session.scalars(select(AuditEntry.action).order_by(AuditEntry.id)))


async def test_the_list_shows_what_can_be_connected(connected, source, admin):
    source.add_repository("octo/other", private=False)
    source.add_repository("octo/old", archived=True)
    source.add_repository("octo/runner")
    found = (await admin.get("/api/v1/connect")).json()
    assert [(r["full_name"], r["connected"]) for r in found["repositories"]] == [
        (REPO, True),
        ("octo/other", False),
    ]
    assert found["install_url"] == "https://github.com/apps/secubot-console/installations/new"


async def test_a_setup_is_proposed_from_the_files(source, admin):
    found = (await admin.get(f"/api/v1/connect/{REPO}")).json()
    assert found["projects"] == ["Python (uv) in /"]
    assert found["commands"]["setup"].startswith("uv sync --frozen")
    assert found["commands"]["test"] == "uv run pytest -q"
    assert (found["has_dockerfile"], found["has_config"], found["workflow"]) == (True, False, None)
    assert not any(m != "GET" for m, path in source.requests if path.startswith("/repos/"))


async def test_connecting_starts_a_dry_run_and_changes_nothing_on_github(
    connected, source, sessions
):
    assert (connected["mode"], connected["origin"]) == ("dry_run", "central")
    assert connected["last_run"]["status"] == "waiting"
    assert connected["last_run"]["requested_by"] == "admin@example.com"
    assert connected["config"]["draft"] is True
    assert connected["max_prs"] == 2
    draft = yaml.safe_load(connected["config"]["text"])
    assert draft["commands"]["test"] == "uv run pytest -q"
    assert draft["policy"]["dependencies"] == "all"
    assert not any(m != "GET" for m, path in source.requests if path.startswith("/repos/"))
    assert await audited(sessions) == ["repository.connected"]


async def test_a_repository_is_connected_once(connected, admin):
    answer = await admin.post("/api/v1/repositories", json=NEW)
    assert (answer.status_code, answer.json()["code"]) == (409, "conflict")


async def test_a_repository_with_its_own_workflow_stays_there(source, admin):
    source.files[REPO][".github/workflows/secubot.yml"] = (
        "jobs:\n  scan:\n    uses: damhau/secubot/.github/workflows/secfix.yml@v1\n"
        "    with: {dry-run: true}\n"
    )
    refused = await admin.post("/api/v1/repositories", json=NEW)
    assert "scanned twice" in refused.json()["detail"]
    made = await admin.post("/api/v1/repositories", json=NEW | {"origin": "own"})
    assert (made.status_code, made.json()["last_run"]) == (201, None)
    for change in (
        admin.post(f"{URL}/scans"),
        admin.put(f"{URL}/mode", json={"mode": "live"}),
    ):
        assert (await change).status_code == 409


async def test_viewers_change_nothing(connected, viewer, source):
    before = len(source.requests)
    for answer in (
        await viewer.get("/api/v1/connect"),
        await viewer.post("/api/v1/repositories", json=NEW),
        await viewer.post(f"{URL}/scans"),
        await viewer.patch(URL, json={"scan_hour": 1}),
        await viewer.put(f"{URL}/mode", json={"mode": "live"}),
        await viewer.post(f"{URL}/config", json={"changes": {}}),
        await viewer.delete(URL),
        await viewer.post("/api/v1/findings/dismiss", json={"ids": [1], "reason": "x" * 20}),
    ):
        assert (answer.status_code, answer.json()["code"]) == (403, "read_only")
    assert len(source.requests) == before


async def test_going_live_proposes_the_configuration(connected, admin, source, sessions):
    live = (await admin.put(f"{URL}/mode", json={"mode": "live"})).json()
    assert live["mode"] == "live"
    assert live["config_pull_url"] == f"https://github.com/{REPO}/pull/100"
    proposed = source.files[REPO]["secubot/config:.secfix.yml"]
    assert proposed == connected["config"]["text"]
    assert ".secfix.yml" not in source.files[REPO]
    back = (await admin.put(f"{URL}/mode", json={"mode": "dry_run"})).json()
    assert back["mode"] == "dry_run"
    assert await audited(sessions) == ["repository.connected"] + ["repository.mode"] * 2


async def test_dependabot_joins_the_pull_request(source, admin):
    await admin.post("/api/v1/repositories", json=NEW | {"dependabot": True})
    await admin.put(f"{URL}/mode", json={"mode": "live"})
    proposed = yaml.safe_load(source.files[REPO]["secubot/config:.github/dependabot.yml"])
    assert "uv" in {u["package-ecosystem"] for u in proposed["updates"]}
    assert "dependencies" not in source.files[REPO]["secubot/config:.secfix.yml"]


async def test_during_a_dry_run_the_draft_changes(connected, admin, source):
    asked = {"changes": {"policy.max_prs": 7}}
    preview = (await admin.post(f"{URL}/config/preview", json=asked)).json()
    assert "max_prs: 2" in preview["before"]
    assert "max_prs: 7" in preview["after"]
    assert preview["opens_pull_request"] is False
    saved = (await admin.post(f"{URL}/config", json=asked)).json()
    assert (saved["max_prs"], saved["config_pull_url"]) == (7, None)
    assert not source.pulls.get(REPO)


async def test_changes_add_up_in_one_pull_request(
    connected, admin, source, sessions, github_access
):
    source.files[REPO][".secfix.yml"] = "# ours\npolicy:\n  max_prs: 1 # calm\n"
    sync = RepositorySync(sessions, github_access)
    await sync.sync(1)
    await admin.post(f"{URL}/config", json={"changes": {"policy.max_prs": 4}})
    saved = await admin.post(f"{URL}/config", json={"changes": {"policy.min_severity": "high"}})
    assert saved.json()["max_prs"] == 1, "only what is merged counts"
    assert len(source.pulls[REPO]) == 1
    text = source.files[REPO]["secubot/config:.secfix.yml"]
    assert text == "# ours\npolicy:\n  max_prs: 4 # calm\n  min_severity: high\n"

    source.files[REPO][".secfix.yml"] = text
    source.pulls[REPO][0]["state"] = "closed"
    await sync.sync(1)
    after = (await admin.get(URL)).json()
    assert (after["max_prs"], after["config_pull_url"]) == (4, None)


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"policy.max_prs": 999}, "policy.max_prs"),
        ({"fix.protected_paths": "x"}, "in the file itself"),
        ({"policy.min_severity": "awful"}, "policy.min_severity"),
    ],
)
async def test_bad_settings_are_refused(connected, admin, changes, problem):
    answer = await admin.post(f"{URL}/config", json={"changes": changes})
    assert answer.status_code == 422
    assert problem in answer.json()["detail"]


def test_settings_go_back_to_the_default():
    text = "version: 1\ncommands:\n  test: make test\npolicy:\n  max_prs: 2\n"
    assert change_config(text, {"commands.test": None, "scanners.claude_security.enabled": None})
    changed = yaml.safe_load(change_config(text, {"policy.max_prs": None}))
    assert "max_prs" not in (changed.get("policy") or {})
    with pytest.raises(ConfigChangeError, match="valid YAML"):
        change_config("a: [", {"policy.max_prs": 1})


def test_the_image_scan_can_be_switched_on():
    image = "scanners.trivy_image"
    changes = {f"{image}.enabled": True, f"{image}.dockerfile": "api/Dockerfile"}
    changed = yaml.safe_load(change_config("version: 1\n", changes))
    assert changed["scanners"]["trivy_image"] == {"enabled": True, "dockerfile": "api/Dockerfile"}
    with pytest.raises(ConfigChangeError, match="target"):
        change_config("version: 1\n", {f"{image}.target": "-x"})


async def test_schedule_limit_and_pause(connected, admin):
    changed = await admin.patch(URL, json={"scan_hour": 5, "state": "paused"})
    found = changed.json()
    assert (found["scan_hour"], found["state"], found["next_scan"]) == (5, "paused", None)
    assert found["monthly_limit_usd"] == 40
    cleared = await admin.patch(URL, json={"monthly_limit_usd": None})
    assert cleared.json()["monthly_limit_usd"] is None
    assert (await admin.patch(URL, json={"scan_hour": 24})).status_code == 422


async def test_scan_now(connected, admin, sessions):
    busy = await admin.post(f"{URL}/scans")
    assert (busy.status_code, busy.json()["code"]) == (409, "scan_refused")
    async with sessions() as session, session.begin():
        run = (await session.scalars(select(Run))).one()
        run.status = "succeeded"
        run.cost_usd = Decimal(1)
    started = await admin.post(f"{URL}/scans")
    assert (started.status_code, started.json()["trigger"]) == (201, "manual")


async def test_a_disconnected_repository_keeps_its_history(connected, admin, source):
    assert (await admin.delete(URL)).status_code == 204
    assert (await admin.get("/api/v1/repositories")).json() == []
    again = await admin.post("/api/v1/repositories", json=NEW)
    assert again.status_code == 201, again.text
    assert again.json()["runs"] == 1


async def test_dismissed_findings_are_saved_in_the_repository(finding, admin, source, sessions):
    reason = "Only used by our own build script"
    answer = await admin.post("/api/v1/findings/dismiss", json={"ids": finding, "reason": reason})
    assert answer.status_code == 200, answer.text
    first = answer.json()[0]
    assert (first["status"], first["reason"]) == ("dismissed", reason)
    assert first["events"][0]["actor"] == "admin@example.com"
    text = source.files[REPO]["secfix-state:suppressions.yml"]
    saved = yaml.safe_load(text)["suppressions"]
    assert {s["id"] for s in saved} == {f"{n:012x}" for n in (1, 2)}
    expires = date.fromisoformat(saved[0]["expires"])
    assert expires == datetime.now(UTC).date() + timedelta(days=180)
    assert "admin@example.com" not in text, "the repository can be public"

    opened = await admin.post("/api/v1/findings/reopen", json={"ids": finding[:1]})
    assert opened.json()[0]["status"] == "pending"
    left = yaml.safe_load(source.files[REPO]["secfix-state:suppressions.yml"])["suppressions"]
    assert [s["id"] for s in left] == [f"{2:012x}"]


async def test_an_open_issue_is_closed_on_github_instead(finding, admin, source, sessions):
    async with sessions() as session, session.begin():
        row = await session.get_one(Finding, finding[0])
        row.item_kind, row.item_number, row.item_state = "issue", 12, "open"
    answer = await admin.post(
        "/api/v1/findings/dismiss", json={"ids": finding, "reason": "Not a problem here"}
    )
    assert answer.status_code == 409
    assert "#12" in answer.json()["detail"]
    assert "secfix-state" not in source.branches.get(REPO, set())


async def test_what_was_dismissed_elsewhere_is_reopened_there(finding, admin, sessions):
    async with sessions() as session, session.begin():
        (await session.get_one(Finding, finding[0])).status = FindingStatus.DISMISSED
    answer = await admin.post("/api/v1/findings/reopen", json={"ids": finding[:1]})
    assert answer.status_code == 409


async def test_findings_of_two_repositories_are_not_mixed(sessions, admin):
    await fill(sessions)
    async with sessions() as session:
        ids = [
            await session.scalar(select(Finding.id).where(Finding.repository_id == r).limit(1))
            for r in (1, 2)
        ]
    answer = await admin.post(
        "/api/v1/findings/dismiss", json={"ids": ids, "reason": "Not a problem here"}
    )
    assert answer.status_code == 409


async def test_a_run_lists_what_it_changed(sessions, viewer):
    await fill(sessions)
    async with sessions() as session:
        repository = (
            await session.scalars(select(Repository).where(Repository.full_name == "octo/shop"))
        ).one()
        assert (repository.origin, repository.mode) == (Origin.CENTRAL, Mode.DRY_RUN)
        run = await session.scalar(
            select(Run.id)
            .where(Run.repository_id == repository.id)
            .order_by(Run.created_at.desc())
            .limit(1)
        )
    found = (await viewer.get(f"/api/v1/runs/{run}")).json()
    assert found["repository"] == "octo/shop"
    assert found["changes"]
    assert all(c["status"] != "excluded" for c in found["changes"])
    assert found["excluded"] == 140
    assert (await viewer.get("/api/v1/runs/999999")).status_code == 404


def test_archives_cannot_write_elsewhere(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name in ("top/../../escaped.txt", "top/go.mod"):
            info = tarfile.TarInfo(name)
            info.size = 9
            tar.addfile(info, io.BytesIO(b"module a\n"))
        link = tarfile.TarInfo("top/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
    assert [p.kind for p in examine(buffer.getvalue()).projects] == ["go"]
    with pytest.raises(ConflictError):
        examine(b"not an archive")
