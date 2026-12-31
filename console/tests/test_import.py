import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from sqlalchemy import select

from fake_github import zipped
from results import artifacts, cid, cluster, triaged
from secubot_console.findings.models import Finding, FindingEvent
from secubot_console.repositories.config import config_error
from secubot_console.repositories.models import Mode, Origin, Repository
from secubot_console.repositories.sync import RepositorySync, caller_mode
from secubot_console.runs import artifacts as reader
from secubot_console.runs.models import Run

NOW = datetime.now(UTC).replace(microsecond=0)
REPO = "octo/app"
BOT = {"login": "secubot[bot]", "type": "Bot"}


@pytest.fixture
async def repository(fake_github, sessions) -> int:
    fake_github.add_repository(REPO)
    async with sessions() as session, session.begin():
        row = Repository(
            full_name=REPO,
            github_id=1,
            private=True,
            default_branch="main",
            origin=Origin.OWN,
            connected_by="ada@example.com",
            scan_hour=3,
        )
        session.add(row)
        await session.flush()
        return row.id


@pytest.fixture
def sync(sessions, github_access, repository):
    async def run() -> dict[str, Finding]:
        await RepositorySync(sessions, github_access).sync(repository)
        async with sessions() as session:
            row = await session.get_one(Repository, repository)
            assert row.sync_error is None
            found = (await session.scalars(select(Finding))).all()
        return {f.title.removeprefix("Finding "): f for f in found}

    return run


def statuses(findings: dict[str, Finding]) -> dict[str, str]:
    return {name: str(f.status) for name, f in sorted(findings.items())}


def opened(name: str, kind: str = "pull_request", number: int = 5) -> dict:
    return {"type": kind, "cluster_id": cid(name), "url": f"https://github.com/{REPO}/x/{number}"}


async def test_a_finding_from_first_report_to_fixed(fake_github, sync, sessions):
    fake_github.add_run(
        REPO, 1, artifacts([cluster("a"), cluster("b")], {"a": "cap"}), at=NOW - timedelta(hours=3)
    )
    assert statuses(await sync()) == {"a": "pending", "b": "pending"}

    fake_github.pulls[REPO] = [
        {
            "number": 5,
            "state": "open",
            "html_url": f"https://github.com/{REPO}/pull/5",
            "updated_at": NOW.isoformat(),
            "head": {"ref": f"secfix/{cid('a')}", "repo": {"full_name": REPO}},
        }
    ]
    fake_github.add_run(
        REPO,
        2,
        artifacts(
            [cluster("a"), cluster("b")],
            triage=[triaged("a", "fix"), triaged("b", "suppress", "false_positive")],
            actions=[opened("a"), {"type": "suppressed", "cluster_id": cid("b"), "detail": "no"}],
        ),
        at=NOW - timedelta(hours=2),
    )
    found = await sync()
    assert statuses(found) == {"a": "proposed", "b": "dismissed"}
    assert (found["a"].item_number, found["a"].item_state) == (5, "open")
    assert found["a"].cost_usd == Decimal("0.5")
    assert found["a"].analysis["analysis"]["reasoning"] == "Because of a."

    groups = {"a": "in_flight", "b": "suppressed"}
    fake_github.add_run(
        REPO, 3, artifacts([cluster("a"), cluster("b")], groups), at=NOW - timedelta(hours=1)
    )
    assert statuses(await sync()) == {"a": "proposed", "b": "dismissed"}

    fake_github.add_run(REPO, 4, artifacts([cluster("b")], {"b": "suppressed"}), at=NOW)
    assert statuses(await sync()) == {"a": "fixed", "b": "dismissed"}
    async with sessions() as session:
        a = (await session.scalars(select(Finding).where(Finding.cluster_id == cid("a")))).one()
        events = await session.scalars(
            select(FindingEvent.status)
            .where(FindingEvent.finding_id == a.id)
            .order_by(FindingEvent.id)
        )
        assert events.all() == ["pending", "proposed", "fixed"]


@pytest.mark.parametrize(
    ("group", "status"),
    [
        ("cap", "pending"),
        ("in_flight", "confirmed"),
        ("cooldown", "dismissed"),
        ("suppressed", "dismissed"),
        ("upstream", "waiting"),
        ("severity", "excluded"),
        ("protected", "excluded"),
        ("unreachable", "excluded"),
    ],
)
async def test_the_reason_for_skipping_gives_the_status(fake_github, sync, group, status):
    fake_github.add_run(REPO, 1, artifacts([cluster("a")], {"a": group}))
    assert statuses(await sync()) == {"a": status}


async def test_a_dry_run_proposes_nothing(fake_github, sync, sessions):
    actions = [{"type": "pull_request", "cluster_id": cid("a"), "url": ""}]
    fake_github.add_run(
        REPO,
        1,
        artifacts([cluster("a")], triage=[triaged("a", "fix")], actions=actions, dry_run=True),
    )
    assert statuses(await sync()) == {"a": "confirmed"}
    async with sessions() as session:
        assert (await session.scalars(select(Run))).one().dry_run is True


@pytest.mark.parametrize(
    ("tools", "status"),
    [
        ({"gosec": "failed: timeout", "trivy-fs": "ok"}, "pending"),
        ({"gosec": "ok", "trivy-fs": "failed: timeout"}, "fixed"),
        ({"trivy-fs": "ok"}, "excluded"),
        ({}, "excluded"),
    ],
    ids=["its scanner failed", "another failed", "switched off", "no status"],
)
async def test_only_a_scanner_that_worked_shows_a_fix(fake_github, sync, tools, status):
    fake_github.add_run(REPO, 1, artifacts([cluster("a")]), at=NOW - timedelta(hours=1))
    await sync()
    fake_github.add_run(REPO, 2, artifacts([], tools=tools), at=NOW)
    assert statuses(await sync()) == {"a": status}


async def test_importing_twice_changes_nothing(fake_github, sync, sessions, repository):
    fake_github.add_run(REPO, 1, artifacts([cluster("a")], triage=[triaged("a", "issue")]))
    first = await sync()
    async with sessions() as session, session.begin():
        (await session.get_one(Repository, repository)).synced_at = None
    second = await sync()
    assert first["a"].cost_usd == second["a"].cost_usd == Decimal("0.5")
    async with sessions() as session:
        assert len((await session.scalars(select(Run))).all()) == 1
        assert len((await session.scalars(select(FindingEvent))).all()) == 1


async def test_a_run_started_again_replaces_the_failure(fake_github, sync, sessions):
    fake_github.add_run(REPO, 1, {}, conclusion="failure")
    assert await sync() == {}
    fake_github.runs[REPO][0]["conclusion"] = "success"
    fake_github.artifacts[1] = list(artifacts([cluster("a")]).items())
    assert statuses(await sync()) == {"a": "pending"}
    async with sessions() as session:
        run = (await session.scalars(select(Run))).one()
        assert (run.status, run.error) == ("succeeded", None)


async def test_a_running_scan_is_shown_and_later_imported(fake_github, sync, sessions):
    fake_github.add_run(REPO, 1, {}, status="in_progress", conclusion=None)
    await sync()
    async with sessions() as session:
        assert (await session.scalars(select(Run))).one().status == "running"
    fake_github.runs[REPO][0] |= {"status": "completed", "conclusion": "success"}
    fake_github.artifacts[1] = list(artifacts([cluster("a")]).items())
    assert statuses(await sync()) == {"a": "pending"}


async def test_an_older_run_does_not_bring_back_an_older_state(fake_github, sync):
    fake_github.add_run(REPO, 2, artifacts([cluster("a")], {"a": "suppressed"}), at=NOW)
    await sync()
    fake_github.add_run(REPO, 1, artifacts([cluster("b")]), at=NOW - timedelta(hours=5))
    assert statuses(await sync()) == {"a": "dismissed"}


async def test_parts_of_a_monorepo_are_kept_apart(fake_github, sync, sessions):
    parts = artifacts([cluster("a")], instance="-api") | artifacts([cluster("b")], instance="-web")
    fake_github.add_run(REPO, 1, parts, at=NOW - timedelta(hours=1))
    await sync()
    parts = artifacts([], instance="-api") | artifacts([cluster("b")], instance="-web")
    fake_github.add_run(REPO, 2, parts, at=NOW)
    assert statuses(await sync()) == {"a": "fixed", "b": "pending"}
    async with sessions() as session:
        assert len((await session.scalars(select(Run))).all()) == 4


async def test_a_run_whose_details_are_gone_still_counts(fake_github, sync, sessions):
    parts = artifacts([cluster("a")], triage=[triaged("a", "issue")])
    fake_github.add_run(REPO, 1, {"secubot-report": parts["secubot-report"]})
    assert await sync() == {}
    async with sessions() as session:
        run = (await session.scalars(select(Run))).one()
        assert (run.cost_usd, run.has_findings) == (Decimal("0.5"), False)


async def test_an_issue_from_a_stranger_is_not_linked(fake_github, sync):
    title = f"[secfix:{cid('a')}] Finding a"
    issue = {"title": title, "state": "open", "html_url": "https://github.com/x"}
    fake_github.issues[REPO] = [
        issue | {"number": 9, "user": {"login": "mallory", "type": "User"}},
        issue | {"number": 7, "user": BOT},
    ]
    fake_github.add_run(REPO, 1, artifacts([cluster("a")], {"a": "in_flight"}))
    assert (await sync())["a"].item_number == 7


async def test_text_that_postgres_cannot_store_is_cleaned(fake_github, sync):
    bad = cluster("a")
    bad.path = "a\x00\ud800.go"
    scan = json.dumps(
        {"raw_results": 1, "findings": [], "clusters": [bad.model_dump(mode="python")]}, default=str
    )
    fake_github.add_run(REPO, 1, {"secubot-scan": zipped({"report.json": scan})})
    assert (await sync())["a"].path == "a?.go"


async def test_a_hostile_archive_is_refused_and_the_sync_goes_on(
    fake_github, sync, sessions, monkeypatch
):
    monkeypatch.setattr(reader, "MAX_FILE", 1_000_000)
    bomb = zipped({"report.json": b" " * 5_000_000})
    fake_github.add_run(REPO, 1, {"secubot-scan": bomb}, at=NOW - timedelta(hours=2))
    fake_github.add_run(REPO, 2, artifacts([cluster("a")]), at=NOW)
    assert statuses(await sync()) == {"a": "pending"}
    async with sessions() as session:
        errors = (await session.scalars(select(Run.error).order_by(Run.created_at))).all()
    assert errors == ["Its results can't be used: report.json is too large.", None]


@pytest.mark.parametrize(
    "data",
    [
        b"not a zip",
        zipped({"report.json": "[" * 100_000}),
        zipped({"report.json": {"clusters": 1}}),
    ],
    ids=["not a zip", "deeply nested", "wrong format"],
)
def test_broken_archives_are_refused(data):
    with pytest.raises(reader.BadArtifactError):
        reader.parse({"scan": data})


def test_paths_in_an_archive_are_never_used():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("../../report.json", "{}")
    assert reader.parse({"scan": buffer.getvalue()}).scan is None


def test_configuration_problems_are_explained():
    assert config_error("policy:\n  max_prs: 2\n") is None
    assert "policy.max_prs" in (config_error("policy: {max_prs: 99}") or "")
    assert "line 2" in (config_error("a: 1\nb: [") or "") or "line 3" in (
        config_error("a: 1\nb: [") or ""
    )
    assert "settings" in (config_error("- a") or "")


def test_the_mode_comes_from_the_callers_workflow():
    caller = "jobs:\n  secfix:\n    uses: x\n    with: {{dry-run: {}}}\n"
    assert caller_mode(caller.format("true")) == Mode.DRY_RUN
    assert caller_mode(caller.format("false")) == Mode.LIVE
    assert caller_mode("jobs: {secfix: {uses: x}}") == Mode.LIVE
