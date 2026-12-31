from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select

from results import artifacts, cluster, triaged
from secubot_console.findings.models import Finding
from secubot_console.repositories.models import Mode, Origin, Repository, State
from secubot_console.runs.models import Run, RunStatus
from secubot_console.scans.crud import ScanRefusedError, last_slot, request_scan
from secubot_console.scans.identity import ISSUER
from secubot_console.scans.runner import ScanRunner

REPO = "octo/app"
RUNNER = "octo/runner"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
NOW = datetime.now(UTC)


@pytest.fixture
async def repository(fake_github, sessions) -> int:
    fake_github.add_repository(REPO)
    fake_github.add_repository(RUNNER)
    async with sessions() as session, session.begin():
        row = Repository(
            full_name=REPO,
            github_id=1,
            private=True,
            default_branch="main",
            origin=Origin.CENTRAL,
            connected_by="ada@example.com",
            connected_at=NOW - timedelta(days=9),
            scan_hour=NOW.hour,
        )
        session.add(row)
        await session.flush()
        return row.id


@pytest.fixture
def runner(sessions, github_access, settings) -> ScanRunner:
    return ScanRunner(sessions, github_access, settings)


@pytest.fixture
def change(sessions, repository):
    async def apply(**values):
        async with sessions() as session, session.begin():
            row = await session.get_one(Repository, repository)
            for name, value in values.items():
                setattr(row, name, value)

    return apply


@pytest.fixture
def runs(sessions):
    async def read() -> list[Run]:
        async with sessions() as session:
            return list(await session.scalars(select(Run).order_by(Run.id)))

    return read


@pytest.fixture
async def scan(runner, repository, runs) -> Run:
    await runner.schedule()
    await runner.start_waiting()
    (run,) = await runs()
    return run


@pytest.fixture
def ask(app, monkeypatch):
    """Asks for access the way a job does, with some claims of its identity changed."""
    monkeypatch.setattr(app.state.identities, "_key", lambda token: KEY.public_key())

    async def send(run: Run, purpose: str = "source", key=KEY, **claims) -> httpx2.Response:
        body = {
            "iss": ISSUER,
            "aud": "http://localhost:8000",
            "iat": NOW,
            "exp": datetime.now(UTC) + timedelta(minutes=5),
            "run_id": str(run.github_run_id),
            "repository": RUNNER,
            "repository_visibility": "private",
            "ref": "refs/heads/main",
            "event_name": "workflow_dispatch",
            "job_workflow_ref": "damhau/secubot/.github/workflows/central.yml@refs/tags/v1",
        } | claims
        token = jwt.encode(body, key, algorithm="RS256")
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="http://localhost") as client:
            return await client.post(
                f"/runner/runs/{run.id}/access",
                json={"purpose": purpose},
                headers={"authorization": f"Bearer {token}"},
            )

    return send


async def test_a_daily_scan_starts_once(runner, scan, runs, fake_github):
    assert fake_github.dispatched == [
        {
            "repo": RUNNER,
            "workflow": "scan.yml",
            "ref": "main",
            "inputs": {"run": str(scan.id), "repository": REPO},
            "return_run_details": True,
        }
    ]
    assert (scan.status, scan.github_run_id, scan.dry_run) == ("running", 9001, True)
    await runner.schedule()
    await runner.start_waiting()
    assert len(await runs()) == 1


def test_the_hour_that_was_missed_counts():
    noon = datetime(2026, 3, 2, 12, 5, tzinfo=UTC)
    assert last_slot(12, noon) == datetime(2026, 3, 2, 12, tzinfo=UTC)
    assert last_slot(13, noon) == datetime(2026, 3, 1, 13, tzinfo=UTC)


async def test_nothing_starts_when_paused_or_in_its_own_workflow(runner, change, runs):
    await change(state=State.PAUSED)
    await runner.schedule()
    await change(state=State.ACTIVE, origin=Origin.OWN)
    await runner.schedule()
    assert await runs() == []


async def test_spending_limits_stop_scans(runner, change, runs, sessions, repository, settings):
    async with sessions() as session, session.begin():
        session.add(
            Run(
                repository_id=repository,
                trigger="schedule",
                status=RunStatus.SUCCEEDED,
                created_at=max(NOW - timedelta(days=2), NOW.replace(day=1, hour=0, minute=0)),
                cost_usd=Decimal(12),
            )
        )
    await change(monthly_limit_usd=Decimal(12))
    async with sessions() as session:
        row = await session.get_one(Repository, repository)
        with pytest.raises(ScanRefusedError, match=r"limit of \$12\.00"):
            await request_scan(session, row, settings, "manual")
        row.monthly_limit_usd = Decimal(13)
        strict = settings.model_copy(update={"MONTHLY_LIMIT_USD": 10.0})
        with pytest.raises(ScanRefusedError, match="All repositories together"):
            await request_scan(session, row, strict, "manual")
        assert (await request_scan(session, row, settings, "manual")).status == "waiting"


async def test_one_scan_of_a_repository_at_a_time(scan, sessions, repository, settings):
    async with sessions() as session:
        row = await session.get_one(Repository, repository)
        with pytest.raises(ScanRefusedError, match="already running"):
            await request_scan(session, row, settings, "manual")


async def test_only_so_many_scans_run_together(
    sessions, github_access, settings, scan, runs, fake_github
):
    fake_github.add_repository("octo/two")
    async with sessions() as session, session.begin():
        other = Repository(
            full_name="octo/two",
            github_id=2,
            private=True,
            default_branch="main",
            origin=Origin.CENTRAL,
            connected_by="ada@example.com",
            scan_hour=1,
        )
        session.add(other)
        await session.flush()
        await request_scan(session, other, settings, "manual")
    one = settings.model_copy(update={"MAX_RUNNING_SCANS": 1})
    await ScanRunner(sessions, github_access, one).start_waiting()
    assert [r.status for r in await runs()] == ["running", "waiting"]
    await ScanRunner(sessions, github_access, settings).start_waiting()
    assert [r.status for r in await runs()] == ["running", "running"]


async def test_a_scan_that_cannot_start_says_why(runner, repository, runs, fake_github):
    del fake_github.repositories[RUNNER]
    await runner.schedule()
    await runner.start_waiting()
    (run,) = await runs()
    assert run.status == "failed"
    assert "GitHub" in run.error


async def test_results_arrive_when_the_run_ends(runner, scan, runs, sessions, fake_github):
    await runner.follow()
    assert (await runs())[0].status == "running"
    found = artifacts([cluster("a"), cluster("b")], triage=[triaged("a", "issue")], dry_run=True)
    fake_github.finish(RUNNER, scan.github_run_id, found)
    await runner.follow()
    (run,) = await runs()
    assert (run.status, run.has_findings, run.cost_usd) == ("succeeded", True, Decimal("0.5"))
    async with sessions() as session:
        assert len((await session.scalars(select(Finding))).all()) == 2


async def test_a_failed_run_names_the_part_that_failed(runner, scan, runs, fake_github):
    fake_github.finish(RUNNER, scan.github_run_id, {}, conclusion="failure")
    fake_github.jobs[scan.github_run_id] = [
        {"name": "scan / source", "conclusion": "success"},
        {"name": "scan / triage", "conclusion": "failure"},
    ]
    await runner.follow()
    (run,) = await runs()
    assert (run.status, run.error) == ("failed", "This part failed: triage.")


async def test_a_dry_run_never_gets_write_access(ask, scan, fake_github):
    for purpose in ("source", "publish"):
        answer = await ask(scan, purpose)
        assert answer.status_code == 200, answer.text
        given = answer.json()
        assert given["dry_run"] is True
        token = fake_github.tokens[given["token"]]
        assert token["repositories"] == [REPO]
        assert set(token["permissions"].values()) == {"read"}
    assert given["run_url"] == f"http://localhost:8000/runs/{scan.id}"


async def test_only_publishing_a_live_run_gives_write_access(
    ask, runner, repository, change, runs, fake_github
):
    await change(mode=Mode.LIVE)
    await runner.schedule()
    await runner.start_waiting()
    (run,) = await runs()

    async def levels(purpose: str) -> set[str]:
        given = (await ask(run, purpose)).json()
        return set(fake_github.tokens[given["token"]]["permissions"].values())

    assert await levels("source") == {"read"}
    assert await levels("publish") == {"read", "write"}
    await change(mode=Mode.DRY_RUN)
    assert await levels("publish") == {"read"}


@pytest.mark.parametrize(
    "claims",
    [
        {"run_id": "1"},
        {"repository": "octo/app"},
        {"repository_visibility": "public"},
        {"ref": "refs/heads/other"},
        {"event_name": "pull_request"},
        {"job_workflow_ref": "octo/runner/.github/workflows/mine.yml@refs/heads/main"},
        {"job_workflow_ref": "damhau/secubot/.github/workflows/central.yml.evil@refs/heads/main"},
        {"aud": "https://elsewhere.example"},
        {"iss": "https://elsewhere.example"},
        {"exp": datetime(2026, 1, 1, tzinfo=UTC)},
        {"key": rsa.generate_private_key(public_exponent=65537, key_size=2048)},
    ],
    ids=lambda c: next(iter(c)),
)
async def test_other_identities_get_nothing(ask, scan, fake_github, claims):
    before = len(fake_github.tokens)
    answer = await ask(scan, **claims)
    assert answer.status_code == 403, answer.text
    assert "token" not in answer.json()
    assert len(fake_github.tokens) == before


async def test_a_finished_scan_gets_nothing(ask, scan, runner, fake_github):
    fake_github.finish(RUNNER, scan.github_run_id, {})
    await runner.follow()
    assert (await ask(scan, "publish")).status_code == 409


async def test_the_draft_configuration_is_used_until_the_repository_has_one(ask, scan, change):
    await change(draft_config="version: 1\n")
    assert (await ask(scan)).json()["config"] == "version: 1\n"
    await change(config_text="policy: {}\n")
    assert (await ask(scan)).json()["config"] is None
