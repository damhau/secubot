import asyncio
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import insert, select

from demo import fill
from secubot_console.core.db import create_engine
from secubot_console.findings.models import Finding
from secubot_console.repositories.models import Repository
from secubot_console.worker.loop import Worker


@pytest.fixture
async def demo(sessions):
    await fill(sessions)


async def test_repositories_lead_with_what_is_open(demo, viewer):
    found = {r["full_name"]: r for r in (await viewer.get("/api/v1/repositories")).json()}
    assert list(found) == ["octo/docs", "octo/gateway", "octo/shop"]
    shop = found["octo/shop"]
    assert shop["important"] == {
        "confirmed": 1, "proposed": 0, "pending": 3, "waiting": 1, "dismissed": 4, "excluded": 0, "fixed": 0,
    }  # fmt: skip
    assert shop["findings"]["excluded"] == 140
    assert (shop["mode"], shop["pulls_open"], shop["max_prs"]) == ("dry_run", 0, 2)
    assert (found["octo/gateway"]["mode"], found["octo/gateway"]["pulls_open"]) == ("live", 1)
    assert shop["last_run"]["status"] == "succeeded"
    assert shop["runs"] == 34
    assert 0 <= shop["month_cost_usd"] <= shop["cost_usd"]


async def test_a_repository_says_where_each_setting_comes_from(demo, viewer):
    shop = (await viewer.get("/api/v1/repositories/Octo/Shop")).json()
    assert shop["config"]["values"]["policy"]["max_prs"] == 2
    assert shop["config"]["values"]["policy"]["max_triage"] == 5
    assert "policy.max_prs" in shop["config"]["given"]
    assert "policy.max_triage" not in shop["config"]["given"]
    docs = (await viewer.get("/api/v1/repositories/octo/docs")).json()
    assert (docs["config_found"], docs["config"]["given"]) == (False, [])
    assert (await viewer.get("/api/v1/repositories/octo/none")).status_code == 404


async def test_runs_are_paged(demo, viewer):
    page = (await viewer.get("/api/v1/repositories/octo/shop/runs?limit=10&offset=30")).json()
    assert (page["total"], len(page["items"])) == (34, 4)


async def test_identical_findings_share_a_row(demo, viewer):
    page = (await viewer.get("/api/v1/findings?severity=high&status=dismissed")).json()
    rows = [(r["repository"], r["title"], r["count"]) for r in page["items"]]
    assert rows == [
        ("octo/gateway", "Certificate checks can be turned off", 14),
        ("octo/gateway", "Command built from a variable", 9),
        ("octo/shop", "Path built from a file name", 4),
    ]
    assert page["groups"] == 3
    assert page["counts"]["dismissed"] == 27
    assert page["counts"]["proposed"] == 1


async def test_findings_are_filtered(demo, viewer):
    async def titles(query: str) -> list[str]:
        return [r["title"] for r in (await viewer.get(f"/api/v1/findings?{query}")).json()["items"]]

    assert await titles("q=DOCKERFILE") == ["Container runs as root"]
    assert await titles("q=100%25") == []
    assert await titles("repository=octo/docs") == ["Insecure WebSocket"]
    first = await titles("repository=octo/shop&limit=3")
    second = await titles("repository=octo/shop&limit=3&offset=3")
    assert len(first) == len(second) == 3
    assert not set(first) & set(second)
    assert (await viewer.get("/api/v1/findings?status=nonsense")).status_code == 422


async def test_a_finding_shows_its_reasoning_and_history(demo, viewer):
    row = (await viewer.get("/api/v1/findings?status=proposed")).json()["items"][0]
    assert row["item_url"] == "https://github.com/octo/gateway/pull/48"
    finding = (await viewer.get(f"/api/v1/findings/{row['members'][0]['id']}")).json()
    assert finding["judgement"]["evidence"][0]["path"] == "internal/web/session.go"
    assert [e["status"] for e in finding["events"]] == ["proposed", "pending"]
    assert finding["events"][0]["run_url"].startswith("https://github.com/octo/gateway/actions")
    assert (await viewer.get("/api/v1/findings/999999")).status_code == 404


async def test_cost_by_week_adds_up(demo, viewer):
    cost = (await viewer.get("/api/v1/cost?weeks=12")).json()
    assert len(cost["weeks"]) == 12
    assert datetime.fromisoformat(cost["weeks"][-1]).weekday() == 0
    # The order in which they were connected, not the order of cost.
    assert [r["repository"] for r in cost["repositories"]] == [
        "octo/shop",
        "octo/gateway",
        "octo/docs",
    ]
    repositories = (await viewer.get("/api/v1/repositories")).json()
    total = sum(r["cost_usd"] for r in repositories)
    assert sum(sum(r["weeks"]) for r in cost["repositories"]) == pytest.approx(total)


async def test_thousands_of_findings_stay_fast(demo, viewer, sessions):
    now = datetime.now(UTC)
    async with sessions() as session, session.begin():
        repository = (await session.scalars(select(Repository.id))).first()
        await session.execute(
            insert(Finding),
            [
                {
                    "repository_id": repository, "instance": "", "cluster_id": f"{n:012x}", "kind": "code",
                    "severity": "medium", "severity_rank": 2, "title": f"Finding {n % 4000}", "path": f"src/{n}.py",
                    "tools": ["semgrep"], "rules": ["r"], "places": 1, "status": "excluded", "reason": "",
                    "cost_usd": 0, "first_seen_at": now, "last_seen_at": now, "status_since": now,
                }
                for n in range(20_000)
            ],
        )  # fmt: skip
    started = time.monotonic()
    page = (await viewer.get("/api/v1/findings?limit=50&offset=3000")).json()
    assert page["groups"] > 4000
    assert time.monotonic() - started < 2


async def test_only_one_console_works_at_a_time(settings):
    engines = [create_engine(settings.database_url) for _ in range(2)]
    busy, release, rounds = asyncio.Event(), asyncio.Event(), []

    async def slow() -> None:
        rounds.append("first")
        busy.set()
        await release.wait()

    async def fails() -> None:
        raise RuntimeError("a step that fails doesn't stop the next one")

    async def fast() -> None:
        rounds.append("second")

    first, second = Worker(engines[0], [slow, fails, fast]), Worker(engines[1], [fast])
    running = asyncio.create_task(first.round())
    await asyncio.wait_for(busy.wait(), 5)
    assert await second.round() is False
    release.set()
    assert await running is True
    assert await second.round() is True
    assert rounds == ["first", "second", "second"]
    for engine in engines:
        await engine.dispose()


async def test_the_worker_can_be_woken_and_stopped(settings):
    engine = create_engine(settings.database_url)
    times: list[datetime] = []
    done = [asyncio.Event(), asyncio.Event()]

    async def step() -> None:
        times.append(datetime.now(UTC))
        done[len(times) - 1].set()

    worker = Worker(engine, [step], interval_s=3600)
    worker.start()
    await asyncio.wait_for(done[0].wait(), 5)
    await asyncio.sleep(0.05)
    worker.wake()
    await asyncio.wait_for(done[1].wait(), 5)
    await worker.stop()
    assert times[1] - times[0] < timedelta(seconds=5)
    await engine.dispose()
