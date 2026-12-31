from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select, update

from demo import fill
from secubot_console.audit.models import AuditEntry
from secubot_console.runs.models import Run
from secubot_console.tokens.models import AccessToken

READS = {
    "list_repositories",
    "get_repository",
    "list_findings",
    "get_finding",
    "list_scans",
    "get_scan",
    "get_cost",
}
CHANGES = {"start_scan", "dismiss_findings", "reopen_findings"}
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
JSON = {"accept": "application/json, text/event-stream"}


@pytest.fixture
async def demo(sessions):
    await fill(sessions)


async def new_token(admin, **asked) -> str:
    answer = await admin.post("/api/v1/tokens", json={"name": "Claude Code", **asked})
    assert answer.status_code == 201, answer.text
    return answer.json()["token"]


@asynccontextmanager
async def claude(app, token):
    async with (
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), headers={"authorization": f"Bearer {token}"}
        ) as http,
        Client(streamable_http_client("http://localhost:8000/mcp", http_client=http)) as client,
    ):
        yield client


async def call(client, tool, **arguments):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, result.content
    return result.structured_content


async def test_a_token_reads_everything_and_changes_nothing(app, admin, demo, sessions):
    async with claude(app, await new_token(admin)) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == READS
        assert all(t.annotations.read_only_hint for t in tools.values())
        listed = (await call(client, "list_repositories"))["result"]
        assert {r["full_name"] for r in listed} >= {"octo/shop", "octo/gateway"}
        assert (await call(client, "get_repository", repository="octo/shop"))["config"]
        page = await call(
            client, "list_findings", repository="octo/shop", status=["confirmed"], search="sql"
        )
        finding = page["items"][0]["members"][0]["id"]
        assert "sort" in (await call(client, "get_finding", finding_id=finding))["reason"]
        scan = (await call(client, "list_scans", repository="octo/shop", limit=1))["items"][0]
        assert (await call(client, "get_scan", scan_id=scan["id"]))["repository"] == "octo/shop"
        assert len((await call(client, "get_cost", weeks=2))["weeks"]) == 2

        for tool, arguments in (
            ("start_scan", {"repository": "octo/shop"}),
            ("dismiss_findings", {"finding_ids": [finding], "reason": "not a problem at all"}),
            ("reopen_findings", {"finding_ids": [finding]}),
        ):
            refused = await client.call_tool(tool, arguments)
            assert refused.is_error
            assert "can only read" in refused.content[0].text
    async with sessions() as session:
        actions = set(await session.scalars(select(AuditEntry.action)))
        assert actions == {"token.created"}


async def test_a_token_that_can_change_starts_a_scan(app, admin, demo, sessions):
    async with claude(app, await new_token(admin, can_change=True)) as client:
        assert {t.name for t in (await client.list_tools()).tools} == READS | CHANGES
        started = await call(client, "start_scan", repository="octo/shop")
        again = await client.call_tool("start_scan", {"repository": "octo/shop"})
        assert again.is_error
        assert "already running" in again.content[0].text
    assert app.state.worker._wake.is_set()
    who = "admin@example.com via Claude Code"
    async with sessions() as session:
        run = await session.get_one(Run, started["id"])
        assert (run.requested_by, run.status) == (who, "waiting")
        entry = await session.scalar(
            select(AuditEntry).where(AuditEntry.action == "scan.requested")
        )
        assert entry.actor == who


async def test_problems_are_explained_but_crashes_are_not(app, admin, demo, monkeypatch):
    async with claude(app, await new_token(admin)) as client:
        missing = await client.call_tool("get_finding", {"finding_id": 999_999})
        assert missing.is_error
        assert missing.content[0].text.endswith("This finding doesn't exist.")

        async def crash(*_):
            raise RuntimeError("postgresql://secret@db")

        monkeypatch.setattr("secubot_console.findings.crud.finding_detail", crash)
        broken = await client.call_tool("get_finding", {"finding_id": 1})
        assert broken.is_error
        assert "secret" not in broken.content[0].text


async def test_only_a_valid_token_gets_in(app, admin, anonymous, sessions):
    async def status(client, **headers):
        return (await client.post("/mcp", json=PING, headers=JSON | headers)).status_code

    token = await new_token(admin)
    bearer = {"authorization": f"Bearer {token}"}
    assert await status(anonymous, **bearer) == 200
    assert await status(anonymous, **bearer, origin="https://evil.example") == 403
    assert await status(anonymous) == 401
    assert await status(anonymous, authorization="Bearer secubot_mcp_wrong") == 401
    # A signed-in browser: its cookie must not be enough.
    assert await status(admin) == 401
    # And a token is no session.
    assert (await anonymous.get("/api/v1/repositories", headers=bearer)).status_code == 401

    async with sessions() as session, session.begin():
        await session.execute(
            update(AccessToken).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert await status(anonymous, **bearer) == 401


async def test_tokens_are_shown_once_and_revoked(app, admin, viewer, anonymous, sessions):
    token = await new_token(admin, name="  laptop  ", days=30)
    async with sessions() as session:
        saved = (await session.scalars(select(AccessToken))).one()
        assert token not in {str(v) for v in vars(saved).values()}
    listed = await admin.get("/api/v1/tokens")
    assert token not in listed.text
    assert listed.json()["url"] == "http://localhost:8000/mcp"
    (shown,) = listed.json()["tokens"]
    assert (shown["name"], shown["can_change"], shown["last_used_at"]) == ("laptop", False, None)

    headers = JSON | {"authorization": f"Bearer {token}"}
    assert (await anonymous.post("/mcp", json=PING, headers=headers)).status_code == 200
    assert (await admin.get("/api/v1/tokens")).json()["tokens"][0]["last_used_at"]

    assert (await viewer.get("/api/v1/tokens")).status_code == 403
    assert (await viewer.post("/api/v1/tokens", json={"name": "x"})).status_code == 403
    assert (await viewer.delete(f"/api/v1/tokens/{shown['id']}")).status_code == 403
    assert (await admin.post("/api/v1/tokens", json={"name": " "})).status_code == 422
    assert (await admin.post("/api/v1/tokens", json={"name": "x", "days": 999})).status_code == 422

    assert (await admin.delete(f"/api/v1/tokens/{shown['id']}")).status_code == 204
    assert (await admin.delete(f"/api/v1/tokens/{shown['id']}")).status_code == 404
    assert (await anonymous.post("/mcp", json=PING, headers=headers)).status_code == 401
