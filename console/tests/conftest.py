import asyncio
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx2
import psycopg
import pytest
from alembic import command
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from starlette.responses import Response

from fake_github import FakeGitHub
from postgres import postgres
from secubot_console.cli import alembic_config
from secubot_console.core.config import Settings
from secubot_console.core.db import Sessions
from secubot_console.core.security import CSRF_HEADER, Auth, User
from secubot_console.github.client import GitHubAccess
from secubot_console.main import create_app
from secubot_console.models import Base

TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"
APP_KEY = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)


@pytest.fixture(scope="session")
def database_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    with postgres(Path(tmp_path_factory.mktemp("postgres"))) as url:
        command.upgrade(alembic_config(Settings(_env_file=None, DATABASE_URL=url)), "head")
        yield url


@pytest.fixture
def settings(database_url: str, tmp_path: Path) -> Settings:
    with psycopg.connect(database_url) as conn:
        tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
        conn.execute(f"truncate {tables} restart identity cascade".encode())
    return Settings(
        _env_file=None,
        DATABASE_URL=database_url,
        STATIC_DIR=tmp_path / "no-frontend",
        ALLOWED_HOSTS=["localhost"],
        WORKER=False,
        SESSION_KEY="k" * 32,
        ENTRA_TENANT_ID=TENANT,
        ENTRA_CLIENT_ID=CLIENT,
        ENTRA_CLIENT_SECRET="not-a-secret",
        GITHUB_APP_ID="1",
        GITHUB_APP_PRIVATE_KEY=APP_KEY,
        GITHUB_OWNERS=["Octo"],
        RUNNER_APP_ID="2",
        RUNNER_APP_PRIVATE_KEY=APP_KEY,
        RUNNER_REPOSITORY="octo/runner",
    )


@pytest.fixture
def fake_github() -> FakeGitHub:
    return FakeGitHub()


@pytest.fixture
def github_access(settings: Settings, fake_github: FakeGitHub) -> GitHubAccess:
    return GitHubAccess(settings, fake_github)


@pytest.fixture
async def app(settings: Settings, github_access: GitHubAccess) -> AsyncIterator[FastAPI]:
    app = create_app(settings, github_access)
    started, stop = asyncio.Event(), asyncio.Event()

    async def live() -> None:
        async with app.router.lifespan_context(app):
            started.set()
            await stop.wait()

    # pytest sets up and tears down in different tasks, but the MCP server must end in its own.
    running = asyncio.create_task(live())
    waiting = asyncio.create_task(started.wait())
    await asyncio.wait({running, waiting}, return_when=asyncio.FIRST_COMPLETED)
    waiting.cancel()
    if not running.done():
        yield app
    stop.set()
    await running


@pytest.fixture
def sessions(app: FastAPI) -> Sessions:
    found: Sessions = app.state.sessions
    return found


def client_for(app: FastAPI, user: User | None = None) -> httpx2.AsyncClient:
    client = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://localhost:8000"
    )
    if user:
        auth: Auth = app.state.auth
        signed = Response()
        auth.sign_in(signed, user)
        value = signed.headers["set-cookie"].split("=", 1)[1].split(";")[0]
        # The domain http.cookiejar gives "localhost", so that a sign-out removes this cookie.
        client.cookies.set(auth.cookie, value, domain="localhost.local")
        client.headers[CSRF_HEADER] = "1"
    return client


@pytest.fixture
async def anonymous(app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    async with client_for(app) as client:
        yield client


@pytest.fixture
async def viewer(app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    async with client_for(app, User(name="viewer@example.com", role="viewer")) as client:
        yield client


@pytest.fixture
async def admin(app: FastAPI) -> AsyncIterator[httpx2.AsyncClient]:
    async with client_for(app, User(name="admin@example.com", role="admin")) as client:
        yield client
