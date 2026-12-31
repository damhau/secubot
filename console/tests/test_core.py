from alembic import command
from sqlalchemy import select

from secubot_console.audit.crud import record
from secubot_console.audit.models import AuditEntry
from secubot_console.cli import alembic_config
from secubot_console.core.config import Settings
from secubot_console.core.db import create_engine, create_sessions
from secubot_console.core.security import User


async def test_health_checks_the_database(app, anonymous):
    assert (await anonymous.get("/api/v1/health")).json() == {"status": "ok"}
    gone = create_engine("postgresql+psycopg://postgres@127.0.0.1:1/none")
    app.state.sessions = create_sessions(gone)
    answer = await anonymous.get("/api/v1/health")
    assert (answer.status_code, answer.json()["code"]) == (503, "unavailable")
    await gone.dispose()


def test_migrations_match_the_models(settings):
    command.check(alembic_config(settings))


def test_plain_database_urls_get_the_driver():
    for url in ("postgresql://u:p%40@db/x", "postgres://u:p%40@db/x"):
        settings = Settings(_env_file=None, DATABASE_URL=url)
        assert settings.database_url == "postgresql+psycopg://u:p%40@db/x"
        option = alembic_config(settings).get_main_option("sqlalchemy.url")
        assert option == settings.database_url


async def test_an_audit_entry_is_saved_with_the_change(sessions):
    ada = User(name="ada@example.com", role="admin")
    async with sessions() as session, session.begin():
        record(session, ada, "mode.changed", "octo/app", to="live")
    async with sessions() as session:
        async with session.begin():
            record(session, ada, "undone")
            await session.flush()
            await session.rollback()
        entries = (await session.scalars(select(AuditEntry))).all()
    assert [(e.actor, e.action, e.repository, e.detail) for e in entries] == [
        ("ada@example.com", "mode.changed", "octo/app", {"to": "live"})
    ]


async def test_security_headers(anonymous):
    headers = (await anonymous.get("/api/v1/session")).headers
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"
