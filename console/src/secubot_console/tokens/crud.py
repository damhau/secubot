"""Tokens for MCP clients, which can't sign in with Entra ID.

A token gives access until it expires or is revoked, also after its owner lost their role.
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.core.security import User
from secubot_console.tokens.models import AccessToken

# Lets secret scanners recognise a leaked token.
PREFIX = "secubot_mcp_"
USE_PRECISION = timedelta(minutes=5)


def digest(token: str) -> str:
    """Tokens are random, so unlike passwords they need no slow hash."""
    return hashlib.sha256(token.encode()).hexdigest()


async def create_token(
    session: AsyncSession, owner: User, name: str, can_change: bool, days: int
) -> tuple[AccessToken, str]:
    token = PREFIX + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    saved = AccessToken(
        name=name,
        digest=digest(token),
        owner=owner.name,
        can_change=can_change,
        created_at=now,
        expires_at=now + timedelta(days=days),
    )
    session.add(saved)
    await session.flush()
    return saved, token


async def user_of(session: AsyncSession, token: str) -> User | None:
    now = datetime.now(UTC)
    found = await session.scalar(
        select(AccessToken).where(AccessToken.digest == digest(token), AccessToken.expires_at > now)
    )
    if found is None:
        return None
    if found.last_used_at is None or now - found.last_used_at > USE_PRECISION:
        found.last_used_at = now
    return User(
        name=f"{found.owner} via {found.name}", role="admin" if found.can_change else "viewer"
    )
