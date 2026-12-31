"""What people decide about findings.

Decisions are saved on the repository's state branch, where every scan reads them, also one that
doesn't run through the console.
"""

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta

from secubot.state import (
    STATE_BRANCH,
    STATE_FILE,
    Suppression,
    dump_state_suppressions,
    parse_state_suppressions,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.audit.crud import record
from secubot_console.core.exceptions import ConflictError, NotFoundError
from secubot_console.core.security import User
from secubot_console.findings.models import Finding, FindingEvent, FindingStatus
from secubot_console.github.client import GitHubAccess, Permissions
from secubot_console.github.files import change_state_file
from secubot_console.repositories.config import parse_config
from secubot_console.repositories.models import Repository, State

logger = logging.getLogger(__name__)

WRITE: Permissions = {"metadata": "read", "contents": "write"}
Change = Callable[[list[Suppression]], list[Suppression]]


async def _load(session: AsyncSession, ids: Sequence[int]) -> tuple[Repository, list[Finding]]:
    wanted = set(ids)
    found = (await session.scalars(select(Finding).where(Finding.id.in_(wanted)))).all()
    if len(found) != len(wanted):
        raise NotFoundError("One of these findings doesn't exist.")
    if len({f.repository_id for f in found}) != 1:
        raise ConflictError("Choose findings of one repository.")
    repository = await session.get_one(Repository, found[0].repository_id)
    if repository.state == State.DISCONNECTED:
        raise ConflictError(f"{repository.full_name} isn't connected.")
    return repository, sorted(found, key=lambda f: f.id)


async def _save(github: GitHubAccess, repository: Repository, message: str, change: Change) -> None:
    client = await github.app.repository(repository.full_name, WRITE)

    def edit(text: str) -> str:
        return str(dump_state_suppressions(change(parse_state_suppressions(text))))

    await change_state_file(client, STATE_BRANCH, STATE_FILE, edit, message)


def _decide(
    session: AsyncSession, user: User, found: Sequence[Finding], status: FindingStatus, reason: str
) -> None:
    now = datetime.now(UTC)
    for f in found:
        f.status = status
        f.reason = reason
        f.status_since = now
        session.add(
            FindingEvent(finding_id=f.id, at=now, status=status, reason=reason, actor=user.name)
        )


async def dismiss(
    session: AsyncSession, github: GitHubAccess, user: User, ids: Sequence[int], reason: str
) -> list[int]:
    repository, found = await _load(session, ids)
    for f in found:
        if f.item_state == "open":
            how = "Close it" if f.item_kind == "pull_request" else "Close it as not planned"
            what = "pull request" if f.item_kind == "pull_request" else "issue"
            raise ConflictError(
                f"“{f.title}” has an open {what}, #{f.item_number}. {how} on GitHub to dismiss "
                "the finding."
            )
        if f.status in (FindingStatus.FIXED, FindingStatus.EXCLUDED, FindingStatus.DISMISSED):
            raise ConflictError(f"“{f.title}” is already {f.status}.")
    reason = " ".join(reason.split())
    today = datetime.now(UTC).date()
    policy = parse_config(repository.config_text or repository.draft_config).policy
    expires = today + timedelta(days=policy.dismissed_ttl_days)
    chosen = {f.cluster_id for f in found}
    new = [
        # Without the person's name: the repository can be public.
        Suppression(id=cid, reason=reason, expires=expires, created=today)
        for cid in sorted(chosen)
    ]
    await _save(
        github,
        repository,
        f"secubot console: dismiss {len(new)} finding{'s' if len(new) > 1 else ''}",
        lambda known: [s for s in known if s.id not in chosen] + new,
    )
    _decide(session, user, found, FindingStatus.DISMISSED, reason)
    record(
        session,
        user,
        "findings.dismissed",
        repository.full_name,
        findings=[f.id for f in found],
        reason=reason,
    )
    await session.flush()
    return [f.id for f in found]


async def reopen(
    session: AsyncSession, github: GitHubAccess, user: User, ids: Sequence[int]
) -> list[int]:
    repository, found = await _load(session, ids)
    if any(f.status != FindingStatus.DISMISSED for f in found):
        raise ConflictError("Only dismissed findings can be reopened.")
    chosen = {f.cluster_id for f in found}
    saved: set[str | None] = set()

    def remove(known: list[Suppression]) -> list[Suppression]:
        saved.update(s.id for s in known if s.id in chosen)
        if missing := [f.title for f in found if f.cluster_id not in saved]:
            raise ConflictError(
                f"“{missing[0]}” wasn't dismissed here, but by its closed issue or pull request, "
                "or by .secfix.yml. Reopen the issue or change the file."
            )
        return [s for s in known if s.id not in chosen]

    await _save(github, repository, "secubot console: reopen findings", remove)
    _decide(session, user, found, FindingStatus.PENDING, "The next scan examines it again.")
    record(
        session,
        user,
        "findings.reopened",
        repository.full_name,
        findings=[f.id for f in found],
    )
    await session.flush()
    return [f.id for f in found]
