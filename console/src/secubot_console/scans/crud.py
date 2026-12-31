"""When a scan may start, and starting it."""

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.core.config import Settings
from secubot_console.core.exceptions import AppError
from secubot_console.repositories.models import Mode, Origin, Repository, State
from secubot_console.runs.models import Run, RunStatus

logger = logging.getLogger(__name__)


class ScanRefusedError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "scan_refused"


def month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(UTC)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def last_slot(hour: int, now: datetime) -> datetime:
    slot = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    return slot if slot <= now else slot - timedelta(days=1)


def next_scan(repository: Repository, now: datetime | None = None) -> datetime | None:
    if repository.origin != Origin.CENTRAL or repository.state != State.ACTIVE:
        return None
    return last_slot(repository.scan_hour, now or datetime.now(UTC)) + timedelta(days=1)


async def month_cost(session: AsyncSession, repository_id: int | None = None) -> Decimal:
    query = select(func.sum(Run.cost_usd)).where(Run.created_at >= month_start())
    if repository_id is not None:
        query = query.where(Run.repository_id == repository_id)
    return await session.scalar(query) or Decimal(0)


async def limit_reached(
    session: AsyncSession, repository: Repository, settings: Settings
) -> str | None:
    """Why this month's budget allows no more scans of this repository."""
    limit = repository.monthly_limit_usd
    if limit is not None and await month_cost(session, repository.id) >= limit:
        return f"{repository.full_name} has reached its limit of ${limit:,.2f} for this month."
    total = settings.MONTHLY_LIMIT_USD
    if total is not None and await month_cost(session) >= Decimal(str(total)):
        return f"All repositories together have reached the limit of ${total:,.2f} for this month."
    return None


async def request_scan(
    session: AsyncSession,
    repository: Repository,
    settings: Settings,
    trigger: str,
    requested_by: str | None = None,
) -> Run:
    """Adds a waiting run; the worker starts it."""
    if repository.origin != Origin.CENTRAL:
        raise ScanRefusedError(
            f"{repository.full_name} runs scans in its own workflow. Start one on GitHub."
        )
    if repository.state != State.ACTIVE:
        raise ScanRefusedError(f"Scans of {repository.full_name} are paused.")
    if reason := await limit_reached(session, repository, settings):
        raise ScanRefusedError(reason)
    run = Run(
        repository_id=repository.id,
        central=True,
        trigger=trigger,
        requested_by=requested_by,
        dry_run=repository.mode == Mode.DRY_RUN,
        status=RunStatus.WAITING,
        created_at=datetime.now(UTC),
    )
    try:
        async with session.begin_nested():
            session.add(run)
    except IntegrityError as e:
        raise ScanRefusedError(f"A scan of {repository.full_name} is already running.") from e
    logger.info(
        "scan.requested",
        extra={"repository": repository.full_name, "run_id": run.id, "trigger": trigger},
    )
    return run


async def due_repositories(session: AsyncSession, now: datetime) -> Sequence[Repository]:
    """Repositories whose daily scan hasn't happened, also after the console was down."""
    rows = await session.execute(
        select(Run.repository_id, func.max(Run.created_at)).group_by(Run.repository_id)
    )
    last = {repository_id: at for repository_id, at in rows}  # noqa: C416
    found = await session.scalars(
        select(Repository)
        .where(Repository.origin == Origin.CENTRAL, Repository.state == State.ACTIVE)
        .order_by(Repository.id)
    )
    return [
        r
        for r in found
        if max(last.get(r.id, r.connected_at), r.connected_at) < last_slot(r.scan_hour, now)
    ]
