import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.core.exceptions import NotFoundError
from secubot_console.findings.models import Finding, FindingStatus
from secubot_console.findings.schemas import StatusCounts
from secubot_console.repositories.config import describe_config, parse_config
from secubot_console.repositories.models import Repository, State
from secubot_console.repositories.schemas import RepositoryDetail, RepositoryOut
from secubot_console.runs.models import Run
from secubot_console.runs.schemas import RunOut

logger = logging.getLogger(__name__)

HIGH = 3


def month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(UTC)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


async def get_repository(session: AsyncSession, full_name: str) -> Repository:
    found = await session.scalar(
        select(Repository).where(func.lower(Repository.full_name) == full_name.lower())
    )
    if found is None:
        raise NotFoundError(f"{full_name} isn't connected.")
    return found


async def _counts(
    session: AsyncSession, ids: Sequence[int]
) -> tuple[dict[int, StatusCounts], dict[int, StatusCounts], dict[int, int]]:
    every = {i: StatusCounts() for i in ids}
    important = {i: StatusCounts() for i in ids}
    pulls = dict.fromkeys(ids, 0)
    rows = await session.execute(
        select(
            Finding.repository_id,
            Finding.status,
            func.count(),
            func.count().filter(Finding.severity_rank >= HIGH),
            func.count().filter(
                Finding.item_kind == "pull_request",
                Finding.item_state == "open",
                Finding.status != FindingStatus.FIXED,
            ),
        )
        .where(Finding.repository_id.in_(ids))
        .group_by(Finding.repository_id, Finding.status)
    )
    for repository_id, status, total, high, open_pulls in rows:
        setattr(every[repository_id], status, total)
        setattr(important[repository_id], status, high)
        pulls[repository_id] += open_pulls
    return every, important, pulls


async def _describe(
    session: AsyncSession, repositories: Sequence[Repository]
) -> list[dict[str, Any]]:
    ids = [r.id for r in repositories]
    every, important, pulls = await _counts(session, ids)
    last = {
        r.repository_id: r
        for r in await session.scalars(
            select(Run)
            .where(Run.repository_id.in_(ids))
            .order_by(Run.repository_id, Run.created_at.desc())
            .ext(distinct_on(Run.repository_id))
        )
    }
    costs = {
        row[0]: row[1:]
        for row in await session.execute(
            select(
                Run.repository_id,
                func.count(),
                func.sum(Run.cost_usd),
                func.sum(Run.cost_usd).filter(Run.created_at >= month_start()),
            )
            .where(Run.repository_id.in_(ids))
            .group_by(Run.repository_id)
        )
    }
    described = []
    for r in repositories:
        config = parse_config(r.config_text or r.draft_config)
        runs, cost, month = costs.get(r.id, (0, None, None))
        described.append(
            {
                "full_name": r.full_name,
                "url": f"https://github.com/{r.full_name}",
                "private": r.private,
                "origin": r.origin,
                "mode": r.mode,
                "state": r.state,
                "connected_at": r.connected_at,
                "scan_hour": r.scan_hour,
                "findings": every[r.id],
                "important": important[r.id],
                "last_run": RunOut.model_validate(last[r.id]) if r.id in last else None,
                "runs": runs,
                "cost_usd": cost or Decimal(0),
                "month_cost_usd": month or Decimal(0),
                "monthly_limit_usd": r.monthly_limit_usd,
                "pulls_open": pulls[r.id],
                "config_found": r.config_text is not None,
                "config_error": r.config_error,
                "config_pull_url": r.config_pull_url,
                "sync_error": r.sync_error,
                "synced_at": r.synced_at,
                "min_severity": config.policy.min_severity.value,
                "max_prs": config.policy.max_prs,
            }
        )
    return described


async def list_repositories(session: AsyncSession) -> list[RepositoryOut]:
    rows = (
        await session.scalars(
            select(Repository)
            .where(Repository.state != State.DISCONNECTED)
            .order_by(func.lower(Repository.full_name))
        )
    ).all()
    return [RepositoryOut(**d) for d in await _describe(session, rows)]


async def repository_detail(session: AsyncSession, repository: Repository) -> RepositoryDetail:
    (described,) = await _describe(session, [repository])
    draft = repository.config_text is None and repository.draft_config is not None
    text = repository.config_text if repository.config_text is not None else repository.draft_config
    return RepositoryDetail(
        **described,
        default_branch=repository.default_branch,
        config=describe_config(text, draft=draft),
    )


async def list_runs(
    session: AsyncSession, repository: Repository, limit: int, offset: int
) -> tuple[Sequence[Run], int]:
    where = Run.repository_id == repository.id
    total = await session.scalar(select(func.count()).select_from(Run).where(where))
    runs = await session.scalars(
        select(Run)
        .where(where)
        .order_by(Run.created_at.desc(), Run.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return runs.all(), total or 0
