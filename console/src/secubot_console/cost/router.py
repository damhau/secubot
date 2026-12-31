from datetime import UTC, date, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import Date, cast, func, select

from secubot_console.core.config import SettingsDep
from secubot_console.core.db import DbSession
from secubot_console.repositories.crud import month_start
from secubot_console.repositories.models import Repository
from secubot_console.runs.models import Run

router = APIRouter(prefix="/cost", tags=["cost"])


class RepositoryCost(BaseModel):
    repository: str
    weeks: list[float]
    cost_usd: float
    runs: int
    month_cost_usd: float
    monthly_limit_usd: float | None


class CostOut(BaseModel):
    weeks: list[date]
    """The Monday of each week, oldest first; the last week isn't over."""
    repositories: list[RepositoryCost]
    month_cost_usd: float
    monthly_limit_usd: float | None


@router.get("")
async def get_cost(
    session: DbSession,
    settings: SettingsDep,
    weeks: Annotated[int, Query(ge=1, le=53)] = 12,
) -> CostOut:
    today = datetime.now(UTC).date()
    monday = today - timedelta(days=today.weekday())
    mondays = [monday - timedelta(weeks=n) for n in range(weeks - 1, -1, -1)]
    since = datetime(mondays[0].year, mondays[0].month, mondays[0].day, tzinfo=UTC)
    week = cast(func.date_trunc("week", Run.created_at, "UTC"), Date).label("week")
    found: dict[int, dict[date, tuple[float, int]]] = {}
    for repository_id, start, cost, runs in await session.execute(
        select(Run.repository_id, week, func.sum(Run.cost_usd), func.count())
        .where(Run.created_at >= since)
        .group_by(Run.repository_id, week)
    ):
        found.setdefault(repository_id, {})[start] = (float(cost), runs)
    month = {
        repository_id: float(cost)
        for repository_id, cost in await session.execute(
            select(Run.repository_id, func.sum(Run.cost_usd))
            .where(Run.created_at >= month_start())
            .group_by(Run.repository_id)
        )
    }
    # In the order they were connected, so that a repository keeps its colour.
    repositories = await session.scalars(select(Repository).order_by(Repository.id))
    return CostOut(
        weeks=mondays,
        repositories=[
            RepositoryCost(
                repository=r.full_name,
                weeks=[by_week.get(m, (0.0, 0))[0] for m in mondays],
                cost_usd=sum(c for c, _ in by_week.values()),
                runs=sum(n for _, n in by_week.values()),
                month_cost_usd=month.get(r.id, 0.0),
                monthly_limit_usd=float(r.monthly_limit_usd) if r.monthly_limit_usd else None,
            )
            for r in repositories
            if (by_week := found.get(r.id, {})) or r.state != "disconnected"
        ],
        month_cost_usd=sum(month.values()),
        monthly_limit_usd=settings.MONTHLY_LIMIT_USD,
    )
