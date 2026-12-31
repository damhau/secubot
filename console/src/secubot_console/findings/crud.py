from collections.abc import Sequence
from typing import Any

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.core.exceptions import NotFoundError
from secubot_console.findings.models import Finding, FindingEvent, FindingStatus
from secubot_console.findings.schemas import (
    Evidence,
    FindingDetail,
    FindingEventOut,
    FindingGroup,
    FindingPage,
    FindingPlace,
    Judgement,
    StatusCounts,
)
from secubot_console.repositories.models import Repository, State
from secubot_console.runs.models import Run

ROW_MEMBERS = 50


def _filters(
    repository: str | None, severities: Sequence[str], text: str | None
) -> list[ColumnElement[bool]]:
    where: list[ColumnElement[bool]] = [Repository.state != State.DISCONNECTED]
    if repository:
        where.append(func.lower(Repository.full_name) == repository.lower())
    if severities:
        where.append(Finding.severity.in_(severities))
    if text:
        needle = text.lower()
        where.append(
            or_(
                func.lower(Finding.title).contains(needle, autoescape=True),
                func.lower(Finding.path).contains(needle, autoescape=True),
                func.lower(func.array_to_string(Finding.rules, " ")).contains(
                    needle, autoescape=True
                ),
            )
        )
    return where


async def list_findings(
    session: AsyncSession,
    *,
    repository: str | None,
    statuses: Sequence[FindingStatus],
    severities: Sequence[str],
    text: str | None,
    limit: int,
    offset: int,
) -> FindingPage:
    where = _filters(repository, severities, text)
    counts = StatusCounts()
    for status, count in await session.execute(
        select(Finding.status, func.count())
        .join(Repository, Repository.id == Finding.repository_id)
        .where(*where)
        .group_by(Finding.status)
    ):
        setattr(counts, status, count)
    if statuses:
        where.append(Finding.status.in_(statuses))
    keys = (
        Repository.full_name,
        Finding.title,
        Finding.kind,
        Finding.severity,
        Finding.severity_rank,
        Finding.status,
    )
    by_place = (Finding.path, Finding.id)
    groups = (
        select(
            *keys,
            func.count().label("size"),
            func.array_agg(aggregate_order_by(Finding.id, *by_place)).label("ids"),
            func.array_agg(aggregate_order_by(Finding.path, *by_place)).label("paths"),
            func.max(Finding.status_since).label("since"),
        )
        .join(Repository, Repository.id == Finding.repository_id)
        .where(*where)
        .group_by(*keys)
        .subquery()
    )
    total = await session.scalar(select(func.count()).select_from(groups))
    rows = (
        await session.execute(
            select(groups)
            .order_by(
                groups.c.severity_rank.desc(),
                groups.c.size.desc(),
                groups.c.title,
                groups.c.full_name,
                groups.c.status,
            )
            .limit(limit)
            .offset(offset)
        )
    ).all()
    firsts = {
        f.id: f
        for f in await session.scalars(
            select(Finding).where(Finding.id.in_([r.ids[0] for r in rows]))
        )
    }
    return FindingPage(
        groups=total or 0,
        counts=counts,
        items=[
            FindingGroup(
                repository=r.full_name,
                title=r.title,
                kind=r.kind,
                severity=r.severity,
                status=r.status,
                count=r.size,
                members=[
                    FindingPlace(id=i, path=path)
                    for i, path in zip(r.ids[:ROW_MEMBERS], r.paths[:ROW_MEMBERS], strict=True)
                ],
                reason=firsts[r.ids[0]].reason,
                item_kind=firsts[r.ids[0]].item_kind if r.size == 1 else None,
                item_number=firsts[r.ids[0]].item_number if r.size == 1 else None,
                item_url=firsts[r.ids[0]].item_url if r.size == 1 else None,
                since=r.since,
            )
            for r in rows
        ],
    )


async def get_finding(session: AsyncSession, finding_id: int) -> tuple[Finding, Repository]:
    row = (
        await session.execute(
            select(Finding, Repository)
            .join(Repository, Repository.id == Finding.repository_id)
            .where(Finding.id == finding_id)
        )
    ).one_or_none()
    if row is None:
        raise NotFoundError("This finding doesn't exist.")
    return row[0], row[1]


def judgement(saved: dict[str, Any] | None) -> Judgement | None:
    """Tolerant, because it was saved by whatever version of secubot ran then."""
    first = (saved or {}).get("analysis")
    if not isinstance(first, dict):
        return None
    second = (saved or {}).get("challenge")
    second = second if isinstance(second, dict) else {}
    evidence = [
        Evidence(path=e["path"], line=e.get("line"), note=str(e.get("note", "")))
        for e in first.get("evidence") or []
        if isinstance(e, dict) and isinstance(e.get("path"), str)
    ]
    return Judgement(
        reasoning=str(first.get("reasoning", "")),
        evidence=evidence,
        fix_strategy=str(first.get("fix_strategy", "")),
        confidence=str(first.get("confidence", "")),
        challenge=second.get("arguments"),
        challenge_holds=bool(second.get("challenge_holds")),
    )


async def finding_detail(session: AsyncSession, finding_id: int) -> FindingDetail:
    finding, repository = await get_finding(session, finding_id)
    events = await session.execute(
        select(FindingEvent, Run.url)
        .outerjoin(Run, Run.id == FindingEvent.run_id)
        .where(FindingEvent.finding_id == finding.id)
        .order_by(FindingEvent.at.desc(), FindingEvent.id.desc())
    )
    own = {
        name: getattr(finding, name)
        for name in FindingDetail.model_fields
        if hasattr(finding, name)
    }
    return FindingDetail(
        **own,
        repository=repository.full_name,
        default_branch=repository.default_branch,
        judgement=judgement(finding.analysis),
        events=[
            FindingEventOut(
                at=e.at,
                status=e.status,
                reason=e.reason,
                actor=e.actor,
                run_id=e.run_id,
                run_url=url,
            )
            for e, url in events
        ],
    )
