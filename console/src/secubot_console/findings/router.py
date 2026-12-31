import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from secubot_console.core.db import DbSession
from secubot_console.core.security import UserDep
from secubot_console.findings import crud, decisions
from secubot_console.findings.models import FindingStatus
from secubot_console.findings.schemas import Dismissal, FindingDetail, FindingPage, Reopening
from secubot_console.github.client import GitHubDep

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/findings", tags=["findings"])

Severity = Literal["critical", "high", "medium", "low", "info"]


@router.get("")
async def list_findings(
    session: DbSession,
    repository: str | None = None,
    status: Annotated[list[FindingStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    return await crud.list_findings(
        session,
        repository=repository,
        statuses=status or [],
        severities=severity or [],
        text=q,
        limit=limit,
        offset=offset,
    )


@router.post("/dismiss")
async def dismiss_findings(
    asked: Dismissal, user: UserDep, session: DbSession, github: GitHubDep
) -> list[FindingDetail]:
    found = await decisions.dismiss(session, github, user, asked.ids, asked.reason)
    return [await crud.finding_detail(session, i) for i in found]


@router.post("/reopen")
async def reopen_findings(
    asked: Reopening, user: UserDep, session: DbSession, github: GitHubDep
) -> list[FindingDetail]:
    found = await decisions.reopen(session, github, user, asked.ids)
    return [await crud.finding_detail(session, i) for i in found]


@router.get("/{finding_id}")
async def get_finding(finding_id: int, session: DbSession) -> FindingDetail:
    return await crud.finding_detail(session, finding_id)
