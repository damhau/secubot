import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from secubot_console.core.db import DbSession
from secubot_console.findings import crud
from secubot_console.findings.models import FindingStatus
from secubot_console.findings.schemas import FindingDetail, FindingPage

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


@router.get("/{finding_id}")
async def get_finding(finding_id: int, session: DbSession) -> FindingDetail:
    return await crud.finding_detail(session, finding_id)
