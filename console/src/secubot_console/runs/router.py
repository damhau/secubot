import logging

from fastapi import APIRouter
from sqlalchemy import func, select

from secubot_console.core.db import DbSession
from secubot_console.core.exceptions import NotFoundError
from secubot_console.findings.models import Finding, FindingEvent, FindingStatus
from secubot_console.repositories.models import Repository
from secubot_console.runs.models import Run
from secubot_console.runs.schemas import RunChange, RunDetail, RunOut

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/runs", tags=["runs"])

MAX_CHANGES = 200


@router.get("/{run_id}")
async def get_run(run_id: int, session: DbSession) -> RunDetail:
    run = await session.get(Run, run_id)
    if run is None:
        raise NotFoundError("This run doesn't exist.")
    repository = await session.get_one(Repository, run.repository_id)
    of_run = FindingEvent.run_id == run.id
    rows = await session.execute(
        select(FindingEvent, Finding)
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .where(of_run, FindingEvent.status != FindingStatus.EXCLUDED)
        .order_by(Finding.severity_rank.desc(), Finding.title, Finding.id)
        .limit(MAX_CHANGES)
    )
    excluded = await session.scalar(
        select(func.count())
        .select_from(FindingEvent)
        .where(of_run, FindingEvent.status == FindingStatus.EXCLUDED)
    )
    return RunDetail(
        **RunOut.model_validate(run).model_dump(),
        repository=repository.full_name,
        changes=[
            RunChange(
                finding_id=f.id,
                title=f.title,
                path=f.path,
                severity=f.severity,
                status=e.status,
                reason=e.reason,
                item_kind=f.item_kind,
                item_number=f.item_number,
                item_url=f.item_url,
            )
            for e, f in rows
        ],
        excluded=excluded or 0,
    )
