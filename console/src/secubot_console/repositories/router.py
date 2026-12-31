import logging
from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from sqlalchemy import delete

from secubot_console.audit.crud import record
from secubot_console.core.config import SettingsDep
from secubot_console.core.db import DbSession
from secubot_console.core.security import UserDep
from secubot_console.github.client import GitHubDep
from secubot_console.repositories import changes, crud
from secubot_console.repositories.models import Repository, State
from secubot_console.repositories.schemas import (
    ConfigChange,
    ConfigPreview,
    ModeChange,
    RepositoryChange,
    RepositoryDetail,
    RepositoryOut,
)
from secubot_console.runs.models import Run, RunStatus
from secubot_console.runs.schemas import RunOut, RunPage
from secubot_console.scans.crud import request_scan
from secubot_console.worker.loop import WorkerDep

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/repositories", tags=["repositories"])


async def find_repository(owner: str, name: str, session: DbSession) -> Repository:
    return await crud.get_repository(session, f"{owner}/{name}")


RepositoryDep = Annotated[Repository, Depends(find_repository)]


@router.get("")
async def list_repositories(session: DbSession) -> list[RepositoryOut]:
    return await crud.list_repositories(session)


@router.get("/{owner}/{name}")
async def get_repository(repository: RepositoryDep, session: DbSession) -> RepositoryDetail:
    return await crud.repository_detail(session, repository)


@router.patch("/{owner}/{name}")
async def change_repository(
    asked: RepositoryChange, repository: RepositoryDep, user: UserDep, session: DbSession
) -> RepositoryDetail:
    given = asked.model_dump(exclude_unset=True)
    if asked.scan_hour is not None:
        repository.scan_hour = asked.scan_hour
    if asked.state is not None:
        repository.state = State(asked.state)
    if "monthly_limit_usd" in given:
        limit = asked.monthly_limit_usd
        repository.monthly_limit_usd = None if limit is None else Decimal(str(limit))
    record(session, user, "repository.changed", repository.full_name, **given)
    await session.flush()
    return await crud.repository_detail(session, repository)


@router.delete("/{owner}/{name}", status_code=status.HTTP_204_NO_CONTENT)
async def disconnect_repository(
    repository: RepositoryDep, user: UserDep, session: DbSession
) -> None:
    """Its history stays, and comes back when it's connected again."""
    repository.state = State.DISCONNECTED
    await session.execute(
        delete(Run).where(
            Run.repository_id == repository.id, Run.central, Run.status == RunStatus.WAITING
        )
    )
    record(session, user, "repository.disconnected", repository.full_name)


@router.put("/{owner}/{name}/mode")
async def change_mode(
    asked: ModeChange,
    repository: RepositoryDep,
    user: UserDep,
    session: DbSession,
    github: GitHubDep,
) -> RepositoryDetail:
    await changes.change_mode(session, github, user, repository, asked.mode)
    await session.flush()
    return await crud.repository_detail(session, repository)


@router.post("/{owner}/{name}/config/preview")
async def preview_config(
    asked: ConfigChange, repository: RepositoryDep, github: GitHubDep
) -> ConfigPreview:
    return await changes.preview_config(github, repository, asked)


@router.post("/{owner}/{name}/config")
async def save_config(
    asked: ConfigChange,
    repository: RepositoryDep,
    user: UserDep,
    session: DbSession,
    github: GitHubDep,
) -> RepositoryDetail:
    await changes.save_config(session, github, user, repository, asked)
    await session.flush()
    return await crud.repository_detail(session, repository)


@router.post("/{owner}/{name}/scans", status_code=status.HTTP_201_CREATED)
async def start_scan(
    repository: RepositoryDep,
    user: UserDep,
    session: DbSession,
    settings: SettingsDep,
    worker: WorkerDep,
    after: BackgroundTasks,
) -> RunOut:
    run = await request_scan(session, repository, settings, "manual", user.name)
    record(session, user, "scan.requested", repository.full_name, run=run.id)
    await session.flush()
    await session.refresh(run)
    after.add_task(worker.wake)
    return RunOut.model_validate(run)


@router.get("/{owner}/{name}/runs")
async def list_runs(
    repository: RepositoryDep,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RunPage:
    runs, total = await crud.list_runs(session, repository, limit, offset)
    return RunPage(items=[RunOut.model_validate(r) for r in runs], total=total)
