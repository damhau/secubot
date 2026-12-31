import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from secubot_console.core.db import DbSession
from secubot_console.repositories import crud
from secubot_console.repositories.models import Repository
from secubot_console.repositories.schemas import RepositoryDetail, RepositoryOut
from secubot_console.runs.schemas import RunOut, RunPage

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


@router.get("/{owner}/{name}/runs")
async def list_runs(
    repository: RepositoryDep,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RunPage:
    runs, total = await crud.list_runs(session, repository, limit, offset)
    return RunPage(items=[RunOut.model_validate(r) for r in runs], total=total)
