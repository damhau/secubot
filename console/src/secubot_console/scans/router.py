"""The one address that jobs in the runner repository call; it's outside the signed-in API."""

import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from secubot_console.core.config import SettingsDep
from secubot_console.core.db import DbSession
from secubot_console.core.exceptions import AppError
from secubot_console.github.client import GitHubDep, Permissions
from secubot_console.repositories.models import Mode, Repository, State
from secubot_console.runs.models import Run, RunStatus
from secubot_console.scans.identity import IdentityError, IdentityVerifier

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/runner", include_in_schema=False)

READ: Permissions = {
    "metadata": "read",
    "contents": "read",
    "pull_requests": "read",
    "issues": "read",
}
WRITE: Permissions = {
    "metadata": "read",
    "contents": "write",
    "pull_requests": "write",
    "issues": "write",
}


class RunOverError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "run_over"


class RunNotReadyError(AppError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    code = "run_not_ready"


class AccessRequest(BaseModel):
    purpose: Literal["source", "publish"]


class Access(BaseModel):
    repository: str
    branch: str
    token: str = Field(repr=False)
    dry_run: bool
    run_url: str
    app_slug: str
    config: str | None


def _verifier(request: Request) -> IdentityVerifier:
    found: IdentityVerifier = request.app.state.identities
    return found


@router.post("/runs/{run_id}/access")
async def give_access(
    run_id: int,
    asked: AccessRequest,
    bearer: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
    identities: Annotated[IdentityVerifier, Depends(_verifier)],
    session: DbSession,
    settings: SettingsDep,
    github: GitHubDep,
) -> Access:
    identity = await identities.verify(bearer.credentials)
    run = await session.get(Run, run_id)
    if run is None or run.github_run_id != identity.run_id:
        # The job can be faster than GitHub's answer to the console, so it tries again on 503.
        if run and run.github_run_id is None and run.status == RunStatus.RUNNING:
            raise RunNotReadyError("This run is still being started.")
        logger.warning("runner.run.mismatch", extra={"run_id": run_id})
        raise IdentityError("This workflow run wasn't started for this scan.")
    repository = await session.get_one(Repository, run.repository_id)
    if run.status != RunStatus.RUNNING or repository.state == State.DISCONNECTED:
        raise RunOverError("This scan is over.")
    # Someone may have gone back to a dry run while the scan was running.
    dry_run = run.dry_run is not False or repository.mode == Mode.DRY_RUN
    writes = asked.purpose == "publish" and not dry_run
    token = await github.app.issue_token(repository.full_name, WRITE if writes else READ)
    logger.info(
        "runner.access.given",
        extra={"run_id": run.id, "repository": repository.full_name, "writes": writes},
    )
    return Access(
        repository=repository.full_name,
        branch=repository.default_branch,
        token=token.token,
        dry_run=dry_run,
        run_url=f"{settings.PUBLIC_URL.rstrip('/')}/runs/{run.id}",
        app_slug=await github.app.slug(),
        config=repository.draft_config if repository.config_text is None else None,
    )
