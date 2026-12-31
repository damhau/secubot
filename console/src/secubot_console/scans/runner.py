"""Starts waiting scans in the runner repository and follows them to their end."""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from secubot_console.core.config import Settings
from secubot_console.core.db import Sessions
from secubot_console.core.exceptions import AppError
from secubot_console.github.client import GitHubAccess, GitHubBusyError, RepoClient
from secubot_console.github.schemas import WorkflowRun
from secubot_console.repositories.models import Repository
from secubot_console.repositories.sync import read_items, read_results, run_status
from secubot_console.runs.artifacts import BadArtifactError, Results
from secubot_console.runs.importer import save_results
from secubot_console.runs.models import Run, RunStatus
from secubot_console.scans.crud import ScanRefusedError, due_repositories, request_scan

logger = logging.getLogger(__name__)

# GitHub stops a job after 6 hours; the jobs of a run add up to at most this.
LONGEST = timedelta(hours=14)


class ScanRunner:
    def __init__(self, sessions: Sessions, github: GitHubAccess, settings: Settings) -> None:
        self._sessions = sessions
        self._github = github
        self._settings = settings

    async def schedule(self) -> None:
        async with self._sessions() as session, session.begin():
            for repository in await due_repositories(session, datetime.now(UTC)):
                try:
                    await request_scan(session, repository, self._settings, "schedule")
                except ScanRefusedError as e:
                    logger.info(
                        "scan.skipped",
                        extra={"repository": repository.full_name, "reason": e.message},
                    )

    async def start_waiting(self) -> None:
        async with self._sessions() as session:
            running = await session.scalar(
                select(func.count())
                .select_from(Run)
                .where(Run.central, Run.status == RunStatus.RUNNING)
            )
            free = self._settings.MAX_RUNNING_SCANS - (running or 0)
            waiting = (
                await session.execute(
                    select(Run.id, Repository.full_name)
                    .join(Repository, Repository.id == Run.repository_id)
                    .where(Run.central, Run.status == RunStatus.WAITING)
                    .order_by(Run.created_at)
                    .limit(max(free, 0))
                )
            ).all()
        for run_id, full_name in waiting:
            await self._start(run_id, full_name)

    async def _start(self, run_id: int, full_name: str) -> None:
        s = self._settings
        try:
            runner = await self._github.runner()
            inputs = {"run": str(run_id), "repository": full_name}
            # Saved as running first: a run whose number got lost must not be started twice.
            await self._update(run_id, status=RunStatus.RUNNING, started_at=datetime.now(UTC))
            github_run_id, url = await runner.dispatch(s.RUNNER_WORKFLOW, s.RUNNER_BRANCH, inputs)
        except GitHubBusyError:
            await self._update(run_id, status=RunStatus.WAITING, started_at=None)
            return
        except AppError as e:
            await self._fail(run_id, e.message)
            return
        await self._update(run_id, github_run_id=github_run_id, url=url)
        logger.info("scan.started", extra={"run_id": run_id, "github_run_id": github_run_id})

    async def _update(self, run_id: int, **values: object) -> None:
        async with self._sessions() as session, session.begin():
            run = await session.get_one(Run, run_id)
            for name, value in values.items():
                setattr(run, name, value)

    async def _fail(self, run_id: int, error: str) -> None:
        now = datetime.now(UTC)
        await self._update(
            run_id, status=RunStatus.FAILED, error=error, finished_at=now, imported_at=now
        )
        logger.warning("scan.failed", extra={"run_id": run_id, "error": error})

    async def follow(self) -> None:
        async with self._sessions() as session:
            running = (
                await session.scalars(
                    select(Run)
                    .where(Run.central, Run.status == RunStatus.RUNNING)
                    .order_by(Run.created_at)
                )
            ).all()
        if not running:
            return
        runner = await self._github.runner()
        for run in running:
            try:
                await self._follow(runner, run)
            except AppError as e:
                logger.warning("scan.follow.failed", extra={"run_id": run.id, "error": e.message})

    async def _follow(self, runner: RepoClient, run: Run) -> None:
        age = datetime.now(UTC) - (run.started_at or run.created_at)
        if run.github_run_id is None:
            if age > timedelta(minutes=5):
                await self._fail(run.id, "GitHub didn't confirm that the scan started.")
            return
        found = await runner.run(run.github_run_id)
        if found is None or (not found.finished and age > LONGEST):
            await self._fail(
                run.id, "The run is gone from GitHub." if found is None else "It never finished."
            )
        elif found.finished:
            await self._finish(runner, run, found)

    async def _finish(self, runner: RepoClient, run: Run, found: WorkflowRun) -> None:
        status, error = run_status(found)
        if status == RunStatus.FAILED and (jobs := await runner.failed_jobs(found.id)):
            error = f"This part failed: {', '.join(jobs)}."
        results = Results()
        try:
            results = (await read_results(runner, found.id)).get("", results)
        except BadArtifactError as e:
            logger.warning("run.results.refused", extra={"run_id": run.id})
            status, error = RunStatus.FAILED, f"Its results can't be used: {e}."
        async with self._sessions() as session:
            repository = await session.get_one(Repository, run.repository_id)
        # Read now, because this run may have opened some of them.
        items = await read_items(await self._github.app.repository(repository.full_name), None)
        async with self._sessions() as session, session.begin():
            row = await session.get_one(Run, run.id)
            row.status = status
            row.error = error
            row.finished_at = found.updated_at
            await save_results(session, row, results, items)
        logger.info("scan.finished", extra={"run_id": run.id, "status": status})
