"""Keeps a repository's configuration, runs and findings up to date with GitHub."""

import logging
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import yaml
from pydantic import ValidationError
from secubot.config import DEFAULT_CONFIG_PATH, SecfixConfig
from secubot.models import BRANCH_PREFIX
from secubot.state import CLUSTER_ID_RE, ISSUE_TITLE_RE
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.core.db import Sessions
from secubot_console.core.exceptions import AppError
from secubot_console.findings.models import Finding
from secubot_console.findings.status import Item, ItemState
from secubot_console.github.client import GitHubAccess, RepoClient
from secubot_console.github.schemas import RepositoryInfo, WorkflowRun
from secubot_console.repositories.models import Mode, Origin, Repository, State
from secubot_console.runs.artifacts import MAX_ZIP, BadArtifactError, Results, artifact_part, parse
from secubot_console.runs.importer import attach_item, save_results
from secubot_console.runs.models import Run, RunStatus

logger = logging.getLogger(__name__)

# GitHub keeps run reports this long.
HISTORY = timedelta(days=90)
# Runs are listed again this far back, to notice one that was started again.
OVERLAP = timedelta(days=2)
EVERY = timedelta(minutes=10)

Items = dict[str, Item]


def config_error(text: str) -> str | None:
    """What is wrong with a .secfix.yml, in one line for each problem."""
    try:
        data = yaml.safe_load(text) or {}
        if not isinstance(data, dict):
            return "The file must contain settings, not a list or plain text."
        SecfixConfig.model_validate(data)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" on line {mark.line + 1}" if mark else ""
        return f"This isn't valid YAML{where}."
    except ValidationError as e:
        lines = (f"{'.'.join(map(str, p['loc']))}: {p['msg']}" for p in e.errors()[:10])
        return "\n".join(lines)
    return None


def caller_mode(text: str) -> Mode:
    """Whether a repository's own secfix workflow passes `dry-run: true`."""
    try:
        jobs: Any = (yaml.safe_load(text) or {}).get("jobs", {}).values()
        inputs = [job.get("with") or {} for job in jobs if isinstance(job, dict)]
    except (yaml.YAMLError, AttributeError):
        return Mode.LIVE
    return Mode.DRY_RUN if any(i.get("dry-run") is True for i in inputs) else Mode.LIVE


async def read_items(client: RepoClient, since: datetime | None) -> Items:
    """The pull requests and issues that secubot opened, by cluster id; a pull request wins.

    Anyone can open an issue with such a title on a public repository, so only a bot's count.
    """
    items: Items = {}
    async for issue in client.issues(since):
        match = ISSUE_TITLE_RE.search(issue.title)
        if match and issue.user and issue.user.type == "Bot":
            state: ItemState = "open" if issue.state == "open" else "closed"
            newest = items.get(match[1])
            if newest is None or newest.number < issue.number:
                items[match[1]] = Item("issue", issue.number, issue.html_url, state)
    async for pull in client.pulls(since):
        cid = pull.head.ref.removeprefix(BRANCH_PREFIX)
        if (
            pull.head.ref.startswith(BRANCH_PREFIX)
            and CLUSTER_ID_RE.fullmatch(cid)
            and pull.head.repo
            and pull.head.repo.full_name.lower() == client.full_name.lower()
        ):
            ended: ItemState = "merged" if pull.merged_at else "closed"
            known = items.get(cid)
            if known is None or known.kind == "issue" or known.number < pull.number:
                items[cid] = Item(
                    "pull_request",
                    pull.number,
                    pull.html_url,
                    "open" if pull.state == "open" else ended,
                )
    return items


def run_status(run: WorkflowRun) -> tuple[RunStatus, str | None]:
    if not run.finished:
        running = run.status == "in_progress"
        return (RunStatus.RUNNING if running else RunStatus.WAITING), None
    if run.conclusion == "success":
        return RunStatus.SUCCEEDED, None
    return RunStatus.FAILED, f"GitHub reports: {(run.conclusion or 'unknown').replace('_', ' ')}."


async def read_results(client: RepoClient, github_run_id: int) -> dict[str, Results]:
    """The results of a finished run, by instance."""
    parts: dict[str, dict[str, bytes]] = defaultdict(dict)
    for artifact in await client.artifacts(github_run_id):
        if known := artifact_part(artifact.name):
            instance, part = known
            if artifact.size_in_bytes > MAX_ZIP:
                raise BadArtifactError(f"{artifact.name} is too large")
            parts[instance][part] = await client.download(artifact, MAX_ZIP)
    return {instance: parse(found) for instance, found in parts.items()}


class RepositorySync:
    def __init__(self, sessions: Sessions, github: GitHubAccess) -> None:
        self._sessions = sessions
        self._github = github

    async def sync_due(self) -> None:
        if not self._github.configured:
            return
        async with self._sessions() as session:
            due = (
                await session.scalars(
                    select(Repository.id)
                    .where(
                        Repository.state != State.DISCONNECTED,
                        or_(
                            Repository.synced_at.is_(None),
                            Repository.synced_at < datetime.now(UTC) - EVERY,
                        ),
                    )
                    .order_by(Repository.synced_at.nulls_first())
                )
            ).all()
        for repository_id in due:
            await self.sync(repository_id)

    async def sync(self, repository_id: int) -> None:
        async with self._sessions() as session:
            repository = await session.get_one(Repository, repository_id)
        started = datetime.now(UTC)
        error = None
        try:
            client = await self._github.app.repository(repository.full_name)
            await self._describe(repository, client)
            items = await self._items(repository, client)
            if repository.origin == Origin.OWN:
                await self._own_runs(repository, client, items)
        except AppError as e:
            error = e.message
        async with self._sessions() as session, session.begin():
            repository = await session.get_one(Repository, repository_id)
            repository.sync_error = error
            if error is None:
                repository.synced_at = started
        logger.info(
            "repository.synced",
            extra={"repository": repository.full_name, "ok": error is None},
        )

    async def _describe(self, repository: Repository, client: RepoClient) -> None:
        info: RepositoryInfo = await client.info()
        config = await client.file(DEFAULT_CONFIG_PATH, info.default_branch)
        caller = None
        if repository.origin == Origin.OWN:
            caller = await client.file(
                f".github/workflows/{repository.workflow}", info.default_branch
            )
        async with self._sessions() as session, session.begin():
            row = await session.get_one(Repository, repository.id)
            row.full_name = info.full_name
            row.private = info.private
            row.default_branch = info.default_branch
            row.config_text = config.text if config else None
            row.config_error = config_error(config.text) if config else None
            if config:
                row.draft_config = None
            if caller:
                row.mode = caller_mode(caller.text)

    async def _items(self, repository: Repository, client: RepoClient) -> Items:
        # GitHub's times are in whole seconds, and its clock isn't ours.
        since = repository.synced_at - timedelta(minutes=5) if repository.synced_at else None
        fresh = await read_items(client, since)
        async with self._sessions() as session, session.begin():
            known: Items = {}
            for finding in await session.scalars(
                select(Finding).where(Finding.repository_id == repository.id)
            ):
                if item := fresh.get(finding.cluster_id):
                    attach_item(finding, item)
                elif finding.item_number and finding.item_url:
                    known[finding.cluster_id] = Item(
                        finding.item_kind,  # type: ignore[arg-type]
                        finding.item_number,
                        finding.item_url,
                        finding.item_state,  # type: ignore[arg-type]
                    )
        return known | fresh

    async def _own_runs(self, repository: Repository, client: RepoClient, items: Items) -> None:
        since = datetime.now(UTC) - HISTORY
        if repository.synced_at:
            since = max(since, repository.synced_at - OVERLAP)
        found = [r async for r in client.workflow_runs(repository.workflow, since=since)]
        for run in sorted(found, key=lambda r: r.created_at):
            await self._own_run(repository, client, run, items)

    async def _own_run(
        self, repository: Repository, client: RepoClient, found: WorkflowRun, items: Items
    ) -> None:
        status, error = run_status(found)
        async with self._sessions() as session:
            done = (
                await session.scalars(
                    select(Run.status).where(
                        Run.repository_id == repository.id,
                        Run.github_run_id == found.id,
                        Run.imported_at.is_not(None),
                    )
                )
            ).all()
        if done and (status == RunStatus.FAILED or RunStatus.FAILED not in done):
            return
        results: dict[str, Results] = {}
        if found.finished:
            try:
                results = await read_results(client, found.id)
            except BadArtifactError as e:
                logger.warning("run.results.refused", extra={"github_run_id": found.id})
                error = f"Its results can't be used: {e}."
        async with self._sessions() as session, session.begin():
            for instance, result in (results or {"": Results()}).items():
                run = await _run_row(session, repository, found, instance)
                run.status = status
                run.error = error
                run.started_at = found.run_started_at or found.created_at
                run.finished_at = found.updated_at if found.finished else None
                if found.finished:
                    await save_results(session, run, result, items)


async def _run_row(
    session: AsyncSession, repository: Repository, found: WorkflowRun, instance: str
) -> Run:
    """The saved run, ready to be filled again when it was started again after a failure."""
    rows = {
        r.instance: r
        for r in await session.scalars(
            select(Run).where(Run.repository_id == repository.id, Run.github_run_id == found.id)
        )
    }
    run = rows.get(instance)
    if run is None and (placeholder := rows.get("")) and not placeholder.has_findings:
        run = placeholder
        run.instance = instance
    if run is None:
        manual = found.event == "workflow_dispatch"
        run = Run(
            repository_id=repository.id,
            instance=instance,
            github_run_id=found.id,
            trigger="manual" if manual else "schedule",
            created_at=found.created_at,
            url=found.html_url,
        )
        session.add(run)
    run.imported_at = None
    return run
