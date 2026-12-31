import logging
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import PurePosixPath

from anyio import to_thread
from fastapi import APIRouter, BackgroundTasks, Depends, status
from secubot.config import DEFAULT_CONFIG_PATH
from secubot.fleet import slot_of
from secubot.onboard.analyse import RepoFacts
from secubot.onboard.render import (
    DEFAULT_MAX_PRS,
    default_commands,
    make_commands,
    render_dependabot,
    render_secfix,
)
from sqlalchemy import func, select

from secubot_console.audit.crud import record
from secubot_console.connect.schemas import (
    Candidate,
    Candidates,
    Commands,
    ConnectRequest,
    SetupProposal,
)
from secubot_console.connect.source import MAX_ARCHIVE, examine
from secubot_console.core.config import SettingsDep
from secubot_console.core.db import DbSession
from secubot_console.core.exceptions import ConflictError
from secubot_console.core.security import UserDep, require_admin
from secubot_console.github.client import GitHubDep, RepoClient
from secubot_console.repositories.config import config_error
from secubot_console.repositories.crud import repository_detail
from secubot_console.repositories.models import Mode, Origin, Repository, State
from secubot_console.repositories.schemas import RepositoryDetail
from secubot_console.scans.crud import request_scan
from secubot_console.worker.loop import WorkerDep

logger = logging.getLogger(__name__)
router = APIRouter(tags=["connect"], dependencies=[Depends(require_admin)])


async def _facts(client: RepoClient, branch: str) -> RepoFacts:
    archive = await client.tarball(branch, MAX_ARCHIVE)
    return await to_thread.run_sync(examine, archive)


@router.get("/connect")
async def list_candidates(
    session: DbSession, github: GitHubDep, settings: SettingsDep
) -> Candidates:
    app = github.app
    installations = await app.installations(refresh=True)
    connected = {
        name.lower()
        for name in await session.scalars(
            select(Repository.full_name).where(Repository.state != State.DISCONNECTED)
        )
    }
    runner = settings.RUNNER_REPOSITORY.lower()
    found = [
        r
        for i in installations
        for r in await app.repositories(i)
        if not r.archived and r.full_name.lower() != runner
    ]
    return Candidates(
        repositories=[
            Candidate(
                full_name=r.full_name,
                private=r.private,
                language=r.language,
                connected=r.full_name.lower() in connected,
            )
            for r in sorted(found, key=lambda r: r.full_name.lower())
        ],
        owners=[i.account.login for i in installations],
        install_url=f"https://github.com/apps/{await app.slug()}/installations/new",
    )


@router.get("/connect/{owner}/{name}")
async def propose_setup(owner: str, name: str, github: GitHubDep) -> SetupProposal:
    client = await github.app.repository(f"{owner}/{name}")
    info = await client.info()
    facts = await _facts(client, info.default_branch)
    commands = default_commands(facts)
    config = await client.file(DEFAULT_CONFIG_PATH, info.default_branch)
    return SetupProposal(
        full_name=info.full_name,
        private=info.private,
        projects=[p.label for p in facts.projects],
        has_dockerfile=bool(facts.docker_dirs),
        commands=Commands(setup=commands.setup, build=commands.build, test=commands.test),
        has_config=config is not None,
        config_error=config_error(config.text) if config else None,
        dependency_updates=facts.dependabot_config or facts.renovate_config,
        workflow=facts.caller,
        max_prs=DEFAULT_MAX_PRS,
    )


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
async def connect_repository(
    asked: ConnectRequest,
    user: UserDep,
    session: DbSession,
    settings: SettingsDep,
    github: GitHubDep,
    worker: WorkerDep,
    after: BackgroundTasks,
) -> RepositoryDetail:
    client = await github.app.repository(asked.full_name)
    info = await client.info()
    repository = await session.scalar(
        select(Repository).where(
            (Repository.github_id == info.id)
            | (func.lower(Repository.full_name) == info.full_name.lower())
        )
    )
    if repository and repository.state != State.DISCONNECTED:
        raise ConflictError(f"{info.full_name} is already connected.")
    facts = await _facts(client, info.default_branch)
    if asked.origin == Origin.OWN and facts.caller is None:
        raise ConflictError(f"{info.full_name} has no workflow that runs secubot.")
    if asked.origin == Origin.CENTRAL and facts.caller is not None:
        raise ConflictError(
            f"{info.full_name} already runs secubot in {facts.caller}. Remove that file first, "
            "or it would be scanned twice."
        )
    if repository is None:
        repository = Repository(full_name=info.full_name, github_id=info.id)
        session.add(repository)
    repository.full_name = info.full_name
    repository.github_id = info.id
    repository.private = info.private
    repository.language = info.language
    repository.default_branch = info.default_branch
    repository.origin = asked.origin
    repository.mode = Mode.DRY_RUN
    repository.state = State.ACTIVE
    repository.connected_at = datetime.now(UTC)
    repository.connected_by = user.name
    repository.scan_hour = slot_of(info.full_name, 24)
    repository.monthly_limit_usd = (
        Decimal(str(asked.monthly_limit_usd)) if asked.monthly_limit_usd else None
    )
    repository.synced_at = None
    repository.draft_config = repository.draft_dependabot = None
    if asked.origin == Origin.OWN:
        repository.workflow = PurePosixPath(facts.caller or "").name
    elif not facts.secfix_config:
        c = asked.commands
        updates = facts.dependabot_config or facts.renovate_config
        repository.draft_config = render_secfix(
            make_commands(c.setup or None, c.build or None, c.test or None),
            dependencies_all=not (updates or asked.dependabot),
            max_prs=asked.max_prs,
        )
        if asked.dependabot and not updates:
            repository.draft_dependabot = render_dependabot(facts)
    await session.flush()
    await session.refresh(repository)
    record(session, user, "repository.connected", repository.full_name, origin=asked.origin)
    if asked.origin == Origin.CENTRAL:
        await request_scan(session, repository, settings, "connected", user.name)
    after.add_task(worker.wake)
    return await repository_detail(session, repository)
