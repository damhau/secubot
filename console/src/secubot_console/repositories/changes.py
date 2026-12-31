"""Going live, and changes to a repository's configuration."""

import logging

from secubot.config import DEFAULT_CONFIG_PATH
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.audit.crud import record
from secubot_console.core.exceptions import ConflictError
from secubot_console.core.security import User
from secubot_console.github.client import GitHubAccess
from secubot_console.github.files import (
    CONFIG_BRANCH,
    WRITE_FILES,
    open_proposal,
    propose_files,
)
from secubot_console.repositories.config import ConfigChangeError, change_config
from secubot_console.repositories.models import Mode, Origin, Repository
from secubot_console.repositories.schemas import ConfigChange, ConfigPreview

logger = logging.getLogger(__name__)

DEPENDABOT_PATH = ".github/dependabot.yml"


def _body(files: dict[str, str]) -> str:
    listed = "\n".join(f"- `{path}`" for path in files)
    return (
        f"Changes the configuration of secubot, requested in the secubot console.\n\n{listed}\n\n"
        "secubot uses these settings once this pull request is merged.\n"
    )


def _is_draft(repository: Repository) -> bool:
    return repository.config_text is None and repository.origin == Origin.CENTRAL


def _keeps_draft(repository: Repository) -> bool:
    """During a dry run, nothing is proposed to a repository that has no configuration yet."""
    return _is_draft(repository) and repository.mode == Mode.DRY_RUN


async def _current_text(github: GitHubAccess, repository: Repository) -> str:
    if _is_draft(repository):
        return repository.draft_config or ""
    client = await github.app.repository(repository.full_name)
    if await open_proposal(client):
        proposed = await client.file(DEFAULT_CONFIG_PATH, CONFIG_BRANCH)
        if proposed:
            return proposed.text
    known = await client.file(DEFAULT_CONFIG_PATH, repository.default_branch)
    return known.text if known else ""


async def _propose(github: GitHubAccess, repository: Repository, files: dict[str, str]) -> None:
    client = await github.app.repository(repository.full_name, WRITE_FILES)
    repository.config_pull_url = await propose_files(
        client, repository.default_branch, files, "Configure secubot", _body(files)
    )


async def preview_config(
    github: GitHubAccess, repository: Repository, asked: ConfigChange
) -> ConfigPreview:
    before = await _current_text(github, repository)
    return ConfigPreview(
        before=before,
        after=change_config(before, asked.changes),
        opens_pull_request=not _keeps_draft(repository),
    )


async def save_config(
    session: AsyncSession,
    github: GitHubAccess,
    user: User,
    repository: Repository,
    asked: ConfigChange,
) -> None:
    before = await _current_text(github, repository)
    after = change_config(before, asked.changes)
    if after == before and repository.config_pull_url:
        raise ConfigChangeError("Nothing changes.")
    if _is_draft(repository):
        repository.draft_config = after
    if not _keeps_draft(repository):
        files = {DEFAULT_CONFIG_PATH: after}
        if repository.draft_dependabot:
            files[DEPENDABOT_PATH] = repository.draft_dependabot
        await _propose(github, repository, files)
    record(
        session, user, "repository.configured", repository.full_name, changes=dict(asked.changes)
    )


async def change_mode(
    session: AsyncSession, github: GitHubAccess, user: User, repository: Repository, mode: Mode
) -> None:
    if repository.origin == Origin.OWN:
        raise ConflictError(
            f"{repository.full_name} runs scans in its own workflow. Change dry-run in "
            f".github/workflows/{repository.workflow}."
        )
    if repository.mode == mode:
        return
    if mode == Mode.LIVE and _is_draft(repository):
        files = {}
        if repository.draft_config:
            files[DEFAULT_CONFIG_PATH] = repository.draft_config
        if repository.draft_dependabot:
            files[DEPENDABOT_PATH] = repository.draft_dependabot
        if files:
            await _propose(github, repository, files)
    repository.mode = mode
    record(session, user, "repository.mode", repository.full_name, mode=mode)
