"""GitHub access through GitHub Apps.

Every token is limited to one repository and to the permissions of one operation, kept only in
memory, and never logged.
"""

import base64
import logging
import time
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, TypeVar

import httpx2
from fastapi import Depends, Request, status
from githubkit import GitHub
from githubkit.auth import AppAuthStrategy, TokenAuthStrategy
from githubkit.exception import (
    GitHubException,
    RateLimitExceeded,
    RequestFailed,
)
from githubkit.retry import RETRY_SERVER_ERROR
from githubkit.typing import RetryOption
from pydantic import BaseModel

from secubot_console.core.config import Settings
from secubot_console.core.exceptions import AppError
from secubot_console.github.schemas import (
    Artifact,
    FileContent,
    Installation,
    Issue,
    IssuedToken,
    PullRequest,
    RepositoryInfo,
    WorkflowJob,
    WorkflowRun,
)

logger = logging.getLogger(__name__)

M = TypeVar("M", bound=BaseModel)
Permissions = Mapping[str, Literal["read", "write"]]

READ: Permissions = {
    "metadata": "read",
    "contents": "read",
    "actions": "read",
    "issues": "read",
    "pull_requests": "read",
}
MAX_RATE_LIMIT_WAIT = timedelta(seconds=30)
TOKEN_MARGIN = timedelta(minutes=5)


class GitHubError(AppError):
    status_code = status.HTTP_502_BAD_GATEWAY
    code = "github"


class NoAccessError(GitHubError):
    status_code = status.HTTP_409_CONFLICT
    code = "github_access"


class GitHubBusyError(GitHubError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    code = "github_rate_limit"


class NotConfiguredError(GitHubError):
    status_code = status.HTTP_409_CONFLICT
    code = "github_setup"


def _retry(error: GitHubException, attempt: int) -> RetryOption:
    if isinstance(error, RateLimitExceeded):
        # The hourly limit can take an hour to reset; a request can't wait that long.
        short = error.retry_after <= MAX_RATE_LIMIT_WAIT
        return RetryOption(attempt < 1 and short, error.retry_after)
    return RETRY_SERVER_ERROR(error, attempt)


def _status(error: Exception) -> int:
    return error.response.status_code if isinstance(error, RequestFailed) else 0


def _translated(error: GitHubException, action: str) -> GitHubError:
    code = _status(error)
    logger.warning(
        "github.request.failed",
        extra={"action": action, "status": code, "error": type(error).__name__},
    )
    if isinstance(error, RateLimitExceeded):
        return GitHubBusyError("GitHub's rate limit is reached. Try again later.")
    if code in (401, 403, 404):
        return NoAccessError(f"GitHub refused to {action}. Check the GitHub App's access.")
    return GitHubError(f"GitHub could not {action}.")


class _Client:
    """The few calls the console needs, on githubkit's authentication and retries."""

    def __init__(self, github: GitHub[Any]) -> None:
        self._github = github

    async def call(
        self, method: str, url: str, action: str, *, json: Any = None, params: Any = None
    ) -> Any:
        try:
            answer = await self._github.arequest(method, url, json=json, params=params)
        except GitHubException as e:
            raise _translated(e, action) from e
        return answer.json() if answer.content else None

    async def find(self, url: str, action: str, *, params: Any = None) -> Any | None:
        """None when GitHub answers 404."""
        try:
            return (await self._github.arequest("GET", url, params=params)).json()
        except GitHubException as e:
            if _status(e) == 404:
                return None
            raise _translated(e, action) from e

    async def pages(
        self, url: str, action: str, model: type[M], key: str | None = None, **params: Any
    ) -> AsyncIterator[M]:
        page = 1
        while True:
            data = await self.call(
                "GET", url, action, params={**params, "per_page": 100, "page": page}
            )
            items = data[key] if key else data
            for item in items:
                yield model.model_validate(item)
            if len(items) < 100:
                return
            page += 1


class RepoClient(_Client):
    """One repository, with a token that works for nothing else."""

    def __init__(self, github: GitHub[Any], full_name: str) -> None:
        super().__init__(github)
        self.full_name = full_name
        self.base = f"/repos/{full_name}"

    async def info(self) -> RepositoryInfo:
        data = await self.call("GET", self.base, "read the repository")
        return RepositoryInfo.model_validate(data)

    async def file(self, path: str, ref: str | None = None) -> FileContent | None:
        data = await self.find(
            f"{self.base}/contents/{path}", f"read {path}", params={"ref": ref} if ref else None
        )
        if not isinstance(data, dict) or data.get("encoding") != "base64":
            return None
        text = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        return FileContent(text=text, sha=data["sha"])

    async def branch_sha(self, branch: str) -> str | None:
        data = await self.find(f"{self.base}/git/ref/heads/{branch}", "read a branch")
        return str(data["object"]["sha"]) if isinstance(data, dict) else None

    async def workflow_runs(
        self, workflow: str, *, since: datetime | None = None
    ) -> AsyncIterator[WorkflowRun]:
        params = {"created": f">={since.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"} if since else {}
        async for run in self.pages(
            f"{self.base}/actions/workflows/{workflow}/runs",
            "list workflow runs",
            WorkflowRun,
            "workflow_runs",
            **params,
        ):
            yield run

    async def run(self, run_id: int) -> WorkflowRun | None:
        data = await self.find(f"{self.base}/actions/runs/{run_id}", "read a workflow run")
        return WorkflowRun.model_validate(data) if data else None

    async def artifacts(self, run_id: int) -> list[Artifact]:
        url = f"{self.base}/actions/runs/{run_id}/artifacts"
        found = self.pages(url, "list artifacts", Artifact, "artifacts")
        return [a async for a in found if not a.expired]

    async def download(self, artifact: Artifact, max_bytes: int) -> bytes:
        return await self._bounded(
            f"{self.base}/actions/artifacts/{artifact.id}/zip", "download an artifact", max_bytes
        )

    async def tarball(self, ref: str, max_bytes: int) -> bytes:
        return await self._bounded(f"{self.base}/tarball/{ref}", "download the source", max_bytes)

    async def _bounded(self, url: str, action: str, max_bytes: int) -> bytes:
        """Stops as soon as the limit is passed, whatever size GitHub announced."""
        data = bytearray()
        try:
            # Without this, githubkit closes the connection before the body is read.
            async with self._github:
                raw = (await self._github.arequest("GET", url, stream=True)).raw_response
                try:
                    async for chunk in raw.aiter_bytes():
                        data += chunk
                        if len(data) > max_bytes:
                            raise GitHubError(f"Refused to {action}: more than {max_bytes} bytes.")
                finally:
                    await raw.aclose()
        except GitHubException as e:
            raise _translated(e, action) from e
        except httpx2.HTTPError as e:
            logger.warning(
                "github.download.failed", extra={"action": action, "error": type(e).__name__}
            )
            raise GitHubError(f"GitHub could not {action}.") from e
        return bytes(data)

    async def pulls(self, since: datetime | None = None) -> AsyncIterator[PullRequest]:
        async for pull in self.pages(
            f"{self.base}/pulls",
            "list pull requests",
            PullRequest,
            state="all",
            sort="updated",
            direction="desc",
        ):
            if since and pull.updated_at < since:
                return
            yield pull

    async def issues(self, since: datetime | None = None) -> AsyncIterator[Issue]:
        params = {"since": f"{since.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"} if since else {}
        async for issue in self.pages(
            f"{self.base}/issues", "list issues", Issue, state="all", **params
        ):
            if issue.pull_request is None:
                yield issue

    async def dispatch(self, workflow: str, ref: str, inputs: dict[str, str]) -> tuple[int, str]:
        """The id and address of the run it started."""
        data = await self.call(
            "POST",
            f"{self.base}/actions/workflows/{workflow}/dispatches",
            "start a scan",
            json={"ref": ref, "inputs": inputs, "return_run_details": True},
        )
        return int(data["workflow_run_id"]), str(data["html_url"])

    async def failed_jobs(self, run_id: int) -> list[str]:
        """Without the name of the job that called the reusable workflow."""
        url = f"{self.base}/actions/runs/{run_id}/jobs"
        jobs = self.pages(url, "list jobs", WorkflowJob, "jobs")
        return [j.name.split(" / ")[-1] async for j in jobs if j.failed]


class GitHubApp:
    def __init__(
        self,
        app_id: str,
        private_key: str,
        owners: list[str],
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._transport = transport
        self._owners = {o.lower() for o in owners}
        self._app = _Client(self._github(AppAuthStrategy(app_id, private_key)))
        self._tokens: dict[tuple[str, frozenset[tuple[str, str]]], IssuedToken] = {}
        self._installations: tuple[float, list[Installation]] = (0.0, [])

    def _github(self, auth: Any) -> GitHub[Any]:
        return GitHub(
            auth,
            user_agent="secubot-console",
            timeout=30,
            http_cache=False,
            auto_retry=_retry,
            async_transport=self._transport,
        )

    async def slug(self) -> str:
        return str((await self._app.call("GET", "/app", "read the GitHub App"))["slug"])

    async def installations(self, *, refresh: bool = False) -> list[Installation]:
        """Only owners on the allowlist: anyone can install a public App."""
        read_at, known = self._installations
        if known and not refresh and time.monotonic() - read_at < 60:
            return known
        found = self._app.pages("/app/installations", "list installations", Installation)
        allowed = []
        async for i in found:
            if i.account.login.lower() not in self._owners:
                logger.warning("github.installation.ignored", extra={"owner": i.account.login})
            elif i.suspended_at is None:
                allowed.append(i)
        self._installations = (time.monotonic(), allowed)
        return allowed

    async def _installation_for(self, owner: str) -> Installation:
        for refresh in (False, True):
            for installation in await self.installations(refresh=refresh):
                if installation.account.login.lower() == owner.lower():
                    return installation
        raise NoAccessError(f"The GitHub App isn't installed for {owner}.")

    async def _issue(
        self, installation: Installation, permissions: Permissions, repository: str | None = None
    ) -> IssuedToken:
        body: dict[str, Any] = {"permissions": dict(permissions)}
        if repository:
            body["repositories"] = [repository]
        data = await self._app.call(
            "POST",
            f"/app/installations/{installation.id}/access_tokens",
            f"give access to {repository or installation.account.login}",
            json=body,
        )
        return IssuedToken.model_validate(data)

    async def issue_token(self, full_name: str, permissions: Permissions) -> IssuedToken:
        """A new token for one repository. Whoever gets it can use it for an hour."""
        owner, name = full_name.split("/", 1)
        token = await self._issue(await self._installation_for(owner), permissions, name)
        logger.info(
            "github.token.issued",
            extra={"repository": full_name, "permissions": dict(permissions)},
        )
        return token

    async def repository(self, full_name: str, permissions: Permissions = READ) -> RepoClient:
        key = (full_name.lower(), frozenset(permissions.items()))
        token = self._tokens.get(key)
        if token is None or token.expires_at - datetime.now(UTC) < TOKEN_MARGIN:
            token = await self.issue_token(full_name, permissions)
            self._tokens[key] = token
        return RepoClient(self._github(TokenAuthStrategy(token.token)), full_name)

    async def repositories(self, installation: Installation) -> list[RepositoryInfo]:
        token = await self._issue(installation, {"metadata": "read"})
        client = _Client(self._github(TokenAuthStrategy(token.token)))
        url = "/installation/repositories"
        found = client.pages(url, "list repositories", RepositoryInfo, "repositories")
        return [r async for r in found]


class GitHubAccess:
    """The App that works on repositories, and the one that may only start runs.

    They are separate so that the first, which is installed on every repository, doesn't need
    write access to Actions.
    """

    def __init__(
        self, settings: Settings, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self._settings = settings
        self._app: GitHubApp | None = None
        self._runner: GitHubApp | None = None
        s = settings
        if s.GITHUB_APP_ID and s.GITHUB_APP_PRIVATE_KEY:
            self._app = GitHubApp(
                s.GITHUB_APP_ID,
                s.GITHUB_APP_PRIVATE_KEY.get_secret_value(),
                s.GITHUB_OWNERS,
                transport,
            )
        if s.RUNNER_APP_ID and s.RUNNER_APP_PRIVATE_KEY and s.RUNNER_REPOSITORY:
            self._runner = GitHubApp(
                s.RUNNER_APP_ID,
                s.RUNNER_APP_PRIVATE_KEY.get_secret_value(),
                [s.RUNNER_REPOSITORY.split("/")[0]],
                transport,
            )

    @property
    def configured(self) -> bool:
        return self._app is not None

    @property
    def runner_configured(self) -> bool:
        return self._runner is not None

    @property
    def app(self) -> GitHubApp:
        if self._app is None:
            raise NotConfiguredError("The console has no GitHub App yet. See the setup guide.")
        return self._app

    async def runner(self) -> RepoClient:
        if self._runner is None:
            raise NotConfiguredError("The console has no runner repository yet.")
        permissions: Permissions = {"actions": "write", "metadata": "read"}
        return await self._runner.repository(self._settings.RUNNER_REPOSITORY, permissions)


def _github(request: Request) -> GitHubAccess:
    found: GitHubAccess = request.app.state.github
    return found


GitHubDep = Annotated[GitHubAccess, Depends(_github)]
