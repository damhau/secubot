from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Account(BaseModel):
    login: str


class Installation(BaseModel):
    id: int
    account: Account
    repository_selection: str = "selected"
    html_url: str = ""
    suspended_at: datetime | None = None


class RepositoryInfo(BaseModel):
    id: int
    full_name: str
    private: bool
    archived: bool = False
    fork: bool = False
    default_branch: str = "main"
    description: str | None = None
    language: str | None = None
    pushed_at: datetime | None = None


class WorkflowRun(BaseModel):
    id: int
    name: str | None = None
    display_title: str = ""
    path: str = ""
    event: str = ""
    status: str | None = None
    conclusion: str | None = None
    html_url: str
    head_branch: str | None = None
    run_attempt: int = 1
    created_at: datetime
    run_started_at: datetime | None = None
    updated_at: datetime

    @property
    def finished(self) -> bool:
        return self.status == "completed"


class WorkflowJob(BaseModel):
    name: str
    conclusion: str | None = None

    @property
    def failed(self) -> bool:
        return self.conclusion in {"failure", "timed_out"}


class Artifact(BaseModel):
    id: int
    name: str
    size_in_bytes: int
    expired: bool = False


class Author(BaseModel):
    login: str = ""
    type: str = ""


class PullRequest(BaseModel):
    class Head(BaseModel):
        class Repo(BaseModel):
            full_name: str

        ref: str
        repo: Repo | None = None

    number: int
    title: str = ""
    state: str
    html_url: str
    head: Head
    user: Author | None = None
    updated_at: datetime
    merged_at: datetime | None = None


class Issue(BaseModel):
    number: int
    title: str
    state: str
    state_reason: str | None = None
    html_url: str
    user: Author | None = None
    pull_request: dict[str, Any] | None = None


class FileContent(BaseModel):
    text: str
    sha: str


class IssuedToken(BaseModel):
    token: str = Field(repr=False)
    expires_at: datetime
