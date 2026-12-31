from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from secubot_console.findings.schemas import StatusCounts
from secubot_console.repositories.models import Mode, Origin, State
from secubot_console.runs.schemas import RunOut


class RepositoryOut(BaseModel):
    full_name: str
    url: str
    private: bool
    language: str | None
    origin: Origin
    mode: Mode
    state: State
    connected_at: datetime
    scan_hour: int
    next_scan: datetime | None
    findings: StatusCounts
    important: StatusCounts
    """Critical and high findings only."""
    last_run: RunOut | None
    runs: int
    cost_usd: float
    month_cost_usd: float
    monthly_limit_usd: float | None
    pulls_open: int
    config_found: bool
    config_error: str | None
    config_pull_url: str | None
    sync_error: str | None
    synced_at: datetime | None
    min_severity: str
    max_prs: int


Source = Literal["repository", "draft", "default"]


class ConfigOut(BaseModel):
    values: dict[str, Any]
    """Every setting, defaults included."""
    given: list[str]
    """Settings the repository chose, such as "policy.max_prs"."""
    text: str | None
    draft: bool


class RepositoryDetail(RepositoryOut):
    default_branch: str
    config: ConfigOut


class RepositoryChange(BaseModel):
    """Only the fields that are sent change; a limit of null means no limit."""

    scan_hour: int | None = Field(default=None, ge=0, le=23)
    monthly_limit_usd: float | None = Field(default=None, gt=0, le=100_000)
    state: Literal["active", "paused"] | None = None


class ModeChange(BaseModel):
    mode: Mode


class ConfigChange(BaseModel):
    changes: dict[str, str | int | float | bool | None] = Field(max_length=30)
    """New values by setting, such as "policy.max_prs"; null goes back to the default."""


class ConfigPreview(BaseModel):
    before: str
    after: str
    opens_pull_request: bool
