from datetime import datetime

from pydantic import BaseModel, ConfigDict

from secubot_console.findings.models import FindingStatus
from secubot_console.runs.models import RunStatus


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    instance: str
    central: bool
    trigger: str
    requested_by: str | None
    dry_run: bool | None
    status: RunStatus
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    url: str | None
    cost_usd: float
    scanners: dict[str, str]
    has_findings: bool


class RunPage(BaseModel):
    items: list[RunOut]
    total: int


class RunChange(BaseModel):
    """A finding whose status this run changed."""

    finding_id: int
    title: str
    path: str
    severity: str
    status: FindingStatus
    reason: str
    item_kind: str | None
    item_number: int | None
    item_url: str | None


class RunDetail(RunOut):
    repository: str
    changes: list[RunChange]
    excluded: int
    """Findings that the configuration left out in this run; they aren't listed."""
