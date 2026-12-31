from datetime import datetime

from pydantic import BaseModel, ConfigDict

from secubot_console.runs.models import RunStatus


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    instance: str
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
