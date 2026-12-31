from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from secubot_console.findings.models import FindingStatus


class StatusCounts(BaseModel):
    # The generated client then knows that every count is there.
    model_config = ConfigDict(json_schema_serialization_defaults_required=True)

    confirmed: int = 0
    proposed: int = 0
    pending: int = 0
    waiting: int = 0
    dismissed: int = 0
    excluded: int = 0
    fixed: int = 0


class FindingPlace(BaseModel):
    id: int
    path: str


class FindingGroup(BaseModel):
    """Findings of one repository with the same title, severity and status."""

    repository: str
    title: str
    kind: str
    severity: str
    status: FindingStatus
    count: int
    members: list[FindingPlace]
    """At most 50 of them."""
    reason: str
    item_kind: str | None
    item_number: int | None
    item_url: str | None
    since: datetime


class FindingPage(BaseModel):
    items: list[FindingGroup]
    groups: int
    """Rows on all pages together."""
    counts: StatusCounts
    """Findings of each status, with the other filters applied."""


class FindingEventOut(BaseModel):
    at: datetime
    status: FindingStatus
    reason: str
    actor: str | None
    run_id: int | None
    run_url: str | None


class Evidence(BaseModel):
    path: str
    line: int | None
    note: str


class Judgement(BaseModel):
    """What Claude concluded, and what its second look answered."""

    reasoning: str
    evidence: list[Evidence]
    fix_strategy: str
    confidence: str
    challenge: str | None
    challenge_holds: bool


class FindingDetail(BaseModel):
    id: int
    repository: str
    default_branch: str
    instance: str
    cluster_id: str
    kind: str
    severity: str
    title: str
    path: str
    line: int | None
    package: str | None
    installed_version: str | None
    fixed_version: str | None
    tools: list[str]
    rules: list[str]
    places: int
    status: FindingStatus
    reason: str
    verdict: str | None
    judgement: Judgement | None
    cost_usd: float
    item_kind: str | None
    item_number: int | None
    item_url: str | None
    item_state: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    status_since: datetime
    events: list[FindingEventOut]


class Reopening(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=50)
    """Findings of one repository."""


class Dismissal(Reopening):
    reason: str = Field(min_length=10, max_length=500)
    """Saved in the repository, so everyone who can read it can read this."""
