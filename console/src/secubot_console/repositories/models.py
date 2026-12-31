from datetime import datetime
from decimal import Decimal
from enum import StrEnum

from sqlalchemy import BigInteger, Identity, Numeric, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from secubot_console.core.db import Base


class Origin(StrEnum):
    OWN = "own"
    """The repository runs secubot in its own workflow."""
    CENTRAL = "central"
    """The console starts its scans in the runner repository."""


class Mode(StrEnum):
    DRY_RUN = "dry_run"
    LIVE = "live"


class State(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    DISCONNECTED = "disconnected"


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(200), unique=True)
    github_id: Mapped[int] = mapped_column(BigInteger, unique=True)
    private: Mapped[bool]
    default_branch: Mapped[str] = mapped_column(String(255))
    language: Mapped[str | None] = mapped_column(String(64))
    origin: Mapped[Origin] = mapped_column(String(16))
    workflow: Mapped[str] = mapped_column(String(255), default="secfix.yml")
    mode: Mapped[Mode] = mapped_column(String(16), default=Mode.DRY_RUN)
    state: Mapped[State] = mapped_column(String(16), default=State.ACTIVE, index=True)
    connected_at: Mapped[datetime] = mapped_column(server_default=func.now())
    connected_by: Mapped[str] = mapped_column(String(320))
    # Hour of the day (UTC) of the daily scan.
    scan_hour: Mapped[int]
    monthly_limit_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 2))
    # .secfix.yml on the default branch; None when there is none.
    config_text: Mapped[str | None] = mapped_column(Text)
    config_error: Mapped[str | None] = mapped_column(Text)
    # Used until .secfix.yml is merged.
    draft_config: Mapped[str | None] = mapped_column(Text)
    # Goes into the same pull request as the configuration.
    draft_dependabot: Mapped[str | None] = mapped_column(Text)
    config_pull_url: Mapped[str | None] = mapped_column(Text)
    synced_at: Mapped[datetime | None]
    sync_error: Mapped[str | None] = mapped_column(Text)
