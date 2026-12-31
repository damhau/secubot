from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import BigInteger, ForeignKey, Identity, Index, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from secubot_console.core.db import Base


class FindingStatus(StrEnum):
    CONFIRMED = "confirmed"
    """Needs a person: Claude confirmed it, or couldn't settle it."""
    PROPOSED = "proposed"
    """A pull request with a fix is open."""
    PENDING = "pending"
    """Not analysed yet."""
    WAITING = "waiting"
    """No released version fixes it."""
    DISMISSED = "dismissed"
    """A false positive or an accepted risk, according to Claude or a person."""
    EXCLUDED = "excluded"
    """The repository's configuration leaves it out."""
    FIXED = "fixed"
    """No longer reported by the scanners that found it."""


OPEN = (FindingStatus.CONFIRMED, FindingStatus.PROPOSED, FindingStatus.PENDING)
SEVERITIES = ("critical", "high", "medium", "low", "info")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("uq_findings_cluster", "repository_id", "instance", "cluster_id", unique=True),
        Index("ix_findings_status_severity", "status", "severity_rank"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    instance: Mapped[str] = mapped_column(String(100), default="")
    cluster_id: Mapped[str] = mapped_column(String(12))
    kind: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    severity_rank: Mapped[int]
    title: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    line: Mapped[int | None]
    package: Mapped[str | None] = mapped_column(Text)
    installed_version: Mapped[str | None] = mapped_column(Text)
    fixed_version: Mapped[str | None] = mapped_column(Text)
    tools: Mapped[list[str]] = mapped_column(ARRAY(Text))
    rules: Mapped[list[str]] = mapped_column(ARRAY(Text))
    places: Mapped[int] = mapped_column(default=1)

    status: Mapped[FindingStatus] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text, default="")
    verdict: Mapped[str | None] = mapped_column(String(32))
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(12, 4), default=Decimal(0))
    # The pull request or issue in the repository.
    item_kind: Mapped[str | None] = mapped_column(String(16))
    item_number: Mapped[int | None]
    item_url: Mapped[str | None] = mapped_column(Text)
    item_state: Mapped[str | None] = mapped_column(String(16))

    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    status_since: Mapped[datetime]


class FindingEvent(Base):
    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"))
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    status: Mapped[FindingStatus] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str | None] = mapped_column(String(320))
