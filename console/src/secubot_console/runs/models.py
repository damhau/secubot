from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import BigInteger, ForeignKey, Identity, Index, Numeric, String, Text, func, text
from sqlalchemy.orm import Mapped, mapped_column

from secubot_console.core.db import Base


class RunStatus(StrEnum):
    WAITING = "waiting"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"

    @property
    def finished(self) -> bool:
        return self in {RunStatus.SUCCEEDED, RunStatus.FAILED}


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (
        Index("uq_runs_github", "repository_id", "github_run_id", "instance", unique=True),
        Index("ix_runs_repository_created", "repository_id", "created_at"),
        # Two scans of a repository at once would open the same pull requests.
        Index(
            "uq_runs_unfinished",
            "repository_id",
            "instance",
            unique=True,
            postgresql_where=text("central and status in ('waiting', 'running')"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    # Part of a monorepo that is scanned on its own, such as "-api".
    instance: Mapped[str] = mapped_column(String(100), default="")
    # Started by the console in the runner repository.
    central: Mapped[bool] = mapped_column(default=False)
    trigger: Mapped[str] = mapped_column(String(32))
    requested_by: Mapped[str | None] = mapped_column(String(320))
    dry_run: Mapped[bool | None]
    status: Mapped[RunStatus] = mapped_column(String(16), index=True)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    github_run_id: Mapped[int | None] = mapped_column(BigInteger)
    url: Mapped[str | None] = mapped_column(Text)
    base_sha: Mapped[str | None] = mapped_column(String(64))
    secubot_version: Mapped[str | None] = mapped_column(String(32))
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(12, 4), default=Decimal(0))
    # scanner -> "ok" or what went wrong
    scanners: Mapped[dict[str, Any]] = mapped_column(default=dict)
    totals: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # When its results were saved; an imported run is never read again.
    imported_at: Mapped[datetime | None]
    # Whether the detail of each finding was still available.
    has_findings: Mapped[bool] = mapped_column(default=False)
