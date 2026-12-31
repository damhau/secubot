import logging
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.audit.models import AuditEntry
from secubot_console.core.security import User

logger = logging.getLogger(__name__)


def record(
    session: AsyncSession, user: User, action: str, repository: str | None = None, **detail: Any
) -> None:
    """Saved in the caller's transaction, so an entry exists exactly when the change does."""
    session.add(AuditEntry(actor=user.name, action=action, repository=repository, detail=detail))
    logger.info("audit", extra={"actor": user.name, "action": action, "repository": repository})
