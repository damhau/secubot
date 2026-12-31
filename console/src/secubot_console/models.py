"""Every table, imported in one place so that migrations see them all."""

from secubot_console.audit.models import AuditEntry
from secubot_console.core.db import Base

__all__ = ["AuditEntry", "Base"]
