"""Every table, imported in one place so that migrations see them all."""

from secubot_console.audit.models import AuditEntry
from secubot_console.core.db import Base
from secubot_console.findings.models import Finding, FindingEvent
from secubot_console.repositories.models import Repository
from secubot_console.runs.models import Run
from secubot_console.tokens.models import AccessToken

__all__ = ["AccessToken", "AuditEntry", "Base", "Finding", "FindingEvent", "Repository", "Run"]
