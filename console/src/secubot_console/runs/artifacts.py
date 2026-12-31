"""Reads what a run left behind.

The files come from jobs that worked on a repository's code, so nothing in them is trusted: they
are read in memory with limits, and checked against secubot's own models.
"""

import io
import json
import logging
import re
import zipfile
from typing import Any

from pydantic import BaseModel, Field, ValidationError
from secubot.models import ScanReport
from secubot.state import Selection
from secubot.triage import TriageResult

logger = logging.getLogger(__name__)

NAME = re.compile(
    r"secubot(?P<instance>-[A-Za-z0-9_.-]{1,90})?-(?P<part>scan|triage|report|publish)"
)
MAX_ZIP = 32 * 1024 * 1024
MAX_FILE = 128 * 1024 * 1024
MAX_ENTRIES = 5000
FILES = {
    "scan": ("report.json", "selection.json"),
    "triage": ("triage.json",),
    "report": ("run-report.json",),
    "publish": ("publish.json",),
}


class BadArtifactError(Exception):
    pass


class RunReport(BaseModel):
    """The part of run-report.json that the console uses."""

    class Cost(BaseModel):
        cost_usd: float = Field(default=0, ge=0, le=100_000)

    class Action(BaseModel):
        type: str
        cluster_id: str = ""
        url: str = ""
        detail: str = ""

    secubot: str = Field(default="", max_length=32)
    base_sha: str = Field(default="", max_length=64)
    tool_status: dict[str, str] = Field(default_factory=dict)
    totals: dict[str, Any] = Field(default_factory=dict)
    triage: dict[str, Cost] = Field(default_factory=dict)
    fixes: dict[str, Cost] = Field(default_factory=dict)
    cost_usd: float = Field(default=0, ge=0, le=100_000)
    actions: list[Action] = Field(default_factory=list)


class Results(BaseModel):
    """What one instance of one run produced; parts that are gone are None."""

    report: RunReport | None = None
    scan: ScanReport | None = None
    selection: Selection | None = None
    triage: list[TriageResult] = Field(default_factory=list)
    dry_run: bool | None = None


def artifact_part(name: str) -> tuple[str, str] | None:
    """The instance and the part an artifact holds, when the console reads it."""
    match = NAME.fullmatch(name)
    return (match["instance"] or "", match["part"]) if match else None


def _storable(value: Any) -> Any:
    """PostgreSQL stores neither NUL nor lone surrogates, and JSON can hold both."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode()
    if isinstance(value, list):
        return [_storable(v) for v in value]
    if isinstance(value, dict):
        return {_storable(k): _storable(v) for k, v in value.items()}
    return value


def read_files(data: bytes, names: tuple[str, ...]) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise BadArtifactError("too many files")
            found = {}
            for entry in entries:
                if entry.filename not in names:
                    continue
                with archive.open(entry) as f:
                    content = f.read(MAX_FILE + 1)
                if len(content) > MAX_FILE:
                    raise BadArtifactError(f"{entry.filename} is too large")
                found[entry.filename] = _storable(json.loads(content))
            return found
    except (zipfile.BadZipFile, ValueError, RecursionError, NotImplementedError, OSError) as e:
        raise BadArtifactError(f"unreadable: {type(e).__name__}") from e


def parse(parts: dict[str, bytes]) -> Results:
    """`parts` maps "scan", "triage", "report" and "publish" to their archives."""
    files: dict[str, Any] = {}
    for part, data in parts.items():
        files |= read_files(data, FILES[part])
    try:
        return Results(
            report=files.get("run-report.json"),
            scan=files.get("report.json"),
            selection=files.get("selection.json"),
            triage=files.get("triage.json") or [],
            dry_run=(files.get("publish.json") or {}).get("dry_run"),
        )
    except (ValidationError, AttributeError) as e:
        raise BadArtifactError("it doesn't have the expected format") from e
