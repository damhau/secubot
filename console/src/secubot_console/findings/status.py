"""The status of a finding after a run."""

from dataclasses import dataclass
from typing import Literal

from secubot.state import Decision
from secubot.triage import TriageResult

from secubot_console.findings.models import FindingStatus
from secubot_console.runs.artifacts import RunReport

ItemKind = Literal["pull_request", "issue"]
ItemState = Literal["open", "closed", "merged"]


@dataclass(frozen=True)
class Outcome:
    status: FindingStatus
    reason: str = ""


@dataclass(frozen=True)
class Item:
    """The latest pull request or issue that secubot opened for a finding."""

    kind: ItemKind
    number: int
    url: str
    state: ItemState


_BY_ACTION = {
    "pull_request": FindingStatus.PROPOSED,
    "issue": FindingStatus.CONFIRMED,
    "suppressed": FindingStatus.DISMISSED,
    "waiting": FindingStatus.WAITING,
    "retry": FindingStatus.PENDING,
    "deferred": FindingStatus.CONFIRMED,
    "error": FindingStatus.PENDING,
}
_BY_TRIAGE = {
    "fix": FindingStatus.CONFIRMED,
    "issue": FindingStatus.CONFIRMED,
    "suppress": FindingStatus.DISMISSED,
    "error": FindingStatus.PENDING,
}
_BY_GROUP = {
    "cap": FindingStatus.PENDING,
    "suppressed": FindingStatus.DISMISSED,
    "cooldown": FindingStatus.DISMISSED,
    "upstream": FindingStatus.WAITING,
}


def outcome(
    decision: Decision | None,
    triage: TriageResult | None,
    actions: list[RunReport.Action],
    item: Item | None,
) -> Outcome:
    """What was done says more than what was decided, and both say more than the selection."""
    for action in reversed(actions):
        if action.type == "pull_request" and not action.url:
            return Outcome(FindingStatus.CONFIRMED, triage.reason if triage else "")  # dry run
        if action.type in _BY_ACTION:
            reason = triage.reason if triage and action.type != "error" else action.detail
            return Outcome(_BY_ACTION[action.type], reason)
    if triage:
        return Outcome(_BY_TRIAGE[triage.action], triage.reason or triage.error)
    if decision is None or decision.selected:
        return Outcome(FindingStatus.PENDING, "Not analysed yet.")
    if decision.group == "in_flight":
        proposed = item is not None and item.kind == "pull_request"
        status = FindingStatus.PROPOSED if proposed else FindingStatus.CONFIRMED
        return Outcome(status, decision.reason)
    return Outcome(_BY_GROUP.get(decision.group, FindingStatus.EXCLUDED), decision.reason)
