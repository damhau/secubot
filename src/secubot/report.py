"""Machine-readable run report (`secubot-report` artifact), consumed by the control plane."""

from __future__ import annotations

import datetime as dt
import os

from secubot import __version__
from secubot.fix import FixResult
from secubot.models import ScanReport
from secubot.normalise import severity_counts
from secubot.state import Selection
from secubot.triage import TriageResult

REPORT_SCHEMA = 1


def waiting_upstream(selection: Selection | None, actions: list[dict]) -> int:
    """Findings no released version fixes yet: skipped by selection, or parked by publish."""
    skipped = (
        {d.cluster_id for d in selection.decisions if d.group == "upstream"} if selection else set()
    )
    parked = {a.get("cluster_id") for a in actions if a.get("type") == "waiting"}
    return len(skipped | parked)


def target_repository() -> str:
    """The scanned repository; in a central run, not the one the workflow runs in."""
    return os.environ.get("SECUBOT_REPOSITORY") or os.environ.get("GITHUB_REPOSITORY", "")


def fleet_entry(
    report: ScanReport,
    selection: Selection | None,
    triage: dict[str, TriageResult],
    fixes: dict[str, FixResult],
    actions: list[dict],
) -> dict:
    repository = target_repository()
    return {
        "schema": REPORT_SCHEMA,
        "secubot": __version__,
        "repository": repository,
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_url": os.environ.get("SECUBOT_RUN_URL")
        or (
            f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{repository}"
            f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
        ),
        "base_sha": report.base_sha,
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "tool_status": report.tool_status,
        "tool_cost_usd": report.tool_cost_usd,
        "totals": {
            "raw_results": report.raw_results,
            "findings": len(report.findings),
            "clusters": len(report.clusters),
            "by_severity": severity_counts(report.clusters),
            "selected": len(selection.selected) if selection else 0,
            "waiting_upstream": waiting_upstream(selection, actions),
        },
        "triage": {
            cid: {"action": t.action, "verdict": t.final_verdict, "cost_usd": t.cost_usd}
            for cid, t in triage.items()
        },
        "fixes": {
            cid: {"status": f.status, "attempts": len(f.attempts), "cost_usd": f.cost_usd}
            for cid, f in fixes.items()
        },
        "cost_usd": round(
            sum(t.cost_usd for t in triage.values())
            + sum(f.cost_usd for f in fixes.values())
            + sum(report.tool_cost_usd.values()),
            4,
        ),
        "actions": actions,
    }
