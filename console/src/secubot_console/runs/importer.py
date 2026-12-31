"""Saves the results of a run. Importing the same run again changes nothing."""

import logging
from collections import defaultdict
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal

from secubot.models import Cluster
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from secubot_console.findings.models import Finding, FindingEvent, FindingStatus
from secubot_console.findings.status import Item, Outcome, outcome
from secubot_console.runs.artifacts import Results, RunReport
from secubot_console.runs.models import Run

logger = logging.getLogger(__name__)

MAX_TEXT = 20_000


async def save_results(
    session: AsyncSession, run: Run, results: Results, items: Mapping[str, Item]
) -> None:
    """`run` is in the session; `items` maps cluster ids to pull requests and issues."""
    if run.imported_at is not None:
        return
    if report := results.report:
        run.secubot_version = report.secubot
        run.base_sha = report.base_sha
        run.cost_usd = Decimal(str(report.cost_usd))
        run.scanners = {k: v[:500] for k, v in report.tool_status.items()}
        run.totals = report.totals
    if results.dry_run is not None:
        run.dry_run = results.dry_run
    if results.scan is not None and await _is_latest(session, run):
        await _save_findings(session, run, results, items)
        run.has_findings = True
    run.imported_at = datetime.now(UTC)
    logger.info(
        "run.imported",
        extra={"run_id": run.id, "github_run_id": run.github_run_id, "findings": run.has_findings},
    )


async def _is_latest(session: AsyncSession, run: Run) -> bool:
    """An older run that arrives late must not bring back an older state."""
    newer = await session.scalar(
        select(func.count())
        .select_from(Run)
        .where(
            Run.repository_id == run.repository_id,
            Run.instance == run.instance,
            Run.has_findings,
            Run.created_at > run.created_at,
        )
    )
    return not newer


async def _save_findings(
    session: AsyncSession, run: Run, results: Results, items: Mapping[str, Item]
) -> None:
    assert results.scan is not None  # noqa: S101
    report = results.report or RunReport()
    decisions = {d.cluster_id: d for d in results.selection.decisions} if results.selection else {}
    triage = {t.cluster_id: t for t in results.triage}
    actions: dict[str, list[RunReport.Action]] = defaultdict(list)
    for action in report.actions:
        actions[action.cluster_id].append(action)
    known = {
        f.cluster_id: f
        for f in await session.scalars(
            select(Finding)
            .where(Finding.repository_id == run.repository_id, Finding.instance == run.instance)
            .with_for_update()
        )
    }
    changed: list[tuple[Finding, Outcome]] = []
    for cluster in results.scan.clusters:
        cid = cluster.id[:12]
        finding = known.get(cid)
        is_new = finding is None
        if finding is None:
            finding = known[cid] = Finding(
                repository_id=run.repository_id,
                instance=run.instance,
                cluster_id=cid,
                first_seen_at=run.created_at,
                status_since=run.created_at,
                cost_usd=Decimal(0),
            )
            session.add(finding)
        _describe(finding, cluster)
        finding.last_seen_at = run.created_at
        for costs in (report.triage, report.fixes):
            if cid in costs:
                finding.cost_usd += Decimal(str(costs[cid].cost_usd))
        if judged := triage.get(cid):
            finding.verdict = judged.final_verdict
            finding.analysis = {
                "reason": judged.reason[:MAX_TEXT],
                "analysis": judged.analysis.model_dump(mode="json") if judged.analysis else None,
                "challenge": judged.challenge.model_dump(mode="json") if judged.challenge else None,
            }
        attach_item(finding, items.get(cid))
        result = outcome(decisions.get(cid), judged, actions[cid], items.get(cid))
        if _apply(finding, result, run.created_at) or is_new:
            changed.append((finding, result))
    seen = {c.id[:12] for c in results.scan.clusters}
    for cid, finding in known.items():
        if cid not in seen and finding.status != FindingStatus.FIXED:
            gone = _disappeared(finding, results.scan.tool_status)
            if gone and _apply(finding, gone, run.created_at):
                changed.append((finding, gone))
    await session.flush()
    session.add_all(
        FindingEvent(
            finding_id=f.id, run_id=run.id, at=run.created_at, status=o.status, reason=f.reason
        )
        for f, o in changed
    )


def _describe(finding: Finding, cluster: Cluster) -> None:
    finding.kind = cluster.kind.value
    finding.severity = cluster.severity.value
    finding.severity_rank = cluster.severity.rank
    finding.title = cluster.title[:500]
    finding.path = cluster.path[:1000]
    finding.line = cluster.start_line
    finding.package = cluster.package
    finding.installed_version = cluster.installed_version
    finding.fixed_version = cluster.target_version
    finding.tools = cluster.tools
    finding.rules = [*cluster.vuln_ids, *cluster.rule_ids][:50]
    finding.places = len(cluster.findings)


def attach_item(finding: Finding, item: Item | None) -> None:
    if item:
        finding.item_kind = item.kind
        finding.item_number = item.number
        finding.item_url = item.url
        finding.item_state = item.state


def _apply(finding: Finding, result: Outcome, at: datetime) -> bool:
    changed = finding.status != result.status
    finding.reason = result.reason[:MAX_TEXT]
    if changed:
        finding.status = result.status
        finding.status_since = at
    return changed


def _disappeared(finding: Finding, scanners: Mapping[str, str]) -> Outcome | None:
    """A scanner that failed reports nothing, which looks exactly like a fix."""
    if any(t not in scanners for t in finding.tools):
        off = ", ".join(t for t in finding.tools if t not in scanners)
        return Outcome(FindingStatus.EXCLUDED, f"No longer checked: {off} didn't run.")
    if all(scanners[t] == "ok" for t in finding.tools):
        return Outcome(FindingStatus.FIXED, "No longer reported.")
    return None
