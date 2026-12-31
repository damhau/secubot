"""Builds the artifacts of a run, from secubot's own models."""

import hashlib
from typing import Any

from secubot.models import Cluster, Finding, Kind, Reachability, ScanReport, Severity, Source
from secubot.state import Decision, Selection
from secubot.triage import Analysis, TriageResult

from fake_github import zipped


def cid(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()[:12]


def cluster(name: str, severity: str = "high", tool: str = "gosec") -> Cluster:
    source = Source(tool=tool, rule_id="G304")
    finding = Finding(
        kind=Kind.CODE,
        severity=severity,
        title=f"Finding {name}",
        path=f"{name}.go",
        sources=[source],
    )
    return Cluster(
        id=cid(name),
        kind=Kind.CODE,
        key=name,
        title=f"Finding {name}",
        severity=Severity(severity),
        reachable=Reachability.UNKNOWN,
        path=f"{name}.go",
        start_line=3,
        findings=[finding],
    )


def triaged(name: str, action: str, verdict: str = "true_positive") -> TriageResult:
    analysis = Analysis(
        verdict=verdict,
        reachable="yes",
        exploitable="yes",
        severity="high",
        confidence="high",
        reasoning=f"Because of {name}.",
    )
    return TriageResult(
        cluster_id=cid(name),
        action=action,
        final_verdict=verdict,
        reason=f"{name} was examined",
        analysis=analysis,
        cost_usd=0.5,
    )


def artifacts(
    clusters: list[Cluster],
    groups: dict[str, str] | None = None,
    triage: list[TriageResult] | None = None,
    actions: list[dict[str, Any]] | None = None,
    tools: dict[str, str] | None = None,
    dry_run: bool = False,
    instance: str = "",
) -> dict[str, bytes]:
    """`groups` maps finding names to why they were skipped; the others are selected."""
    skipped = {cid(n): g for n, g in (groups or {}).items()}
    decisions = [
        Decision(
            cluster_id=c.id,
            selected=c.id not in skipped,
            group=skipped.get(c.id, ""),
            reason=f"because of {skipped[c.id]}" if c.id in skipped else "selected",
        )
        for c in clusters
    ]
    tools = {"gosec": "ok"} if tools is None else tools
    scan = ScanReport(
        raw_results=len(clusters), findings=[], clusters=clusters, tool_status=tools, base_sha="a1"
    )
    selection = Selection(
        selected=[d.cluster_id for d in decisions if d.selected], decisions=decisions
    )
    triage = triage or []
    report = {
        "schema": 1,
        "secubot": "1.2.2",
        "base_sha": "a1",
        "tool_status": tools,
        "totals": {"clusters": len(clusters)},
        "triage": {t.cluster_id: {"action": t.action, "cost_usd": t.cost_usd} for t in triage},
        "fixes": {},
        "cost_usd": sum(t.cost_usd for t in triage),
        "actions": actions or [],
    }
    found = {
        "scan": zipped(
            {"report.json": scan.model_dump_json(), "selection.json": selection.model_dump_json()}
        ),
        "report": zipped({"run-report.json": report}),
    }
    if triage:
        found["triage"] = zipped({"triage.json": [t.model_dump(mode="json") for t in triage]})
        found["publish"] = zipped({"publish.json": {"dry_run": dry_run}})
    return {f"secubot{instance}-{part}": data for part, data in found.items()}
