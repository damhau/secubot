"""Fills a database with made-up repositories, to look at the console without GitHub.

uv run python tests/demo.py
"""

import asyncio
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import delete

from secubot_console.core.config import get_settings
from secubot_console.core.db import Sessions, create_engine, create_sessions
from secubot_console.findings.models import Finding, FindingEvent, FindingStatus
from secubot_console.repositories.models import Mode, Origin, Repository
from secubot_console.runs.models import Run, RunStatus

RANKS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIG = """version: 1
commands:
  setup: uv sync --frozen
  test: uv run pytest -q
policy:
  min_severity: medium
  max_prs: 2
"""
# title, path, severity, status, how many, reason
Row = tuple[str, str, str, str, int, str]
SHOP: list[Row] = [
    (
        "SQL query built from request input",
        "api/orders/search.py",
        "critical",
        "confirmed",
        1,
        "The `sort` parameter reaches the query unescaped.",
    ),
    (
        "Container runs as root",
        "deploy/Dockerfile",
        "high",
        "pending",
        3,
        "over the per-run cap (max_triage)",
    ),
    (
        "Outdated TLS library",
        "poetry.lock",
        "high",
        "waiting",
        1,
        "No released version fixes it yet.",
    ),
    (
        "Path built from a file name",
        "tools/export.py",
        "high",
        "dismissed",
        4,
        "Only operators run this tool, with their own files.",
    ),
    (
        "Weak hash",
        "api/cache/keys.py",
        "medium",
        "dismissed",
        2,
        "The hash names a cache entry; nothing relies on it for security.",
    ),
    (
        "Request without a timeout",
        "api/clients/tax.py",
        "medium",
        "fixed",
        2,
        "No longer reported.",
    ),
    (
        "Assert used in production code",
        "api/models/base.py",
        "low",
        "excluded",
        140,
        "severity low below policy.min_severity",
    ),
]
GATEWAY: list[Row] = [
    (
        "Session cookie without the Secure flag",
        "internal/web/session.go",
        "high",
        "proposed",
        1,
        "The cookie is also sent over HTTP.",
    ),
    (
        "Certificate checks can be turned off",
        "internal/dial/dial.go",
        "high",
        "dismissed",
        14,
        "An administrator has to set this on purpose, for test systems.",
    ),
    (
        "Command built from a variable",
        "internal/runner/exec.go",
        "high",
        "dismissed",
        9,
        "The command name comes from the server's own configuration.",
    ),
    (
        "Integer overflow in a conversion",
        "internal/store/page.go",
        "high",
        "fixed",
        3,
        "No longer reported.",
    ),
    (
        "Unhandled error",
        "cmd/gateway/main.go",
        "low",
        "excluded",
        520,
        "severity low below policy.min_severity",
    ),
]
DOCS: list[Row] = [
    ("Insecure WebSocket", "src/live/preview.ts", "high", "fixed", 1, "No longer reported."),
]


async def fill(sessions: Sessions, now: datetime | None = None) -> None:
    now = (now or datetime.now(UTC)).replace(minute=12, second=0, microsecond=0)
    chance = random.Random(7)  # noqa: S311
    async with sessions() as session, session.begin():
        await session.execute(delete(Repository))
        plan = [
            ("octo/shop", True, Mode.DRY_RUN, SHOP, 1.6, 34, CONFIG, Decimal(60)),
            (
                "octo/gateway",
                False,
                Mode.LIVE,
                GATEWAY,
                0.3,
                60,
                "policy: {min_severity: high}\n",
                None,
            ),
            ("octo/docs", False, Mode.LIVE, DOCS, 0.1, 60, None, None),
        ]
        for n, (name, private, mode, rows, price, days, config, limit) in enumerate(plan):
            hour = 4 + n * 5
            repository = Repository(
                full_name=name,
                github_id=n + 1,
                private=private,
                default_branch="main",
                origin=Origin.CENTRAL if n == 0 else Origin.OWN,
                mode=mode,
                connected_at=now - timedelta(days=days),
                connected_by="ada@example.com",
                scan_hour=hour,
                config_text=config,
                monthly_limit_usd=limit,
                synced_at=now,
            )
            session.add(repository)
            await session.flush()
            run = None
            for day in range(days, 0, -1):
                at = (now - timedelta(days=day)).replace(hour=hour)
                failed = chance.random() < 0.03 and day > 1
                run = Run(
                    repository_id=repository.id,
                    trigger="schedule",
                    dry_run=mode == Mode.DRY_RUN,
                    status=RunStatus.FAILED if failed else RunStatus.SUCCEEDED,
                    error="GitHub reports: timed out." if failed else None,
                    created_at=at,
                    started_at=at + timedelta(seconds=20),
                    finished_at=at + timedelta(minutes=chance.randint(4, 20)),
                    github_run_id=1000 * (n + 1) + day,
                    url=f"https://github.com/{name}/actions/runs/{1000 * (n + 1) + day}",
                    cost_usd=Decimal(str(round(price * chance.uniform(0.2, 1.8), 4))),
                    scanners={"trivy-fs": "ok", "semgrep": "ok"},
                    imported_at=at,
                    has_findings=not failed,
                )
                session.add(run)
            await session.flush()
            assert run
            found = [f for row in rows for f in _findings(repository, run, *row)]
            session.add_all(found)
            await session.flush()
            session.add_all(e for f in found for e in _events(f, run))


def _findings(repository, run, title, path, severity, status, count, reason):  # type: ignore[no-untyped-def]
    first = repository.connected_at
    for i in range(count):
        where = path if i == 0 else path.replace("/", f"/{i}/", 1)
        judged = status in {"confirmed", "proposed", "dismissed"}
        finding = Finding(
            repository_id=repository.id,
            cluster_id=f"{abs(hash((repository.full_name, title, i))) % 16**12:012x}",
            kind="dependency" if path.endswith(".lock") else "code",
            severity=severity,
            severity_rank=RANKS[severity],
            title=title,
            path=where,
            line=12 + i,
            tools=["semgrep"],
            rules=["CWE-89"],
            status=FindingStatus(status),
            reason=reason,
            verdict={"dismissed": "false_positive"}.get(status, "true_positive")
            if judged
            else None,
            analysis={
                "reason": reason,
                "analysis": {
                    "verdict": "true_positive",
                    "confidence": "high",
                    "reachable": "yes",
                    "exploitable": "yes",
                    "reasoning": f"{reason}\n\nThe value comes from the request and isn't checked on the way.",
                    "evidence": [
                        {"path": where, "line": 12 + i, "note": "Where the value is used"}
                    ],
                    "fix_strategy": "Pass the value as a parameter.",
                },
                "challenge": None,
            }
            if judged
            else None,
            cost_usd=Decimal("0.42") if judged else Decimal(0),
            first_seen_at=first,
            last_seen_at=run.created_at,
            status_since=run.created_at - timedelta(days=3),
        )
        if status == "proposed":
            finding.item_kind, finding.item_number, finding.item_state = "pull_request", 48, "open"
            finding.item_url = f"https://github.com/{repository.full_name}/pull/48"
        yield finding


def _events(finding, run):  # type: ignore[no-untyped-def]
    yield FindingEvent(
        finding_id=finding.id, at=finding.first_seen_at, status=FindingStatus.PENDING, reason=""
    )
    if finding.status != FindingStatus.PENDING:
        yield FindingEvent(
            finding_id=finding.id,
            run_id=run.id,
            at=finding.status_since,
            status=finding.status,
            reason=finding.reason,
        )


async def main() -> None:
    engine = create_engine(get_settings().database_url)
    await fill(create_sessions(engine))
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
