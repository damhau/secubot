"""Publish: the only step that holds write permissions.

It never runs repository code and never talks to the model. It reads the artifacts of the
previous jobs, re-validates every patch (the fix job is untrusted from here), and then
creates branches, draft PRs and issues with `git`/`gh`, and updates the state branch.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from secubot import render
from secubot.config import SecfixConfig, Suppression
from secubot.fix import FixResult
from secubot.models import ScanReport
from secubot.patch import validate_patch
from secubot.state import (
    ISSUE_TITLE_RE,
    STATE_BRANCH,
    STATE_FILE,
    Resolved,
    Selection,
    dump_state_suppressions,
    parse_state_suppressions,
    waits_for_upstream,
)
from secubot.triage import TriageResult

LABEL_COLOR = "B60205"
STATE_README = """# secubot state

This orphan branch is written by the secubot publish job. `suppressions.yml` lists
findings that triage and the adversarial review agreed are false positives, and (with
`source: upstream`) dependency findings that no released version fixes yet: these lapse as
soon as a scanner reports a fixed version. Every entry has a reason and an expiry date;
expired entries are dropped and re-triaged.

Delete an entry (or this branch) to force re-triage. Permanent suppressions belong in
`.secfix.yml` on the default branch, where they are code-reviewed.
"""


class PublishError(RuntimeError):
    pass


@dataclass
class Runner:
    """git/gh runner. In dry-run mode, mutating commands are recorded and skipped."""

    cwd: Path
    dry_run: bool = False
    calls: list[list[str]] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)

    def run(
        self, *cmd: str, input: str | None = None, check: bool = True, mutating: bool = False
    ) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if self.dry_run and mutating:
            return subprocess.CompletedProcess(list(cmd), 0, "", "")
        proc = subprocess.run(
            list(cmd),
            cwd=self.cwd,
            input=input,
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, **self.env},
        )
        if check and proc.returncode != 0:
            raise PublishError(f"{' '.join(cmd[:3])} failed: {proc.stderr.strip()[-800:]}")
        return proc

    def git(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return self.run("git", "-c", "core.hooksPath=/dev/null", *args, **kw)

    def gh(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return self.run("gh", *args, **kw)


@dataclass
class Inputs:
    report: ScanReport
    triage: dict[str, TriageResult]
    fixes: dict[str, FixResult]
    patches: dict[str, str]
    ignored: list[str] = field(default_factory=list)
    rejected: dict[str, str] = field(default_factory=dict)
    """Clusters triaged as fix whose fix result was refused, and why."""
    resolved: list[Resolved] = field(default_factory=list)
    """Open secubot issues/PRs whose finding the scan no longer reports (auto-close)."""


CLUSTER_ID_RE = re.compile(r"[0-9a-f]{12}")
BLOCKED = {"failed", "blocked"}


def load_inputs(scan_dir: Path, triage_dir: Path | None, fix_dir: Path | None) -> Inputs:
    """Load job artifacts. Fix artifacts come from jobs that ran repository code, so they are
    only accepted for clusters this run scanned and triaged as `fix`."""
    report = ScanReport.model_validate_json((scan_dir / "report.json").read_text())
    known = {c.id for c in report.clusters}
    ignored: list[str] = []
    triage: dict[str, TriageResult] = {}
    if triage_dir and (triage_dir / "triage.json").is_file():
        for item in json.loads((triage_dir / "triage.json").read_text()):
            t = TriageResult.model_validate(item)
            if t.cluster_id in known:
                triage[t.cluster_id] = t
            else:
                ignored.append(f"triage result for unknown cluster {t.cluster_id[:40]!r}")
    fixes: dict[str, FixResult] = {}
    patches: dict[str, str] = {}
    rejected: dict[str, str] = {}
    if fix_dir and fix_dir.is_dir():
        for result_file in sorted(fix_dir.glob("**/result.json")):
            r = FixResult.model_validate_json(result_file.read_text())
            cid = r.cluster_id
            t = triage.get(cid)
            if not CLUSTER_ID_RE.fullmatch(cid) or t is None or t.action != "fix":
                ignored.append(f"fix result for a cluster not triaged as fix: {cid[:40]!r}")
                continue
            if result_file.parent == fix_dir:
                why = "not in its own artifact directory, so its fix job can't be identified"
            elif not result_file.parent.name.endswith(f"-fix-{cid}"):
                why = f"in artifact {result_file.parent.name[:60]!r}, not the one for {cid}"
            elif cid in fixes:
                why = "duplicate"
            else:
                why = ""
            if why:
                ignored.append(f"fix result {cid}: {why}")
                rejected.setdefault(cid, why)
                continue
            fixes[cid] = r
            patch = result_file.parent / "patch.diff"
            if patch.is_file():
                patches[cid] = patch.read_text()
    for cid in fixes:
        rejected.pop(cid, None)
    resolved: list[Resolved] = []
    if (scan_dir / "selection.json").is_file():
        selection = Selection.model_validate_json((scan_dir / "selection.json").read_text())
        resolved = [
            r
            for r in selection.resolved
            if CLUSTER_ID_RE.fullmatch(r.cluster_id) and r.cluster_id not in known
        ]
    return Inputs(report, triage, fixes, patches, ignored, rejected, resolved)


@dataclass
class Publisher:
    runner: Runner
    cfg: SecfixConfig
    inputs: Inputs
    base_branch: str
    server: str = ""
    repo: str = ""
    run_id: str = ""
    run_url: str = ""
    """Where to read about this run, when that isn't a workflow run of `repo`."""
    instance: str = ""
    git_name: str = "github-actions[bot]"
    git_email: str = "41898282+github-actions[bot]@users.noreply.github.com"
    actions: list[dict] = field(default_factory=list)

    # -- helpers --------------------------------------------------------------------------

    def _record(self, kind: str, cluster_id: str, **extra) -> None:
        self.actions.append({"type": kind, "cluster_id": cluster_id, **extra})

    def _ident_env(self) -> dict[str, str]:
        return {
            "GIT_AUTHOR_NAME": self.git_name,
            "GIT_AUTHOR_EMAIL": self.git_email,
            "GIT_COMMITTER_NAME": self.git_name,
            "GIT_COMMITTER_EMAIL": self.git_email,
        }

    def _remote_branch_exists(self, branch: str) -> bool:
        proc = self.runner.git(
            "ls-remote", "--exit-code", "--heads", "origin", f"refs/heads/{branch}", check=False
        )
        return proc.returncode == 0

    def _open_issue_exists(self, cluster_id: str) -> str | None:
        proc = self.runner.gh(
            "issue",
            "list",
            "--state",
            "open",
            "--search",
            f"secfix:{cluster_id} in:title",
            "--json",
            "number,title,url",
            "--limit",
            "20",
            check=False,
        )
        try:
            items = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            return None
        for item in items:
            m = ISSUE_TITLE_RE.search(item.get("title", ""))
            if m and m.group(1) == cluster_id:
                return item.get("url", "")
        return None

    def ensure_labels(self) -> None:
        for label in self.cfg.labels:
            self.runner.gh(
                "label",
                "create",
                label,
                "--color",
                LABEL_COLOR,
                "--description",
                "Opened by secubot",
                check=False,
                mutating=True,
            )

    # -- PRs ------------------------------------------------------------------------------

    def open_pr(self, cluster_id: str) -> None:
        report, cfg = self.inputs.report, self.cfg
        cluster = report.cluster(cluster_id)
        fix = self.inputs.fixes[cluster_id]
        diff = self.inputs.patches.get(cluster_id, "")
        problems = validate_patch(diff, cluster, cfg)
        if problems:
            # The fix job claimed success but the patch breaks policy: never push it.
            self._record("rejected", cluster_id, detail="; ".join(problems)[:1000])
            self.open_issue(
                cluster_id,
                "the proposed patch failed publish-time validation: " + "; ".join(problems)[:600],
                fix=fix,
            )
            return
        branch = cluster.branch
        if self._remote_branch_exists(branch):
            self._record("skipped", cluster_id, detail=f"{branch} already exists")
            return
        if not report.base_sha:
            raise PublishError("report.json has no base_sha")

        r = self.runner
        r.git("checkout", "-q", "--detach", report.base_sha)
        with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False) as fh:
            fh.write(diff)
            patch_file = fh.name
        try:
            r.git("apply", "--check", "--whitespace=nowarn", patch_file)
            r.git("apply", "--index", "--whitespace=nowarn", patch_file)
        finally:
            os.unlink(patch_file)
        message = (
            f"{render.pr_title(cluster)}\n\n"
            f"Automated fix for secubot cluster {cluster.id}.\n"
            f"Finding: {', '.join(cluster.vuln_ids or cluster.cwes or cluster.rule_ids)[:200]}\n"
            f"Verified by: build, tests, re-scan ({', '.join(cluster.tools)}).\n"
        )
        r.env.update(self._ident_env())
        r.git("-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", message)
        r.git("push", "origin", f"HEAD:refs/heads/{branch}", mutating=True)
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write(
                render.pr_body(
                    cluster,
                    self.inputs.triage.get(cluster_id),
                    fix,
                    cfg.models.fix,
                    self.server,
                    self.repo,
                    self.run_id,
                    instance=self.instance,
                    run_url=self.run_url,
                )
            )
            body_file = fh.name
        try:
            args = [
                "pr",
                "create",
                "--draft",
                "--base",
                self.base_branch,
                "--head",
                branch,
                "--title",
                render.pr_title(cluster),
                "--body-file",
                body_file,
            ]
            for label in cfg.labels:
                args += ["--label", label]
            proc = r.gh(*args, mutating=True)
        finally:
            os.unlink(body_file)
        r.git("checkout", "-q", "--detach", report.base_sha)
        self._record("pull_request", cluster_id, url=proc.stdout.strip(), branch=branch)

    # -- issues ---------------------------------------------------------------------------

    def open_issue(self, cluster_id: str, reason: str, fix: FixResult | None = None) -> None:
        cluster = self.inputs.report.cluster(cluster_id)
        existing = self._open_issue_exists(cluster_id)
        if existing:
            self._record("skipped", cluster_id, detail=f"issue already open: {existing}")
            return
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write(
                render.issue_body(
                    cluster,
                    reason,
                    self.inputs.triage.get(cluster_id),
                    fix,
                    self.cfg.models.triage,
                    self.server,
                    self.repo,
                    self.run_id,
                    dismissed_ttl_days=self.cfg.policy.dismissed_ttl_days,
                    instance=self.instance,
                    run_url=self.run_url,
                )
            )
            body_file = fh.name
        try:
            args = [
                "issue",
                "create",
                "--title",
                render.issue_title(cluster),
                "--body-file",
                body_file,
            ]
            for label in self.cfg.labels:
                args += ["--label", label]
            proc = self.runner.gh(*args, mutating=True)
        finally:
            os.unlink(body_file)
        self._record("issue", cluster_id, url=proc.stdout.strip(), detail=reason[:300])

    # -- auto-close -----------------------------------------------------------------------

    def close_resolved(self) -> None:
        for item in self.inputs.resolved:
            try:
                self._close_resolved(item)
            except PublishError as exc:
                detail = f"closing {item.item} #{item.number}: {exc}"[:500]
                self._record("error", item.cluster_id, detail=detail)

    def _close_resolved(self, item: Resolved) -> None:
        """Close one issue/PR after checking it again: still open, ours, not a secret."""
        noun = "pr" if item.item == "pull_request" else "issue"
        ref = f"{item.item} #{item.number}"
        proc = self.runner.gh(noun, "view", str(item.number), "--json", "state,body", check=False)
        try:
            live = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            live = {}
        if proc.returncode != 0 or str(live.get("state", "")).upper() != "OPEN":
            self._record("skipped", item.cluster_id, detail=f"{ref} is no longer open")
            return
        marker = render.body_marker(str(live.get("body") or "")) or {}
        if marker and marker["cluster"] != item.cluster_id:
            self._record("skipped", item.cluster_id, detail=f"{ref} body names another cluster")
            return
        if marker.get("instance", "") != self.instance:
            owner = marker.get("instance") or "the default instance"
            self._record("skipped", item.cluster_id, detail=f"{ref} belongs to {owner}")
            return
        info = {"item": item.item, "number": item.number, "title": item.title, "url": item.url}
        if marker.get("kind") == "secret":
            # Gone from the code is not the same as revoked: a human closes these.
            self._record("kept_open", item.cluster_id, detail="secret finding", **info)
            return
        comment = render.resolved_comment(
            item.item,
            self.inputs.report.base_sha,
            self.base_branch,
            self.server,
            self.repo,
            self.run_id,
            self.run_url,
        )
        if item.item == "pull_request":
            self.runner.gh("pr", "close", str(item.number), "--comment", comment, mutating=True)
            branch = f"secfix/{item.cluster_id}"
            deleted = self.runner.git(
                "push", "origin", "--delete", f"refs/heads/{branch}", check=False, mutating=True
            )
            if deleted.returncode != 0:
                info["detail_branch"] = f"{branch} not deleted: {deleted.stderr.strip()[-200:]}"
        else:
            self.runner.gh(
                "issue",
                "close",
                str(item.number),
                "--reason",
                "completed",
                "--comment",
                comment,
                mutating=True,
            )
        self._record("closed", item.cluster_id, detail="no longer reported", **info)

    # -- state branch ---------------------------------------------------------------------

    def update_state(self, new: list[Suppression], today: dt.date, attempts: int = 2) -> None:
        r = self.runner
        for attempt in range(attempts):
            head = r.git(
                "ls-remote", "--heads", "origin", f"refs/heads/{STATE_BRANCH}", check=False
            ).stdout.split()
            parent = head[0] if head else None
            existing: list[Suppression] = []
            if parent:
                r.git("fetch", "-q", "--depth=1", "origin", f"refs/heads/{STATE_BRANCH}")
                shown = r.git("show", f"{parent}:{STATE_FILE}", check=False)
                existing = parse_state_suppressions(shown.stdout) if shown.returncode == 0 else []
            merged: dict[tuple, Suppression] = {}
            for s in [*existing, *new]:
                if s.active(today):
                    merged[(s.id, s.rule, s.path)] = s
            items = sorted(merged.values(), key=lambda s: (str(s.expires), s.id or ""))
            unchanged = items == sorted(existing, key=lambda s: (str(s.expires), s.id or ""))
            if unchanged and (parent or not items):
                return  # nothing to record
            blob = r.git(
                "hash-object", "-w", "--stdin", input=dump_state_suppressions(items)
            ).stdout.strip()
            readme = r.git("hash-object", "-w", "--stdin", input=STATE_README).stdout.strip()
            tree = r.git(
                "mktree",
                input=f"100644 blob {readme}\tREADME.md\n100644 blob {blob}\t{STATE_FILE}\n",
            ).stdout.strip()
            r.env.update(self._ident_env())
            commit_args = [
                "commit-tree",
                tree,
                "-m",
                f"secubot: {len(new)} new entr{'y' if len(new) == 1 else 'ies'}, "
                f"{len(items)} active",
            ]
            if parent:
                commit_args += ["-p", parent]
            commit = r.git(*commit_args).stdout.strip()
            pushed = r.git(
                "push", "origin", f"{commit}:refs/heads/{STATE_BRANCH}", check=False, mutating=True
            )
            if pushed.returncode == 0:
                self._record("state", "-", detail=f"{len(new)} new, {len(items)} active")
                return
            if attempt == attempts - 1:
                raise PublishError(f"could not update {STATE_BRANCH}: {pushed.stderr[-300:]}")

    # -- orchestration --------------------------------------------------------------------

    def _upstream_wait(self, cluster_id: str) -> str | None:
        """Why a finding that would become an issue waits for an upstream fix instead."""
        if not waits_for_upstream(self.inputs.report.cluster(cluster_id)):
            return None
        fix = self.inputs.fixes.get(cluster_id)
        if fix is not None:
            return f"automatic fix {fix.status}: {fix.reason}" if fix.status in BLOCKED else None
        t = self.inputs.triage.get(cluster_id)
        if t is None or t.action != "issue":
            return None
        if any(p is not None and p.injection_suspected for p in (t.analysis, t.challenge)):
            return None  # suspicious repository content is a human's business either way
        return t.reason

    def _waiting(self, today: dt.date) -> dict[str, Suppression]:
        out: dict[str, Suppression] = {}
        for cid in {*self.inputs.fixes, *self.inputs.triage}:
            why = self._upstream_wait(cid)
            if why is None:
                continue
            out[cid] = Suppression(
                id=cid,
                reason=f"secubot: no released version fixes this yet. {why}"[:500],
                expires=today + dt.timedelta(days=self.cfg.policy.upstream_recheck_days),
                created=today,
                source="upstream",
            )
            self._record("waiting", cid, detail=why[:300])
        return out

    def run(self, today: dt.date | None = None) -> list[dict]:
        today = today or dt.date.today()
        inputs, cfg = self.inputs, self.cfg
        for why in inputs.ignored:
            self._record("ignored", "-", detail=why)
        if inputs.triage or inputs.fixes:
            self.ensure_labels()

        suppressions = [
            t.suppression
            for t in inputs.triage.values()
            if t.action == "suppress" and t.suppression is not None
        ]
        for t in inputs.triage.values():
            if t.action == "suppress":
                self._record("suppressed", t.cluster_id, detail=t.reason)
        waiting = self._waiting(today)
        self.update_state([*suppressions, *waiting.values()], today)

        prs = 0
        for cid, fix in inputs.fixes.items():
            try:
                if fix.status == "fixed":
                    if prs >= cfg.policy.max_prs:
                        self._record("skipped", cid, detail="over policy.max_prs")
                        continue
                    self.open_pr(cid)
                    prs += 1
                elif fix.status in BLOCKED:
                    if cid not in waiting:
                        self.open_issue(cid, f"automatic fix {fix.status}: {fix.reason}", fix=fix)
                else:
                    self._record("retry", cid, detail=f"fix error, retried next run: {fix.reason}")
            except (PublishError, KeyError) as exc:
                self._record("error", cid, detail=str(exc)[:500])

        for cid, t in inputs.triage.items():
            try:
                if t.action == "issue":
                    if cid not in waiting:
                        self.open_issue(cid, t.reason)
                elif t.action == "error":
                    self._record("retry", cid, detail=f"triage error, retried next run: {t.error}")
                elif t.action == "fix" and cid in inputs.rejected:
                    detail = f"fix result rejected, retried next run: {inputs.rejected[cid]}"
                    self._record("error", cid, detail=detail)
                elif t.action == "fix" and cid not in inputs.fixes:
                    detail = "no fix result this run (over policy.max_prs, or the fix job failed)"
                    self._record("deferred", cid, detail=detail)
            except (PublishError, KeyError) as exc:
                self._record("error", cid, detail=str(exc)[:500])

        if cfg.policy.auto_close:
            self.close_resolved()
        return self.actions
