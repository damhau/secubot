import { useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"

import { type Schema, api } from "@/api/client"
import { useCanChange } from "@/hooks/use-session"
import { count, dateText, money, onWhen } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { Button } from "./button"
import { Dot, ModeTag } from "./labels"
import { Panel, Problem } from "./layout"

type Detail = Schema["RepositoryDetail"]

export function RunPanel({ run }: { run: Schema["RunOut"] | null }) {
  if (run?.status === "waiting" || run?.status === "running") {
    return (
      <Panel role="status" className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div>
          <strong className="flex items-center gap-2">
            <Dot className="bg-unknown" />
            {run.status === "waiting" ? "A scan starts in a moment" : "A scan is running"}
          </strong>
          <p className="text-quiet">
            Asked for {onWhen(run.created_at)}
            {run.requested_by && ` by ${run.requested_by}`}. You can leave this page.
          </p>
        </div>
        {run.url && (
          <Button asChild>
            <a href={run.url}>Follow it on GitHub</a>
          </Button>
        )}
      </Panel>
    )
  }
  if (run?.status === "failed") {
    return (
      <Panel className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div>
          <strong className="flex items-center gap-2">
            <Dot className="bg-attention" />
            The last scan failed
          </strong>
          <p className="whitespace-pre-line text-quiet">{run.error}</p>
        </div>
        <Button asChild>
          <Link to="/runs/$id" params={{ id: String(run.id) }}>
            See the scan
          </Link>
        </Button>
      </Panel>
    )
  }
  return null
}

export function ModePanel({ repository: r }: { repository: Detail }) {
  const canChange = useCanChange()
  const queries = useQueryClient()
  const change = api.useMutation("put", "/api/v1/repositories/{owner}/{name}/mode", {
    onSuccess: () => queries.invalidateQueries(),
  })
  const name = shortName(r.full_name)
  const params = { path: { owner: r.full_name.split("/")[0]!, name } }
  const central = r.origin === "central"

  if (r.mode === "live") {
    return (
      <Panel className="flex flex-wrap items-center justify-between gap-x-8 gap-y-3">
        <div className="flex flex-col gap-1">
          <h2 className="flex items-center gap-2">
            <ModeTag repository={r} />
            {r.state === "paused" ? "No scan starts" : "Scans can open pull requests and issues"}
          </h2>
          <p className="text-quiet">
            {r.state === "paused"
              ? "Resume them under “Schedule and limits”."
              : r.next_scan
                ? `The next one is ${onWhen(r.next_scan)}. Nothing is merged automatically.`
                : "Nothing is merged automatically."}
          </p>
          <Problem error={change.error} />
        </div>
        {canChange && central && (
          <Button disabled={change.isPending} onClick={() => change.mutate({ params, body: { mode: "dry_run" } })}>
            Return to dry run
          </Button>
        )}
      </Panel>
    )
  }

  const first = !r.last_run?.has_findings
  const fixes =
    r.max_prs === 0
      ? "opens no pull requests, because the configuration allows none"
      : `opens up to ${count(r.max_prs, "fix", "fixes")} as draft pull requests`
  return (
    <Panel className="flex flex-wrap items-center justify-between gap-x-8 gap-y-3">
      <div className="flex max-w-[84ch] flex-[1_1_26rem] flex-col gap-1">
        <h2 className="flex items-center gap-2">
          <ModeTag repository={r} />
          Nothing is opened on GitHub yet
        </h2>
        <p className="text-quiet">
          When it goes live, each scan {fixes}, opens an issue for a confirmed finding that Claude can’t
          fix, and remembers what was dismissed. Nothing is merged automatically.
          {r.config.draft && r.config.text && " secubot’s configuration is proposed in a pull request right away."}
        </p>
        {r.cost_usd > 0 && (
          <p className="text-quiet">
            Until then every scan analyses the same findings again. That has cost {money(r.cost_usd)} since{" "}
            {dateText(r.connected_at)}.
          </p>
        )}
        {!central && (
          <p>
            To go live, remove <code>dry-run: true</code> from its secubot workflow on GitHub.
          </p>
        )}
        <Problem error={change.error} />
      </div>
      {central && canChange && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {first && <span className="text-xs text-quiet">Review a first scan before you go live.</span>}
          <Button
            look="primary"
            disabled={change.isPending || first}
            onClick={() => change.mutate({ params, body: { mode: "live" } })}
          >
            {change.isPending ? "Going live…" : "Go live"}
          </Button>
        </div>
      )}
    </Panel>
  )
}
