import { useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"

import { type Schema, api } from "@/api/client"
import { useCanChange } from "@/hooks/use-session"
import { count, dateText, daysBetween, money, onWhen } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { Button } from "./button"
import { Panel, Problem } from "./layout"

type Detail = Schema["RepositoryDetail"]

export function RunPanel({ run }: { run: Schema["RunOut"] | null }) {
  if (run?.status === "waiting" || run?.status === "running") {
    return (
      <Panel role="status" className="flex flex-wrap items-center justify-between gap-4 border-l-4 border-unknown">
        <div>
          <strong className="text-unknown">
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
      <Panel className="flex flex-wrap items-center justify-between gap-4 border-l-4 border-attention">
        <div>
          <strong className="text-attention">The last scan failed</strong>
          <p>{run.error}</p>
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
      <Panel className="flex flex-wrap items-center justify-between gap-x-8 gap-y-4">
        <div className="flex flex-col gap-1.5">
          <h2 className="text-[1.6rem] text-petrol">Live</h2>
          <p>
            {r.state === "paused"
              ? "Its scans are paused."
              : r.next_scan
                ? `The next scan is ${onWhen(r.next_scan)}. It can open pull requests and issues on ${name}.`
                : `Its scans can open pull requests and issues on ${name}.`}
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

  const days = daysBetween(new Date(r.connected_at), new Date())
  const first = !r.last_run?.has_findings
  return (
    <Panel className="flex flex-wrap items-start gap-x-12 gap-y-6">
      <div className="flex flex-[1_1_20rem] flex-col gap-2.5">
        <h2 className="text-[1.6rem] text-attention">
          {days > 0 ? `Dry run for ${count(days, "day")}` : "Dry run"}
        </h2>
        <p className="max-w-[52ch]">
          Nothing is opened on GitHub. A dry run saves no decisions either, so every scan analyses the
          same findings again.
          {r.cost_usd > 0 && ` That has cost ${money(r.cost_usd)} since ${dateText(r.connected_at)}.`}
        </p>
      </div>
      <div className="flex flex-[1_1_26rem] flex-col gap-3">
        <h3 className="font-semibold">What live scans will do</h3>
        <ul className="flex list-disc flex-col gap-1.5 pl-5">
          <li>
            {r.max_prs === 0
              ? "Open no pull requests, because the configuration allows none"
              : `Try up to ${count(r.max_prs, "fix", "fixes")} each and open them as draft pull requests, never merged automatically`}
          </li>
          <li>Open an issue for a confirmed finding that Claude can’t fix</li>
          <li>Remember what Claude dismissed, so it isn’t paid for twice</li>
          {r.config.draft && r.config.text && <li>Propose secubot’s configuration in a pull request, right away</li>}
        </ul>
        <Problem error={change.error} />
        {!central ? (
          <p className="text-quiet">
            To go live, remove <code>dry-run: true</code> from its secubot workflow on GitHub.
          </p>
        ) : (
          canChange && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <Button
                look="urgent"
                disabled={change.isPending || first}
                onClick={() => change.mutate({ params, body: { mode: "live" } })}
              >
                {change.isPending ? "Going live…" : "Go live"}
              </Button>
              {first && <span className="text-quiet">Review a first scan before you go live.</span>}
            </div>
          )
        )}
      </div>
    </Panel>
  )
}
