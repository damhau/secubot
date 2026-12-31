import { useQueryClient } from "@tanstack/react-query"
import { Link, createFileRoute } from "@tanstack/react-router"
import { type ReactNode, useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { DismissDialog } from "@/components/dismiss-dialog"
import { RepositoryLink } from "@/components/finding-table"
import { Failed, Loading, Page, Panel, Problem } from "@/components/layout"
import { Prose } from "@/components/prose"
import { useCanChange } from "@/hooks/use-session"
import { STATUS, nextStep } from "@/lib/findings"
import { capital, money, when } from "@/lib/format"

export const Route = createFileRoute("/findings/$id")({ component: FindingPage })

type Detail = Schema["FindingDetail"]

const codeUrl = (f: Detail, path: string, line?: number | null) =>
  `https://github.com/${f.repository}/blob/${encodeURIComponent(f.default_branch)}/${path
    .split("/")
    .map(encodeURIComponent)
    .join("/")}${line ? `#L${line}` : ""}`

function FindingPage() {
  const finding_id = Number(Route.useParams().id)
  const found = api.useQuery("get", "/api/v1/findings/{finding_id}", { params: { path: { finding_id } } })
  if (found.isPending) return <Loading what="the finding" />
  if (found.error) return <Failed error={found.error} title="This finding can’t be shown" />
  const f = found.data
  const status = STATUS[f.status]
  return (
    <Page>
      <div className="flex flex-col gap-2">
        <Link to="/findings" search={{ repository: f.repository }} className="self-start py-1.5">
          All findings of this repository
        </Link>
        <h1 className="text-[2.1rem] wrap-anywhere">{f.title}</h1>
        <p className="text-lg">
          <strong className={status.tone}>{status.label}</strong>. {capital(f.severity)} severity, in{" "}
          <RepositoryLink fullName={f.repository} />.
        </p>
      </div>
      <div className="flex flex-wrap items-start gap-8">
        <div className="flex min-w-0 flex-[999_1_34rem] flex-col gap-6">
          <Conclusion finding={f} />
          <History events={f.events} />
        </div>
        <Panel className="flex-[1_1_18rem]">
          <Facts finding={f} />
        </Panel>
      </div>
    </Page>
  )
}

function Conclusion({ finding: f }: { finding: Detail }) {
  const canChange = useCanChange()
  const queries = useQueryClient()
  const [dismissing, setDismissing] = useState(false)
  const reopen = api.useMutation("post", "/api/v1/findings/reopen", {
    onSuccess: () => queries.invalidateQueries(),
  })
  const j = f.judgement
  const open = f.item_state === "open"
  const next = nextStep(f)
  return (
    <Panel className="flex flex-col gap-5">
      {f.reason && !j?.reasoning.startsWith(f.reason) && <Prose text={f.reason} className="text-lg" />}
      {next !== f.reason && (
        <p>
          <strong>What’s next:</strong> {next}
        </p>
      )}
      <Problem error={reopen.error} />
      <div className="flex flex-wrap gap-3">
        {f.item_url && (
          <Button asChild look={open ? "primary" : "outline"}>
            <a href={f.item_url}>
              Open {f.item_kind === "issue" ? "issue" : "pull request"} #{f.item_number}
              {f.item_state !== "open" && ` (${f.item_state})`}
            </a>
          </Button>
        )}
        {canChange && !open && ["confirmed", "proposed", "pending", "waiting"].includes(f.status) && (
          <Button onClick={() => setDismissing(true)}>Dismiss</Button>
        )}
        {canChange && f.status === "dismissed" && (
          <Button disabled={reopen.isPending} onClick={() => reopen.mutate({ body: { ids: [f.id] } })}>
            Analyse it again
          </Button>
        )}
      </div>
      {j && (
        <div className="flex flex-col gap-4 border-t pt-5">
          <h2>What Claude found</h2>
          <Prose text={j.reasoning} />
          {j.evidence.length > 0 && (
            <ul className="flex flex-col gap-2">
              {j.evidence.map((e, i) => (
                <li key={i}>
                  <a href={codeUrl(f, e.path, e.line)}>
                    <code>
                      {e.path}
                      {e.line && `:${e.line}`}
                    </code>
                  </a>
                  <br />
                  <span className="text-quiet">{e.note}</span>
                </li>
              ))}
            </ul>
          )}
          {j.fix_strategy && (
            <div>
              <h3 className="font-semibold">How to fix it</h3>
              <Prose text={j.fix_strategy} />
            </div>
          )}
          {j.challenge && (
            <div>
              <h3 className="font-semibold">
                {j.challenge_holds ? "A second look disagreed" : "A second look agreed"}
              </h3>
              <Prose text={j.challenge} />
            </div>
          )}
        </div>
      )}
      {dismissing && (
        <DismissDialog
          ids={[f.id]}
          title={f.title}
          repository={f.repository}
          onClose={() => setDismissing(false)}
        />
      )}
    </Panel>
  )
}

function History({ events }: { events: Detail["events"] }) {
  return (
    <Panel className="flex flex-col gap-3">
      <h2>History</h2>
      <ol className="flex flex-col">
        {events.map((e, i) => (
          <li key={i} className="flex flex-wrap gap-x-5 gap-y-1 border-t py-3 first:border-t-0">
            <span className="w-44 text-quiet">{capital(when(e.at))}</span>
            <span className="flex-[1_1_20rem]">
              <strong>{STATUS[e.status].label}</strong>
              {e.actor && ` by ${e.actor}`}
              {e.reason && <Prose text={e.reason} className="text-quiet" />}
            </span>
            {e.run_id && (
              <Link to="/runs/$id" params={{ id: String(e.run_id) }}>
                Scan
              </Link>
            )}
          </li>
        ))}
      </ol>
    </Panel>
  )
}

function Facts({ finding: f }: { finding: Detail }) {
  const rows: [string, ReactNode][] = [
    [
      "Where",
      f.path && (
        <a href={codeUrl(f, f.path, f.line)}>
          <code>
            {f.path}
            {f.line && `:${f.line}`}
          </code>
        </a>
      ),
    ],
    ["Package", f.package && `${f.package} ${f.installed_version ?? ""}`],
    ["Fixed in", f.package && (f.fixed_version || "No version yet")],
    ["Found by", f.tools.join(", ")],
    ["Rules", f.rules.length > 0 && <code>{f.rules.join(", ")}</code>],
    ["Places", f.places > 1 && f.places],
    ["Part", f.instance.replace(/^-/, "")],
    ["Claude’s confidence", f.judgement && capital(f.judgement.confidence)],
    ["Cost of the analysis", f.cost_usd > 0 && money(f.cost_usd)],
    ["First seen", capital(when(f.first_seen_at))],
    ["Last seen", capital(when(f.last_seen_at))],
  ]
  return (
    <dl className="flex flex-col gap-3.5">
      {rows
        .filter(([, value]) => value)
        .map(([name, value]) => (
          <div key={name}>
            <dt className="text-sm font-semibold text-quiet">{name}</dt>
            <dd className="wrap-anywhere">{value}</dd>
          </div>
        ))}
    </dl>
  )
}
