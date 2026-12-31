import { Link, createFileRoute } from "@tanstack/react-router"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { RepositoryLink } from "@/components/finding-table"
import { Failed, Loading, Page, Panel, Problem, Section, Table } from "@/components/layout"
import { Prose } from "@/components/prose"
import { STATUS } from "@/lib/findings"
import { capital, count, duration, money, onWhen, when } from "@/lib/format"
import { shortName } from "@/lib/repositories"

export const Route = createFileRoute("/runs/$id")({ component: RunPage })

type Run = Schema["RunDetail"]

const WHY: Record<string, string> = {
  schedule: "Started by the schedule",
  manual: "Started by hand",
  connected: "The first scan, started when it was connected",
}

function headline(run: Run): string {
  const name = shortName(run.repository)
  const texts = {
    waiting: `A scan of ${name} starts in a moment`,
    running: `A scan of ${name} is running`,
    succeeded: `Scan of ${name}, ${when(run.created_at)}`,
    failed: `A scan of ${name} failed`,
  }
  return texts[run.status]
}

function RunPage() {
  const run_id = Number(Route.useParams().id)
  const found = api.useQuery(
    "get",
    "/api/v1/runs/{run_id}",
    { params: { path: { run_id } } },
    { refetchInterval: (q) => (q.state.data?.finished_at ? false : 5_000) },
  )
  if (found.isPending) return <Loading what="the scan" />
  if (found.error) return <Failed error={found.error} title="This scan can’t be shown" />
  const run = found.data
  const facts = [
    `${WHY[run.trigger] ?? "Started"}${run.requested_by ? ` by ${run.requested_by}` : ""} ${onWhen(run.created_at)}`,
    run.dry_run === null ? "" : run.dry_run ? "Dry run, so nothing was opened on GitHub" : "Live",
    run.started_at && run.finished_at ? `Took ${duration(run.started_at, run.finished_at)}` : "",
    run.finished_at ? `Cost ${money(run.cost_usd)}` : "",
  ].filter(Boolean)
  return (
    <Page>
      <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="flex max-w-[60rem] flex-col gap-2">
          <span className="py-1.5">
            <RepositoryLink fullName={run.repository} />
          </span>
          <h1 className="text-[2.1rem]">{headline(run)}</h1>
          <p className="text-quiet">{facts.join(". ")}.</p>
        </div>
        {run.url && (
          <Button asChild>
            <a href={run.url}>See its log on GitHub</a>
          </Button>
        )}
      </div>
      {run.error && (
        <Panel>
          <Problem error={new Error(run.error)} />
        </Panel>
      )}
      {run.has_findings && <Changes run={run} />}
      <Scanners scanners={run.scanners} />
    </Page>
  )
}

function Changes({ run }: { run: Run }) {
  const left = run.excluded > 0 && `${count(run.excluded, "finding")} left out by the configuration.`
  if (run.changes.length === 0) {
    return (
      <Section title="What this scan changed" note={left}>
        <Panel>Nothing. Every finding was known already.</Panel>
      </Section>
    )
  }
  return (
    <Section title="What this scan changed" note={left}>
      <Table>
        <thead>
          <tr>
            <th scope="col" className="w-[40%]">
              Finding
            </th>
            <th scope="col">Severity</th>
            <th scope="col">Now</th>
            <th scope="col" className="w-[32%]">
              Why
            </th>
          </tr>
        </thead>
        <tbody>
          {run.changes.map((c) => (
            <tr key={c.finding_id}>
              <th scope="row">
                <Link
                  to="/findings/$id"
                  params={{ id: String(c.finding_id) }}
                  className="font-semibold wrap-anywhere"
                >
                  {c.title}
                </Link>
                <br />
                <code className="text-quiet">{c.path}</code>
              </th>
              <td>{capital(c.severity)}</td>
              <td>
                <strong className={STATUS[c.status].tone}>{STATUS[c.status].label}</strong>
              </td>
              <td className="text-sm">
                <Prose text={c.reason} />
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Section>
  )
}

const RESULTS: Record<string, string> = { ok: "Worked", failed: "Failed", skipped: "Not needed" }

function Scanners({ scanners }: { scanners: Record<string, string> }) {
  const found = Object.entries(scanners).sort()
  if (found.length === 0) return null
  return (
    <Section title="Scanners">
      <Panel className="py-3">
        <ul className="grid gap-x-10 sm:grid-cols-2 lg:grid-cols-3">
          {found.map(([name, result]) => (
            <li key={name} className="flex justify-between gap-4 py-2">
              {name}
              <span className={result === "failed" ? "font-semibold text-attention" : "text-quiet"}>
                {RESULTS[result] ?? result}
              </span>
            </li>
          ))}
        </ul>
      </Panel>
    </Section>
  )
}
