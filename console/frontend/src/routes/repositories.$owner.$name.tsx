import { useQueryClient } from "@tanstack/react-query"
import { Link, createFileRoute } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { ConfigDialog } from "@/components/config-dialog"
import { FindingTable } from "@/components/finding-table"
import { Failed, Figures, Loading, Page, Panel, Problem, Section, Table } from "@/components/layout"
import { ModePanel, RunPanel } from "@/components/mode-panel"
import { ScheduleDialog } from "@/components/schedule-dialog"
import { useCanChange } from "@/hooks/use-session"
import { configRows, setIn } from "@/lib/config"
import { openCount } from "@/lib/findings"
import { capital, count, duration, localTime, money, when } from "@/lib/format"
import { shortName } from "@/lib/repositories"

export const Route = createFileRoute("/repositories/$owner/$name")({ component: RepositoryPage })

const ROOT = "/api/v1/repositories/{owner}/{name}" as const
const isActive = (run?: Schema["RunOut"] | null) => run?.status === "waiting" || run?.status === "running"

function RepositoryPage() {
  const path = Route.useParams()
  const found = api.useQuery(
    "get",
    ROOT,
    { params: { path } },
    { refetchInterval: (q) => (isActive(q.state.data?.last_run) ? 5_000 : 60_000) },
  )
  if (found.isPending) return <Loading what={path.name} />
  if (found.error) return <Failed error={found.error} title={`${path.name} can’t be shown`} />
  return <Repository repository={found.data} />
}

function Repository({ repository: r }: { repository: Schema["RepositoryDetail"] }) {
  const path = Route.useParams()
  const canChange = useCanChange()
  const queries = useQueryClient()
  const scan = api.useMutation("post", `${ROOT}/scans`, { onSuccess: () => queries.invalidateQueries() })
  return (
    <Page
      title={path.name}
      crumbs={[
        <Link key="repositories" to="/">
          Repositories
        </Link>,
        path.owner,
      ]}
      note={`${r.private ? "Private" : "Public"} repository${r.language ? `, mostly ${r.language}` : ""}`}
      actions={
        <>
          <Button asChild>
            <a href={r.url}>Open on GitHub</a>
          </Button>
          {canChange && r.origin === "central" && r.state === "active" && (
            <Button
              disabled={scan.isPending || isActive(r.last_run)}
              onClick={() => scan.mutate({ params: { path } })}
            >
              Scan now
            </Button>
          )}
        </>
      }
    >
      <Problem error={scan.error} />
      {r.sync_error && (
        <Problem error={new Error(r.sync_error)} title={`The console can’t read ${path.name}`} />
      )}
      <RunPanel run={r.last_run} />
      <ModePanel repository={r} />
      <Numbers repository={r} />
      <Findings repository={r} />
      <Configuration repository={r} />
      <Scans repository={r} />
    </Page>
  )
}

function Numbers({ repository: r }: { repository: Schema["RepositoryDetail"] }) {
  const c = r.important
  const open = openCount(c)
  const run = r.last_run
  return (
    <Figures
      items={[
        {
          label: "Open, critical and high",
          value: open,
          note: `of ${open + c.waiting + c.dismissed + c.fixed} found`,
        },
        {
          label: "Confirmed",
          value: c.confirmed,
          note: c.proposed ? `${count(c.proposed, "other")} with a fix proposed` : "No fix is proposed",
        },
        {
          label: "Last scan",
          value: run ? capital(when(run.created_at)) : "None yet",
          note: run && (
            <>
              {RUN_STATUS[run.status]}
              {run.started_at && run.finished_at && ` after ${duration(run.started_at, run.finished_at)}`}
            </>
          ),
        },
        {
          label: "Cost this month",
          value: money(r.month_cost_usd),
          note: r.monthly_limit_usd === null ? "No monthly limit" : `of at most ${money(r.monthly_limit_usd)}`,
        },
      ]}
    />
  )
}

function Findings({ repository: r }: { repository: Schema["RepositoryDetail"] }) {
  const found = api.useQuery("get", "/api/v1/findings", {
    params: {
      query: {
        repository: r.full_name,
        status: ["confirmed", "proposed", "pending", "waiting", "dismissed"],
        severity: ["critical", "high"],
        limit: 15,
      },
    },
  })
  const others = r.findings.confirmed + r.findings.pending - r.important.confirmed - r.important.pending
  return (
    <Section
      title="Critical and high findings"
      note={
        r.findings.excluded > 0 &&
        `${count(r.findings.excluded, "finding")} of any severity left out by the configuration.`
      }
      aside={
        <Button asChild>
          <Link to="/findings" search={{ repository: r.full_name, severity: others > 0 ? "all" : undefined }}>
            All its findings
          </Link>
        </Button>
      }
    >
      <Problem error={found.error} />
      {found.data?.items.length === 0 && (
        <Panel>
          {r.last_run?.has_findings ? "The last scan found none." : "The first scan isn’t finished yet."}
        </Panel>
      )}
      {found.data && found.data.items.length > 0 && (
        <FindingTable groups={found.data.items} repository={false} />
      )}
      {found.data && found.data.groups > found.data.items.length && (
        <p className="text-sm text-quiet">
          {count(found.data.groups - found.data.items.length, "more row")} in the full list.
        </p>
      )}
    </Section>
  )
}

function Configuration({ repository: r }: { repository: Schema["RepositoryDetail"] }) {
  const canChange = useCanChange()
  const [open, setOpen] = useState<"config" | "schedule">()
  const name = shortName(r.full_name)
  return (
    <Section
      title="Configuration"
      note={
        r.config_pull_url ? (
          <>
            New settings wait in <a href={r.config_pull_url}>a pull request</a>.
          </>
        ) : r.config.draft ? (
          `Kept here as a draft until ${name} goes live.`
        ) : (
          `Changes to repository settings open a pull request on ${name}.`
        )
      }
      aside={
        canChange && (
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => setOpen("schedule")}>Schedule and limits</Button>
            <Button onClick={() => setOpen("config")}>Edit configuration</Button>
          </div>
        )
      }
    >
      {r.config_error && (
        <Problem
          error={new Error(r.config_error)}
          title=".secfix.yml has a mistake, so scans fail until it’s repaired"
        />
      )}
      <Table className="min-w-[40rem]">
        <thead>
          <tr>
            <th scope="col" className="w-[24%]">
              Setting
            </th>
            <th scope="col">Value</th>
            <th scope="col" className="w-[18%]">
              Set in
            </th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row" className="text-quiet">Schedule</th>
            <td>
              {r.origin === "own"
                ? "Set by its own workflow"
                : r.state === "paused"
                  ? "Paused"
                  : `Daily, at about ${localTime(r.scan_hour)}`}
            </td>
            <td>{r.origin === "own" ? "Repository" : "This app"}</td>
          </tr>
          {r.origin === "central" && (
            <tr>
              <th scope="row" className="text-quiet">Monthly limit</th>
              <td>
                {r.monthly_limit_usd === null ? "None" : money(r.monthly_limit_usd)}, {money(r.month_cost_usd)}{" "}
                used this month
              </td>
              <td>This app</td>
            </tr>
          )}
          {configRows(r.config).map((row) => (
            <tr key={row.name}>
              <th scope="row" className="text-quiet">{row.name}</th>
              <td>{row.code ? <code>{row.value}</code> : row.value}</td>
              <td>{setIn(r.config, row.paths)}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      {open === "config" && <ConfigDialog repository={r} onClose={() => setOpen(undefined)} />}
      {open === "schedule" && <ScheduleDialog repository={r} onClose={() => setOpen(undefined)} />}
    </Section>
  )
}

const RUN_STATUS = { waiting: "Waiting", running: "Running", succeeded: "Finished", failed: "Failed" }

function Scans({ repository: r }: { repository: Schema["RepositoryDetail"] }) {
  const path = Route.useParams()
  const [limit, setLimit] = useState(5)
  const found = api.useQuery(
    "get",
    `${ROOT}/runs`,
    { params: { path, query: { limit } } },
    { placeholderData: (old: Schema["RunPage"] | undefined) => old },
  )
  if (!found.data || found.data.total === 0) return null
  return (
    <Section title="Scans">
      <Table className="min-w-[40rem]">
        <thead>
          <tr>
            <th scope="col">Started</th>
            <th scope="col">Result</th>
            <th scope="col">Mode</th>
            <th scope="col">Took</th>
            <th scope="col" className="text-right">
              Cost
            </th>
          </tr>
        </thead>
        <tbody>
          {found.data.items.map((run) => (
            <tr key={run.id}>
              <th scope="row">
                <Link to="/runs/$id" params={{ id: String(run.id) }}>
                  {capital(when(run.created_at))}
                </Link>
                {run.instance && <span className="text-quiet"> ({run.instance.replace(/^-/, "")})</span>}
              </th>
              <td className={run.status === "failed" ? "font-medium text-attention-ink" : ""}>
                {RUN_STATUS[run.status]}
              </td>
              <td>{run.dry_run === null ? "Not recorded" : run.dry_run ? "Dry run" : "Live"}</td>
              <td>{run.started_at && run.finished_at ? duration(run.started_at, run.finished_at) : ""}</td>
              <td className="text-right tabular-nums">{money(run.cost_usd)}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      {found.data.total > found.data.items.length && limit < 100 && (
        <div>
          <Button onClick={() => setLimit(Math.min(100, limit + 20))}>Show older scans</Button>
        </div>
      )}
      <p className="text-sm text-quiet">
        {count(r.runs, "scan")} cost {money(r.cost_usd)} in total.
      </p>
    </Section>
  )
}
