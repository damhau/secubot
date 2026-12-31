import { createFileRoute } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { FindingTable } from "@/components/finding-table"
import { Page, Panel, Problem } from "@/components/layout"
import { cn } from "@/lib/cn"
import { OPEN, type Status, openCount } from "@/lib/findings"
import { count } from "@/lib/format"
import { shortName } from "@/lib/repositories"

const VIEWS = {
  open: { label: "Open", statuses: OPEN },
  waiting: { label: "Waiting for a release", statuses: ["waiting"] },
  dismissed: { label: "Dismissed", statuses: ["dismissed"] },
  fixed: { label: "Fixed", statuses: ["fixed"] },
  excluded: { label: "Left out", statuses: ["excluded"] },
} satisfies Record<string, { label: string; statuses: Status[] }>
type View = keyof typeof VIEWS

const PAGE = 50

interface Search {
  view?: View
  repository?: string
  severity?: "all"
  q?: string
  page?: number
}

const text = (value: unknown) => (typeof value === "string" && value ? value : undefined)

export const Route = createFileRoute("/findings/")({
  component: Findings,
  validateSearch: (s: Record<string, unknown>): Search => ({
    view: text(s.view) && String(s.view) in VIEWS ? (s.view as View) : undefined,
    repository: text(s.repository),
    severity: s.severity === "all" ? "all" : undefined,
    q: text(s.q),
    page: Number(s.page) > 1 ? Math.floor(Number(s.page)) : undefined,
  }),
})

function title(counts: Schema["StatusCounts"] | undefined, repository?: string): string {
  if (!counts) return "Findings"
  const n = openCount(counts)
  const where = repository ? ` in ${shortName(repository)}` : ""
  return n === 0 ? `No finding is open${where}` : `${count(n, "finding")} ${n === 1 ? "is" : "are"} open${where}`
}

function Findings() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  const { view = "open", repository, severity, q, page = 1 } = search
  const [typed, setTyped] = useState(q ?? "")
  const repositories = api.useQuery("get", "/api/v1/repositories")
  const found = api.useQuery(
    "get",
    "/api/v1/findings",
    {
      params: {
        query: {
          repository,
          status: VIEWS[view].statuses,
          severity: severity === "all" ? undefined : ["critical", "high"],
          q,
          limit: PAGE,
          offset: (page - 1) * PAGE,
        },
      },
    },
    { placeholderData: (old: Schema["FindingPage"] | undefined) => old },
  )
  const show = (changes: Search) => navigate({ search: { ...search, page: undefined, ...changes } })
  const counts = found.data?.counts
  const pages = Math.ceil((found.data?.groups ?? 0) / PAGE)

  return (
    <Page className="gap-7">
      <div className="flex flex-col gap-2">
        <h1>{title(counts, repository)}</h1>
        <p className="max-w-[70ch] text-lg text-quiet">
          {severity === "all" ? "Findings of every severity" : "Critical and high findings"}
          {repository ? "" : " from every connected repository"}. Identical ones share a row.
        </p>
      </div>
      <div className="flex flex-col gap-4">
        <div role="group" aria-label="Status" className="flex flex-wrap gap-2">
          {Object.entries(VIEWS).map(([key, v]) => {
            const n = counts && v.statuses.reduce((sum, s) => sum + counts[s], 0)
            const on = key === view
            return (
              <button
                key={key}
                type="button"
                aria-pressed={on}
                className={cn(
                  "rounded-md border-[1.5px] border-petrol px-4 py-2.5 font-semibold",
                  on ? "bg-petrol text-white" : "text-petrol hover:bg-panel",
                )}
                onClick={() => show({ view: key === "open" ? undefined : (key as View) })}
              >
                {v.label}
                {n !== undefined && ` (${n.toLocaleString("en-US")})`}
              </button>
            )
          })}
        </div>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <label className="flex items-center gap-2.5">
            <span className="font-semibold">Repository</span>
            <select
              className="field w-auto"
              value={repository ?? ""}
              onChange={(e) => show({ repository: e.target.value || undefined })}
            >
              <option value="">All</option>
              {repositories.data?.map((r) => (
                <option key={r.full_name} value={r.full_name}>
                  {r.full_name}
                </option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-2.5">
            <span className="font-semibold">Severity</span>
            <select
              className="field w-auto"
              value={severity ?? ""}
              onChange={(e) => show({ severity: e.target.value === "all" ? "all" : undefined })}
            >
              <option value="">Critical and high</option>
              <option value="all">All</option>
            </select>
          </label>
          <form
            role="search"
            className="flex grow items-center gap-2.5"
            onSubmit={(e) => {
              e.preventDefault()
              void show({ q: typed.trim() || undefined })
            }}
          >
            <input
              type="search"
              aria-label="Search titles, files and rules"
              placeholder="Title, file or rule"
              className="field min-w-40 grow basis-0"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
            <Button type="submit">Search</Button>
          </form>
        </div>
      </div>
      <Problem error={found.error} />
      {found.data?.items.length === 0 && <Empty view={view} search={search} />}
      {found.data && found.data.items.length > 0 && <FindingTable groups={found.data.items} />}
      {pages > 1 && (
        <nav aria-label="Pages" className="flex items-center gap-4">
          <Button disabled={page === 1} onClick={() => show({ page: page - 1 })}>
            Previous
          </Button>
          Page {page} of {pages}
          <Button disabled={page >= pages} onClick={() => show({ page: page + 1 })}>
            Next
          </Button>
        </nav>
      )}
    </Page>
  )
}

const NOTHING: Record<View, string> = {
  open: "Nothing is open",
  waiting: "Nothing waits for a release",
  dismissed: "Nothing was dismissed",
  fixed: "Nothing was fixed yet",
  excluded: "The configuration leaves nothing out",
}

function Empty({ view, search }: { view: View; search: Search }) {
  const narrowed = search.q || search.severity !== "all"
  return (
    <Panel>
      <strong>
        {NOTHING[view]}
        {search.repository && ` in ${shortName(search.repository)}`}
        {search.q && ` that matches “${search.q}”`}
      </strong>
      {narrowed && (
        <p className="text-quiet">
          {search.q ? "Try other words, or search every severity." : "This list has critical and high findings. Choose all severities to see the others."}
        </p>
      )}
    </Panel>
  )
}
