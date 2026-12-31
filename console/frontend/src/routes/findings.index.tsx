import { createFileRoute } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { FindingTable } from "@/components/finding-table"
import { Page, Panel, Problem } from "@/components/layout"
import { cn } from "@/lib/cn"
import { OPEN, type Status } from "@/lib/findings"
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
    <Page
      title="Findings"
      note={`${severity === "all" ? "Findings of every severity" : "Critical and high findings"} ${
        repository ? `in ${shortName(repository)}` : "from every connected repository"
      }. Identical ones share a row.`}
      className="gap-4 pt-4"
    >
      <div className="flex flex-col gap-4">
        <div role="group" aria-label="Status" className="flex flex-wrap gap-x-6 border-b">
          {Object.entries(VIEWS).map(([key, v]) => {
            const n = counts && v.statuses.reduce((sum, s) => sum + counts[s], 0)
            const on = key === view
            return (
              <button
                key={key}
                type="button"
                aria-pressed={on}
                className={cn(
                  "-mb-px border-b-2 px-0.5 py-2 text-sm",
                  on
                    ? "border-petrol font-semibold"
                    : "border-transparent font-medium text-quiet hover:text-ink",
                )}
                onClick={() => show({ view: key === "open" ? undefined : (key as View) })}
              >
                {v.label}
                {n !== undefined && (
                  <span className="font-normal text-quiet"> {n.toLocaleString("en-US")}</span>
                )}
              </button>
            )
          })}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <form
            role="search"
            className="flex max-w-md flex-[1_1_18rem] items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void show({ q: typed.trim() || undefined })
            }}
          >
            <input
              type="search"
              aria-label="Search titles, files and rules"
              placeholder="Search title, file or rule"
              className="field min-w-0 grow"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
            <Button type="submit">Search</Button>
          </form>
          <select
              aria-label="Repository"
              className="field w-auto max-w-full"
              value={repository ?? ""}
              onChange={(e) => show({ repository: e.target.value || undefined })}
            >
              <option value="">All repositories</option>
              {repositories.data?.map((r) => (
                <option key={r.full_name} value={r.full_name}>
                  {r.full_name}
                </option>
              ))}
          </select>
          <select
              aria-label="Severity"
              className="field w-auto max-w-full"
              value={severity ?? ""}
              onChange={(e) => show({ severity: e.target.value === "all" ? "all" : undefined })}
            >
              <option value="">Critical and high</option>
              <option value="all">All severities</option>
          </select>
        </div>
      </div>
      <Problem error={found.error} />
      {found.data?.items.length === 0 && <Empty view={view} search={search} />}
      {found.data && found.data.items.length > 0 && <FindingTable groups={found.data.items} />}
      {pages > 1 && (
        <nav aria-label="Pages" className="flex items-center gap-3 text-sm text-quiet">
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
