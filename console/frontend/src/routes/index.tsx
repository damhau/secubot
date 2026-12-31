import { Link, createFileRoute } from "@tanstack/react-router"

import { api } from "@/api/client"
import { Button } from "@/components/button"
import { RepositoryLink } from "@/components/finding-table"
import { ModeTag } from "@/components/labels"
import { Failed, Figures, Loading, Page, Panel, Section, Table } from "@/components/layout"
import { StatusBar, StatusLegend } from "@/components/status-bar"
import { useCanChange } from "@/hooks/use-session"
import { openCount } from "@/lib/findings"
import { capital, count, money, when } from "@/lib/format"
import {
  type Repository,
  type Todo,
  findingsText,
  ownerOf,
  todos,
} from "@/lib/repositories"

export const Route = createFileRoute("/")({ component: Repositories })

function Repositories() {
  const found = api.useQuery("get", "/api/v1/repositories", {}, { refetchInterval: 30_000 })
  const canChange = useCanChange()
  if (found.isPending) return <Loading what="your repositories" />
  if (found.error) return <Failed error={found.error} title="The repositories can’t be shown" />
  const connect = canChange && (
    <Button asChild look="primary">
      <Link to="/connect">Connect repository</Link>
    </Button>
  )
  const page = { title: "Repositories", note: "What secubot scans, and what needs you", actions: connect }
  if (found.data.length === 0) {
    return (
      <Page {...page} actions={undefined}>
        <Panel className="flex flex-col items-center gap-1 px-6 py-12 text-center">
          <h2>No repository is connected</h2>
          <p className="mb-3 max-w-[56ch] text-quiet">
            secubot scans a repository every day, lets Claude check what is real, and proposes fixes
            as draft pull requests. It starts with a dry run that opens nothing.
          </p>
          {connect}
        </Panel>
      </Page>
    )
  }
  const waiting = found.data.flatMap(todos)
  const needed = new Set(waiting.map((t) => t.repository))
  const sorted = [...found.data].sort(
    (a, b) => Number(needed.has(b.full_name)) - Number(needed.has(a.full_name)),
  )
  return (
    <Page {...page}>
      <Overview repositories={found.data} />
      {waiting.length > 0 && (
        <Section title="Needs attention">
          <Panel className="py-0">
            <ul>
              {waiting.map((todo) => (
                <TodoRow key={todo.repository + todo.title} todo={todo} />
              ))}
            </ul>
          </Panel>
        </Section>
      )}
      <Section title="All repositories" aside={<StatusLegend />}>
        <Table stacks className="min-w-[56rem]">
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col">Mode</th>
              <th scope="col">Critical and high findings</th>
              <th scope="col">Handles</th>
              <th scope="col">Last scan</th>
              <th scope="col" className="text-right whitespace-nowrap">
                This month
              </th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r) => (
              <Row key={r.full_name} repository={r} />
            ))}
          </tbody>
        </Table>
        <p className="text-xs text-quiet">
          Pull requests and issues stay in each repository. This page only links to them.
        </p>
      </Section>
    </Page>
  )
}

function Overview({ repositories }: { repositories: Repository[] }) {
  const cost = api.useQuery("get", "/api/v1/cost", { params: { query: { weeks: 12 } } }).data
  const sum = (n: (r: Repository) => number) => repositories.reduce((all, r) => all + n(r), 0)
  const paused = sum((r) => Number(r.state === "paused"))
  const live = sum((r) => Number(r.state !== "paused" && r.mode === "live"))
  const dry = repositories.length - paused - live
  const open = [
    [sum((r) => r.important.confirmed), "confirmed"],
    [sum((r) => r.important.proposed), "with a fix"],
    [sum((r) => r.important.pending), "not analysed"],
  ] as const
  const pulls = sum((r) => r.pulls_open)
  return (
    <Figures
      items={[
        {
          label: "Repositories",
          value: repositories.length,
          note: [live && `${live} live`, dry && `${dry} in dry run`, paused && `${paused} paused`]
            .filter(Boolean)
            .join(", "),
        },
        {
          label: "Open, critical and high",
          value: sum((r) => openCount(r.important)).toLocaleString("en-US"),
          note:
            open
              .filter(([n]) => n > 0)
              .map(([n, what]) => `${n} ${what}`)
              .join(", ") || "Nothing is open",
        },
        {
          label: "Fixes to review",
          value: pulls,
          note: pulls ? "In draft pull requests on GitHub" : "No draft pull request is open",
        },
        {
          label: "Cost this month",
          value: cost ? money(cost.month_cost_usd) : "…",
          note:
            cost &&
            (cost.monthly_limit_usd === null
              ? "No common limit is set"
              : `of at most ${money(cost.monthly_limit_usd)}`),
        },
      ]}
    />
  )
}

function TodoRow({ todo }: { todo: Todo }) {
  const [owner = "", name = ""] = todo.repository.split("/")
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t py-2.5 first:border-t-0">
      <div className="flex-[1_1_24rem]">
        <strong>{todo.title}</strong>
        <p className="whitespace-pre-line text-quiet">{todo.text}</p>
      </div>
      <Button asChild>
        {todo.to === "github" ? (
          <a href={todo.url}>{todo.action}</a>
        ) : todo.to === "findings" ? (
          <Link to="/findings" search={{ repository: todo.repository }}>
            {todo.action}
          </Link>
        ) : (
          <Link to="/repositories/$owner/$name" params={{ owner, name }}>
            {todo.action}
          </Link>
        )}
      </Button>
    </li>
  )
}

function Row({ repository: r }: { repository: Repository }) {
  const text = findingsText(r)
  return (
    <tr>
      <th scope="row">
        <RepositoryLink fullName={r.full_name} className="font-semibold wrap-anywhere" />
        <span className="block text-xs whitespace-nowrap text-quiet">
          {ownerOf(r.full_name)}, {r.private ? "private" : "public"}
          {r.language && `, ${r.language}`}
        </span>
      </th>
      <td>
        <ModeTag repository={r} />
      </td>
      <td>
        <div className="flex items-center gap-3">
          <StatusBar counts={r.important} />
          <span>
            {text.open}
            {text.detail && <span className="block text-xs text-quiet">{text.detail}</span>}
          </span>
        </div>
      </td>
      <td className="max-md:hidden!">
        {r.config_error ? (
          <span className="font-medium text-attention-ink">Configuration has a mistake</span>
        ) : (
          `${capital(r.min_severity)} and above`
        )}
        <span className="block text-xs whitespace-nowrap text-quiet">
          {r.max_prs === 0 ? "No pull requests" : `Up to ${count(r.max_prs, "fix", "fixes")} per scan`}
        </span>
      </td>
      <td className="whitespace-nowrap">
        <LastScan repository={r} />
      </td>
      <td className="text-right tabular-nums max-md:hidden!">{money(r.month_cost_usd)}</td>
    </tr>
  )
}

function LastScan({ repository: r }: { repository: Repository }) {
  const run = r.last_run
  if (!run) return <span className="text-quiet">None yet</span>
  if (run.status === "waiting") return <span className="font-medium text-unknown">Starts soon</span>
  if (run.status === "running") return <span className="font-medium text-unknown">Running now</span>
  return (
    <>
      <Link to="/runs/$id" params={{ id: String(run.id) }}>
        {capital(when(run.created_at))}
      </Link>
      <span className="block text-xs text-quiet">
        {run.status === "failed" && <span className="font-medium text-attention-ink">Failed. </span>}
        {money(run.cost_usd)}
      </span>
    </>
  )
}
