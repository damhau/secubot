import { Link, createFileRoute } from "@tanstack/react-router"

import { api } from "@/api/client"
import { Button } from "@/components/button"
import { RepositoryLink } from "@/components/finding-table"
import { Failed, Loading, Page, Panel, Section, Table } from "@/components/layout"
import { StatusBar, StatusLegend } from "@/components/status-bar"
import { useCanChange } from "@/hooks/use-session"
import { capital, count, money, when } from "@/lib/format"
import {
  type Repository,
  type Todo,
  findingsText,
  headline,
  ownerOf,
  todos,
} from "@/lib/repositories"

export const Route = createFileRoute("/")({ component: Repositories })

function Repositories() {
  const found = api.useQuery("get", "/api/v1/repositories", {}, { refetchInterval: 30_000 })
  const canChange = useCanChange()
  if (found.isPending) return <Loading what="your repositories" />
  if (found.error) return <Failed error={found.error} title="The repositories can’t be shown" />
  if (found.data.length === 0) {
    return (
      <Page>
        <div className="flex flex-col items-start gap-5">
          <h1>No repository is connected yet</h1>
          <p className="max-w-[65ch] text-lg text-quiet">
            secubot scans a repository every day, lets Claude check what is real, and proposes fixes
            as draft pull requests. It starts with a dry run that opens nothing.
          </p>
          {canChange && (
            <Button asChild look="primary">
              <Link to="/connect">Connect your first repository</Link>
            </Button>
          )}
        </div>
      </Page>
    )
  }
  const waiting = found.data.flatMap(todos)
  const needed = new Set(waiting.map((t) => t.repository))
  const sorted = [...found.data].sort(
    (a, b) => Number(needed.has(b.full_name)) - Number(needed.has(a.full_name)),
  )
  return (
    <Page>
      <div className="flex flex-col gap-2">
        <h1>{headline(found.data, waiting)}</h1>
        <p className="max-w-[70ch] text-lg text-quiet">
          {count(found.data.length, "connected repository", "connected repositories")}. Counts cover
          critical and high findings.
        </p>
      </div>
      {waiting.length > 0 && (
        <Section title="Waiting for you">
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
        <Table stacks className="min-w-[65rem] md:[&_tbody_td]:py-4.5 md:[&_tbody_th]:py-4.5">
          <thead>
            <tr>
              <th scope="col" className="w-[20%]">
                Repository
              </th>
              <th scope="col" className="w-[14%]">
                Mode
              </th>
              <th scope="col" className="w-[30%]">
                Critical and high findings
              </th>
              <th scope="col" className="w-[20%]">
                Configuration
              </th>
              <th scope="col" className="w-[16%]">
                Last scan
              </th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r) => (
              <Row key={r.full_name} repository={r} />
            ))}
          </tbody>
        </Table>
        <p className="text-sm text-quiet">
          Pull requests and issues stay in each repository. This page only links to them.
        </p>
      </Section>
    </Page>
  )
}

function TodoRow({ todo }: { todo: Todo }) {
  const [owner = "", name = ""] = todo.repository.split("/")
  const look = todo.urgent ? "urgent" : "outline"
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-3 border-t py-4.5 first:border-t-0">
      <div className="flex-[1_1_28rem]">
        <strong>{todo.title}</strong>
        <p className="whitespace-pre-line text-quiet">{todo.text}</p>
      </div>
      <Button asChild look={look}>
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
        <RepositoryLink fullName={r.full_name} className="text-lg font-semibold wrap-anywhere" />
        <br />
        <span className="text-sm text-quiet">
          {r.private ? "Private" : "Public"}, {ownerOf(r.full_name)}
          {r.language && `. ${r.language}`}
        </span>
      </th>
      <td>
        <Mode repository={r} />
      </td>
      <td>
        <div className="flex flex-col gap-2">
          <StatusBar counts={r.important} />
          <span className="text-sm">
            <strong>{text.open}</strong>
            {text.rest}
          </span>
        </div>
      </td>
      <td>
        {r.config_error ? (
          <strong className="text-attention">Has a mistake</strong>
        ) : (
          `${capital(r.min_severity)} and above`
        )}
        <br />
        <span className="text-sm text-quiet">
          {r.max_prs === 0 ? "No pull requests" : `Up to ${count(r.max_prs, "pull request")} per scan`}
        </span>
      </td>
      <td>
        <LastScan repository={r} />
      </td>
    </tr>
  )
}

function Mode({ repository: r }: { repository: Repository }) {
  if (r.state === "paused") return <strong className="text-quiet">Paused</strong>
  const dry = r.mode === "dry_run"
  return (
    <>
      <strong className={dry ? "text-attention" : "text-petrol"}>{dry ? "Dry run" : "Live"}</strong>
      <br />
      <span className="text-sm text-quiet">
        {dry ? "opens nothing" : r.pulls_open ? `${count(r.pulls_open, "fix", "fixes")} to review` : "nothing to review"}
      </span>
    </>
  )
}

function LastScan({ repository: r }: { repository: Repository }) {
  const run = r.last_run
  if (!run) return <span className="text-quiet">None yet</span>
  if (run.status === "waiting") return <strong className="text-unknown">Starts soon</strong>
  if (run.status === "running") return <strong className="text-unknown">Running now</strong>
  return (
    <>
      <Link to="/runs/$id" params={{ id: String(run.id) }}>
        {capital(when(run.created_at))}
      </Link>
      <br />
      <span className="text-sm text-quiet">
        {run.status === "failed" && <strong className="text-attention">Failed. </strong>}
        {money(run.cost_usd)}
      </span>
    </>
  )
}
