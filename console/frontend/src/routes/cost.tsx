import { createFileRoute } from "@tanstack/react-router"

import { api } from "@/api/client"
import { CostChart } from "@/components/cost-chart"
import { RepositoryLink } from "@/components/finding-table"
import { Failed, Loading, Page, Panel, Section, Table } from "@/components/layout"
import { type Cost, type Series, series } from "@/lib/cost"
import { money, weekText, wholeMoney } from "@/lib/format"
import { shortName } from "@/lib/repositories"

export const Route = createFileRoute("/cost")({ component: CostPage })

function headline(cost: Cost, total: number): string {
  if (total === 0) return "Nothing was spent yet"
  const most = [...cost.repositories].sort((a, b) => b.cost_usd - a.cost_usd)[0]
  const spending = cost.repositories.filter((r) => r.cost_usd > 0).length
  if (!most || spending < 2) return `Claude has cost ${wholeMoney(total)}`
  return `${shortName(most.repository)} caused ${wholeMoney(most.cost_usd)} of the ${wholeMoney(total)} spent`
}

function CostPage() {
  const found = api.useQuery("get", "/api/v1/cost", { params: { query: { weeks: 12 } } })
  if (found.isPending) return <Loading what="the cost" />
  if (found.error) return <Failed error={found.error} title="The cost can’t be shown" />
  const cost = found.data
  const total = cost.repositories.reduce((sum, r) => sum + r.cost_usd, 0)
  const runs = cost.repositories.reduce((sum, r) => sum + r.runs, 0)
  const shown = series(cost)
  return (
    <Page>
      <div className="flex flex-col gap-2">
        <h1>{headline(cost, total)}</h1>
        <p className="max-w-[72ch] text-lg text-quiet">
          What Claude has cost since {weekText(cost.weeks[0] ?? "")}. GitHub Actions minutes aren’t
          included. This month: {money(cost.month_cost_usd)}
          {cost.monthly_limit_usd !== null && ` of at most ${money(cost.monthly_limit_usd)}`}.
        </p>
      </div>
      {total > 0 && (
        <Panel className="flex flex-col gap-3">
          <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
            <h2>Cost per week</h2>
            {shown.length > 1 && <Legend series={shown} />}
          </div>
          <CostChart weeks={cost.weeks} series={shown} />
          <details>
            <summary className="py-2.5 font-semibold text-petrol">Show the weekly figures</summary>
            <WeekTable weeks={cost.weeks} series={shown} />
          </details>
        </Panel>
      )}
      <Section title="By repository">
        <Table className="min-w-[46rem]">
          <thead>
            <tr>
              <th scope="col" className="w-[36%]">
                Repository
              </th>
              {["Scans", "Average", "This month", "Total"].map((h) => (
                <th key={h} scope="col" className="text-right">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="[&_td]:text-right [&_td]:tabular-nums">
            {[...cost.repositories]
              .sort((a, b) => b.cost_usd - a.cost_usd)
              .map((r) => (
                <tr key={r.repository}>
                  <th scope="row">
                    <RepositoryLink fullName={r.repository} className="font-semibold" />
                  </th>
                  <td>{r.runs}</td>
                  <td>{money(r.runs ? r.cost_usd / r.runs : 0)}</td>
                  <td>
                    {money(r.month_cost_usd)}
                    {r.monthly_limit_usd !== null && (
                      <span className="block text-sm text-quiet">of at most {money(r.monthly_limit_usd)}</span>
                    )}
                  </td>
                  <td>{money(r.cost_usd)}</td>
                </tr>
              ))}
          </tbody>
          <tfoot className="[&_td]:text-right [&_td]:tabular-nums">
            <tr>
              <th scope="row">Total</th>
              <td>{runs}</td>
              <td>{money(runs ? total / runs : 0)}</td>
              <td>{money(cost.month_cost_usd)}</td>
              <td>
                <strong>{money(total)}</strong>
              </td>
            </tr>
          </tfoot>
        </Table>
      </Section>
    </Page>
  )
}

function Legend({ series }: { series: Series[] }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-sm text-quiet">
      {series.map((s) => (
        <li key={s.name} className="flex items-center gap-1.5">
          <span aria-hidden className="size-3.5 rounded-[3px]" style={{ background: s.color }} />
          {s.name}
        </li>
      ))}
    </ul>
  )
}

function WeekTable({ weeks, series }: { weeks: string[]; series: Series[] }) {
  return (
    <Table className="min-w-[36rem] [&_td]:text-right [&_td]:tabular-nums">
      <thead>
        <tr>
          <th scope="col">Week of</th>
          {series.map((s) => (
            <th key={s.name} scope="col" className="text-right">
              {s.name}
            </th>
          ))}
          <th scope="col" className="text-right">
            Total
          </th>
        </tr>
      </thead>
      <tbody>
        {weeks.map((week, w) => (
          <tr key={week}>
            <th scope="row">{weekText(week)}</th>
            {series.map((s) => (
              <td key={s.name}>{money(s.weeks[w] ?? 0)}</td>
            ))}
            <td>{money(series.reduce((sum, s) => sum + (s.weeks[w] ?? 0), 0))}</td>
          </tr>
        ))}
      </tbody>
    </Table>
  )
}
