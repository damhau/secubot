import { createFileRoute } from "@tanstack/react-router"

import { api } from "@/api/client"
import { CostChart } from "@/components/cost-chart"
import { RepositoryLink } from "@/components/finding-table"
import { Failed, Figures, Loading, Page, Panel, Section, Table } from "@/components/layout"
import { type Series, series } from "@/lib/cost"
import { count, money, weekText } from "@/lib/format"
import { shortName } from "@/lib/repositories"

export const Route = createFileRoute("/cost")({ component: CostPage })

function CostPage() {
  const found = api.useQuery("get", "/api/v1/cost", { params: { query: { weeks: 12 } } })
  if (found.isPending) return <Loading what="the cost" />
  if (found.error) return <Failed error={found.error} title="The cost can’t be shown" />
  const cost = found.data
  const sorted = [...cost.repositories].sort((a, b) => b.cost_usd - a.cost_usd)
  const most = sorted[0]
  const total = cost.repositories.reduce((sum, r) => sum + r.cost_usd, 0)
  const runs = cost.repositories.reduce((sum, r) => sum + r.runs, 0)
  const shown = series(cost)
  return (
    <Page title="Cost" note="What Claude has cost. GitHub Actions minutes aren’t included.">
      <Figures
        items={[
          {
            label: "This month",
            value: money(cost.month_cost_usd),
            note:
              cost.monthly_limit_usd === null
                ? "No common limit is set"
                : `of at most ${money(cost.monthly_limit_usd)}`,
          },
          { label: `Since ${weekText(cost.weeks[0] ?? "")}`, value: money(total), note: count(runs, "scan") },
          { label: "Average scan", value: money(runs ? total / runs : 0) },
          {
            label: "Highest cost",
            value: most && total > 0 ? shortName(most.repository) : "None yet",
            note: most && total > 0 && money(most.cost_usd),
          },
        ]}
      />
      {total > 0 && (
        <Panel className="flex flex-col gap-3">
          <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
            <h2>Cost per week</h2>
            {shown.length > 1 && <Legend series={shown} />}
          </div>
          <CostChart weeks={cost.weeks} series={shown} />
          <details>
            <summary className="py-1.5 text-petrol">Show the weekly figures</summary>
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
            {sorted.map((r) => (
                <tr key={r.repository}>
                  <th scope="row">
                    <RepositoryLink fullName={r.repository} className="font-medium" />
                  </th>
                  <td>{r.runs}</td>
                  <td>{money(r.runs ? r.cost_usd / r.runs : 0)}</td>
                  <td>
                    {money(r.month_cost_usd)}
                    {r.monthly_limit_usd !== null && (
                      <span className="block text-xs text-quiet">of at most {money(r.monthly_limit_usd)}</span>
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
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-quiet">
      {series.map((s) => (
        <li key={s.name} className="flex items-center gap-1.5">
          <span aria-hidden className="size-2 rounded-full" style={{ background: s.color }} />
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
