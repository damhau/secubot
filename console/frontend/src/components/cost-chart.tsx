import { useState } from "react"

import { type Series, ticks } from "@/lib/cost"
import { money, weekText } from "@/lib/format"

const HEIGHT = 240

export function CostChart({ weeks, series }: { weeks: string[]; series: Series[] }) {
  const totals = weeks.map((_, w) => series.reduce((sum, s) => sum + (s.weeks[w] ?? 0), 0))
  const [at, setAt] = useState(weeks.length - 1)
  const steps = ticks(Math.max(...totals))
  const top = steps.at(-1) ?? 1
  const describe = (w: number) => {
    const parts = series.filter((s) => (s.weeks[w] ?? 0) > 0).map((s) => `${s.name} ${money(s.weeks[w] ?? 0)}`)
    const detail = parts.length > 1 ? ` (${parts.join(", ")})` : parts.length === 1 ? `, all for ${series.find((s) => (s.weeks[w] ?? 0) > 0)?.name}` : ""
    return `Week of ${weekText(weeks[w] ?? "")}: ${money(totals[w] ?? 0)}${detail}`
  }
  return (
    <div className="flex flex-col gap-4">
      <p aria-live="polite" className="min-h-6">
        {describe(at)}
      </p>
      <div className="flex pt-3">
        <div aria-hidden className="relative w-12 shrink-0 text-sm text-quiet" style={{ height: HEIGHT }}>
          {steps.map((s) => (
            <span
              key={s}
              className="absolute left-0 translate-y-1/2 tabular-nums"
              style={{ bottom: (s / top) * HEIGHT }}
            >
              ${s < 1 && s > 0 ? s.toFixed(2) : s.toLocaleString("en-US")}
            </span>
          ))}
        </div>
        <div className="relative min-w-0 grow">
          {steps.map((s) => (
            <span
              key={s}
              aria-hidden
              className={`absolute inset-x-0 border-t ${s === 0 ? "border-field" : "border-line/70"}`}
              style={{ top: HEIGHT - (s / top) * HEIGHT }}
            />
          ))}
          <div className="relative flex" onMouseLeave={() => setAt(weeks.length - 1)}>
            {weeks.map((week, w) => (
              <button
                key={week}
                type="button"
                aria-label={describe(w)}
                className={`flex min-w-0 flex-1 flex-col items-center rounded-t-md ${w === at ? "bg-ground/80" : ""}`}
                onMouseEnter={() => setAt(w)}
                onFocus={() => setAt(w)}
                onClick={() => setAt(w)}
              >
                <span className="flex flex-col justify-end" style={{ height: HEIGHT }}>
                  <span className="flex w-3.5 flex-col-reverse gap-0.5 overflow-hidden rounded-t sm:w-6">
                    {series.map((s) => {
                      const value = s.weeks[w] ?? 0
                      if (value <= 0) return null
                      return (
                        <span
                          key={s.name}
                          style={{ background: s.color, height: Math.max(2, (value / top) * HEIGHT - 2) }}
                        />
                      )
                    })}
                  </span>
                </span>
                <span
                  className={`pt-1.5 text-xs whitespace-nowrap text-quiet sm:text-sm ${w % 2 !== (weeks.length - 1) % 2 ? "max-md:invisible" : ""}`}
                >
                  {weekText(week)}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
