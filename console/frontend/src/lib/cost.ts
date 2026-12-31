import type { Schema } from "@/api/client"

export type Cost = Schema["CostOut"]

export interface Series {
  name: string
  color: string
  weeks: number[]
}

const COLORS = ["#008573", "#7a4fb5", "#c27a12"]
const REST = "#6f8288"

/** The first three repositories by connection keep their colours; the others are added up. */
export function series(cost: Cost): Series[] {
  const spent = cost.repositories.filter((r) => r.cost_usd > 0)
  const shown = spent.length > COLORS.length + 1 ? spent.slice(0, COLORS.length) : spent
  const rest = spent.slice(shown.length)
  const found = shown.map((r, i) => ({
    name: r.repository.split("/")[1] ?? r.repository,
    color: COLORS[i] ?? REST,
    weeks: r.weeks,
  }))
  if (rest.length > 0) {
    found.push({
      name: `${rest.length} others`,
      color: REST,
      weeks: cost.weeks.map((_, w) => rest.reduce((sum, r) => sum + (r.weeks[w] ?? 0), 0)),
    })
  }
  return found
}

/** Round steps, at most five of them, up to at least `highest`. */
export function ticks(highest: number): number[] {
  if (highest <= 0) return [0, 1]
  const rough = highest / 4
  const size = 10 ** Math.floor(Math.log10(rough))
  const step = [1, 2, 2.5, 5, 10].map((n) => n * size).find((n) => n >= rough) ?? rough
  return Array.from({ length: Math.ceil(highest / step - 1e-9) + 1 }, (_, i) => i * step)
}
