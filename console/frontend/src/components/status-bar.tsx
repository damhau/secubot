import type { Counts } from "@/lib/findings"
import { Dot } from "./labels"

const PARTS = [
  { label: "Confirmed", color: "bg-attention", keys: ["confirmed"] },
  { label: "Fix proposed", color: "bg-proposed", keys: ["proposed"] },
  { label: "Not analysed", color: "bg-unknown", keys: ["pending"] },
  { label: "Closed", color: "bg-rest", keys: ["waiting", "dismissed", "fixed"] },
] as const

export function StatusLegend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-quiet">
      {PARTS.map((p) => (
        <li key={p.label} className="flex items-center gap-1.5">
          <Dot className={p.color} />
          {p.label}
        </li>
      ))}
    </ul>
  )
}

export function StatusBar({ counts }: { counts: Counts }) {
  const parts = PARTS.map((p) => ({ ...p, n: p.keys.reduce((sum, k) => sum + counts[k], 0) }))
  const shown = parts.filter((p) => p.n > 0)
  return (
    <div aria-hidden className="flex h-1.5 w-30 shrink-0 gap-0.5 overflow-hidden rounded-full">
      {shown.length === 0 && <span className="flex-1 bg-line" />}
      {shown.map((p) => (
        <span key={p.label} className={`min-w-1.5 ${p.color}`} style={{ flexGrow: p.n }} />
      ))}
    </div>
  )
}
