import type { ReactNode } from "react"

import { cn } from "@/lib/cn"
import { STATUS, type Status } from "@/lib/findings"
import { capital } from "@/lib/format"

const TONES = {
  red: "bg-[#fbedeb] text-[#8f1d13]",
  orange: "bg-[#fcf0e8] text-[#8f3508]",
  yellow: "bg-[#fbf4df] text-[#6b4e00]",
  teal: "bg-petrol-soft text-petrol",
  grey: "bg-[#eef1f2] text-[#3c4a50]",
}

export function Tag({ tone = "grey", children }: { tone?: keyof typeof TONES; children: ReactNode }) {
  return (
    <span className={cn("inline-block rounded px-1.75 py-0.5 text-xs font-medium whitespace-nowrap", TONES[tone])}>
      {children}
    </span>
  )
}

const SEVERITY_TONES: Record<string, keyof typeof TONES> = { critical: "red", high: "orange", medium: "yellow" }

export function SeverityTag({ severity }: { severity: string }) {
  return <Tag tone={SEVERITY_TONES[severity]}>{capital(severity)}</Tag>
}

export function ModeTag({ repository: r }: { repository: { mode: string; state: string } }) {
  if (r.state === "paused") return <Tag>Paused</Tag>
  return r.mode === "dry_run" ? <Tag tone="yellow">Dry run</Tag> : <Tag tone="teal">Live</Tag>
}

export function Dot({ className }: { className: string }) {
  return <span aria-hidden className={cn("size-2 shrink-0 rounded-full", className)} />
}

export function StatusLabel({ status }: { status: Status }) {
  return (
    <span className="inline-flex items-center gap-1.75">
      <Dot className={STATUS[status].dot} />
      {STATUS[status].label}
    </span>
  )
}
