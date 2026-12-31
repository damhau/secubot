import type { Schema } from "@/api/client"

export type Status = Schema["FindingStatus"]
export type Counts = Schema["StatusCounts"]

export const STATUS: Record<Status, { label: string; tone: string }> = {
  confirmed: { label: "Confirmed", tone: "text-attention" },
  proposed: { label: "Fix proposed", tone: "text-proposed-ink" },
  pending: { label: "Not analysed yet", tone: "text-unknown" },
  waiting: { label: "No release fixes it yet", tone: "text-quiet" },
  dismissed: { label: "Dismissed", tone: "text-quiet" },
  excluded: { label: "Left out", tone: "text-quiet" },
  fixed: { label: "Fixed", tone: "text-quiet" },
}

export const OPEN: Status[] = ["confirmed", "proposed", "pending"]

export const openCount = (c: Counts) => c.confirmed + c.proposed + c.pending

export function nextStep(f: {
  status: Status
  reason: string
  item_kind: string | null
  item_url: string | null
}): string {
  switch (f.status) {
    case "confirmed":
      return f.item_kind === "issue" && f.item_url
        ? "Decide in the issue"
        : "secubot tries a fix in a live run"
    case "proposed":
      return "Review the pull request"
    case "pending":
      return "Waits for its turn in a scan"
    case "waiting":
      return "Checked again when a release fixes it"
    default:
      return f.reason
  }
}
