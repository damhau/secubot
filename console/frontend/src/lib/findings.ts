import type { Schema } from "@/api/client"

export type Status = Schema["FindingStatus"]
export type Counts = Schema["StatusCounts"]

export const STATUS: Record<Status, { label: string; dot: string }> = {
  confirmed: { label: "Confirmed", dot: "bg-attention" },
  proposed: { label: "Fix proposed", dot: "bg-proposed" },
  pending: { label: "Not analysed", dot: "bg-unknown" },
  waiting: { label: "No release fixes it yet", dot: "border-[1.5px] border-field" },
  dismissed: { label: "Dismissed", dot: "border-[1.5px] border-field" },
  excluded: { label: "Left out", dot: "border-[1.5px] border-field" },
  fixed: { label: "Fixed", dot: "border-[1.5px] border-field" },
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
