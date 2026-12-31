import type { Schema } from "@/api/client"
import { count, dateText, list, money } from "./format"
import { openCount } from "./findings"

export type Repository = Schema["RepositoryOut"]

export const shortName = (fullName: string) => fullName.split("/")[1] ?? fullName
export const ownerOf = (fullName: string) => fullName.split("/")[0] ?? ""

export interface Todo {
  repository: string
  title: string
  text: string
  action: string
  to: "repository" | "findings" | "github"
  url?: string
  urgent: boolean
}

export function todos(r: Repository): Todo[] {
  const name = shortName(r.full_name)
  const found: Todo[] = []
  const add = (todo: Partial<Todo> & Pick<Todo, "title" | "text" | "action">) =>
    found.push({ repository: r.full_name, to: "repository", urgent: false, ...todo })

  if (r.sync_error) {
    add({ title: `The console can’t read ${name}`, text: r.sync_error, action: "See the repository" })
  }
  if (r.last_run?.status === "failed") {
    add({
      title: `The last scan of ${name} failed`,
      text: r.last_run.error ?? "GitHub has the details.",
      action: "See the repository",
    })
  }
  if (r.config_error) {
    add({
      title: `The configuration of ${name} has a mistake`,
      text: r.config_error,
      action: "See the repository",
    })
  }
  if (r.mode === "dry_run" && r.state === "active" && r.last_run?.has_findings) {
    add({
      title: `${name} is still in dry run`,
      text: `${count(r.runs, "scan")} since ${dateText(r.connected_at)} cost ${money(r.cost_usd)}, with nothing opened on GitHub.`,
      action: "Review and go live",
      urgent: true,
    })
  }
  if (r.mode === "live" && r.important.confirmed > 0) {
    const n = r.important.confirmed
    add({
      title: `${count(n, "important finding")} in ${name} ${n === 1 ? "needs" : "need"} a decision`,
      text: "Claude confirmed them, and no fix is ready for review.",
      action: "See the findings",
      to: "findings",
      urgent: true,
    })
  }
  if (r.pulls_open > 0) {
    add({
      title: `${count(r.pulls_open, "fix", "fixes")} for ${name} ${r.pulls_open === 1 ? "waits" : "wait"} for your review`,
      text: "The fixes are in draft pull requests on GitHub.",
      action: "Open the pull requests",
      to: "github",
      url: `${r.url}/pulls?q=${encodeURIComponent("is:open is:pr head:secfix/")}`,
    })
  }
  if (r.config_pull_url) {
    add({
      title: `New settings for ${name} wait to be merged`,
      text: "secubot uses them once the pull request is merged.",
      action: "Open the pull request",
      to: "github",
      url: r.config_pull_url,
    })
  }
  return found
}

const NUMBERS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"]
export const numberWord = (n: number) => NUMBERS[n] ?? String(n)

export function headline(repositories: Repository[], waiting: Todo[]): string {
  const names = [...new Set(waiting.map((t) => shortName(t.repository)))]
  const others = repositories.length - names.length
  if (names.length === 0) return "Nothing needs you right now"
  const first = names.length > 3 ? `${numberWord(names.length)} repositories need you` : `${list(names)} ${names.length === 1 ? "needs" : "need"} you`
  if (others === 0) return first
  return `${first}. ${others === 1 ? "The other one doesn’t" : `The other ${numberWord(others).toLowerCase()} don’t`}.`
}

export function findingsText(r: Repository): { open: string; rest: string } {
  const c = r.important
  const open = openCount(c)
  const total = open + c.waiting + c.dismissed + c.fixed
  const parts = [
    c.confirmed && `${c.confirmed} confirmed`,
    c.proposed && `${c.proposed} with a fix`,
    c.pending && `${c.pending} to analyse`,
    c.waiting && `${c.waiting} without a release`,
    c.dismissed && `${c.dismissed} dismissed`,
    c.fixed && `${c.fixed} fixed`,
  ].filter(Boolean)
  if (total === 0) return { open: "None found", rest: "" }
  return { open: open ? `${open} open` : "None open", rest: ` of ${total}: ${parts.join(", ")}` }
}
