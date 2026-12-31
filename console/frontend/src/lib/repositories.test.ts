import { describe, expect, it } from "vitest"

import { duration, list, onWhen, when } from "./format"
import { type Repository, findingsText, headline, todos } from "./repositories"

const none = { confirmed: 0, proposed: 0, pending: 0, waiting: 0, dismissed: 0, excluded: 0, fixed: 0 }

const repository = (name: string, changes: Partial<Repository> = {}) =>
  ({
    full_name: `octo/${name}`,
    url: `https://github.com/octo/${name}`,
    mode: "live",
    state: "active",
    connected_at: "2026-01-05T08:00:00Z",
    findings: none,
    important: none,
    last_run: { status: "succeeded", has_findings: true, error: null },
    runs: 3,
    cost_usd: 4.5,
    pulls_open: 0,
    config_error: null,
    config_pull_url: null,
    sync_error: null,
    ...changes,
  }) as Repository

const said = (...all: Repository[]) => headline(all, all.flatMap(todos))

describe("the headline", () => {
  it("names who needs someone", () => {
    const dry = repository("shop", { mode: "dry_run" })
    expect(said(repository("a"), repository("b"))).toBe("Nothing needs you right now")
    expect(said(dry)).toBe("shop needs you")
    expect(said(dry, repository("a"))).toBe("shop needs you. The other one doesn’t.")
    expect(said(dry, repository("a"), repository("b"))).toBe("shop needs you. The other two don’t.")
    expect(said(...["a", "b", "c", "d"].map((n) => repository(n, { pulls_open: 1 })))).toBe(
      "Four repositories need you",
    )
  })
})

describe("what waits for someone", () => {
  it("counts a dry run only when it can be reviewed", () => {
    const waiting = { status: "waiting", has_findings: false } as Repository["last_run"]
    expect(todos(repository("a", { mode: "dry_run", last_run: waiting }))).toEqual([])
    expect(todos(repository("a", { mode: "dry_run", state: "paused" }))).toEqual([])
    const [todo] = todos(repository("a", { mode: "dry_run" }))
    expect(todo?.text).toContain("3 scans since")
    expect(todo?.text).toContain("$4.50")
  })
  it("leaves confirmed findings of a dry run to its review", () => {
    const confirmed = { ...none, confirmed: 1 }
    expect(todos(repository("a", { mode: "dry_run", important: confirmed }))).toHaveLength(1)
    expect(todos(repository("a", { important: confirmed }))[0]?.title).toBe(
      "1 important finding in a needs a decision",
    )
  })
})

describe("text", () => {
  it("adds findings up, without those left out", () => {
    const important = { ...none, confirmed: 1, pending: 2, dismissed: 4, excluded: 90 }
    expect(findingsText(repository("a", { important }))).toEqual({
      open: "3 open",
      rest: " of 7: 1 confirmed, 2 to analyse, 4 dismissed",
    })
  })
  it("uses days people know", () => {
    const now = new Date(2026, 2, 10, 9)
    expect(when(new Date(2026, 2, 9, 23, 5).toISOString(), now)).toBe("yesterday at 23:05")
    expect(when(new Date(2026, 2, 11, 0, 5).toISOString(), now)).toBe("tomorrow at 00:05")
    expect(when(new Date(2026, 1, 1).toISOString(), now)).toBe("1 February")
    expect(when(new Date(2025, 1, 1).toISOString(), now)).toBe("1 February 2025")
    expect(onWhen(new Date(2026, 1, 1).toISOString(), now)).toBe("on 1 February")
    expect(onWhen(new Date(2026, 2, 10, 5).toISOString(), now)).toBe("today at 05:00")
  })
  it("reads naturally", () => {
    expect(list(["a", "b", "c"])).toBe("a, b and c")
    expect(duration("2026-01-01T00:00:00Z", "2026-01-01T01:05:00Z")).toBe("1 hour 5 minutes")
  })
})
