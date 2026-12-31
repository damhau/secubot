import type { Schema } from "@/api/client"
import { capital, count, money } from "./format"

type Config = Schema["ConfigOut"]
export type Value = string | number | boolean | null
export type Changes = Record<string, Value>

export function setting(config: Config, path: string): Value {
  const found = path
    .split(".")
    .reduce<unknown>((at, key) => (at as Record<string, unknown> | undefined)?.[key], config.values)
  return (found ?? null) as Value
}

export const SEVERITIES = ["info", "low", "medium", "high", "critical"]

export const DEPENDENCIES: Record<string, string> = {
  "breaking-only": "Dependabot or Renovate takes routine updates, secubot the breaking ones",
  all: "secubot takes every update that fixes a vulnerability",
  none: "secubot leaves them alone",
}

interface Row {
  name: string
  value: string
  code?: boolean
  /** The settings behind it; without any, it's set in this app. */
  paths: string[]
}

export function configRows(config: Config): Row[] {
  const get = (path: string) => setting(config, path)
  const command = (name: string, path: string): Row => {
    const value = get(path)
    return { name, value: value ? String(value) : "None", code: Boolean(value), paths: [path] }
  }
  const scan = "scanners.claude_security"
  const image = "scanners.trivy_image"
  return [
    command("Setup command", "commands.setup"),
    command("Build command", "commands.build"),
    command("Test command", "commands.test"),
    {
      name: "Findings to handle",
      value: `${capital(String(get("policy.min_severity")))} and above`,
      paths: ["policy.min_severity"],
    },
    {
      name: "Limits per scan",
      value: `${count(Number(get("policy.max_triage")), "finding")} analysed, ${count(Number(get("policy.max_prs")), "fix", "fixes")} tried`,
      paths: ["policy.max_triage", "policy.max_prs"],
    },
    {
      name: "Dependency updates",
      value: DEPENDENCIES[String(get("policy.dependencies"))] ?? String(get("policy.dependencies")),
      paths: ["policy.dependencies"],
    },
    {
      name: "Container image scan",
      value: get(`${image}.enabled`) ? `On, builds ${get(`${image}.dockerfile`)}` : "Off",
      paths: [`${image}.enabled`, `${image}.dockerfile`],
    },
    {
      name: "Claude Security scan",
      value: get(`${scan}.enabled`)
        ? `Every ${count(Number(get(`${scan}.every_days`)), "day")}, up to ${money(Number(get(`${scan}.budget_usd`)))} each time`
        : "Off",
      paths: [`${scan}.enabled`, `${scan}.every_days`, `${scan}.budget_usd`],
    },
  ]
}

export function setIn(config: Config, paths: string[]): string {
  const given = paths.some((p) => config.given.some((g) => g === p || g.startsWith(`${p}.`)))
  if (!given) return "Default"
  return config.draft ? "Draft" : "Repository"
}

/** The lines of `after` that `before` doesn't have. */
export function changedLines(before: string, after: string): { text: string; isNew: boolean }[] {
  const left = before.split("\n")
  return after
    .trimEnd()
    .split("\n")
    .map((text) => {
      const at = left.indexOf(text)
      if (at >= 0) left.splice(at, 1)
      return { text, isNew: at < 0 }
    })
}
