import { useQueryClient } from "@tanstack/react-query"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { type Changes, DEPENDENCIES, SEVERITIES, type Value, changedLines, setting } from "@/lib/config"
import { capital } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { Button } from "./button"
import { Dialog } from "./dialog"
import { Actions, Check, Field, Problem } from "./layout"

type Detail = Schema["RepositoryDetail"]

const IMAGE = "scanners.trivy_image"
const TEXTS = [
  "commands.setup",
  "commands.build",
  "commands.test",
  `${IMAGE}.dockerfile`,
  `${IMAGE}.context`,
  `${IMAGE}.target`,
]
const NUMBERS = [
  "policy.max_triage",
  "policy.max_prs",
  "scanners.claude_security.every_days",
  "scanners.claude_security.budget_usd",
]
const CHOICES = [
  "policy.min_severity",
  "policy.dependencies",
  `${IMAGE}.enabled`,
  "scanners.claude_security.enabled",
]

export function ConfigDialog({ repository: r, onClose }: { repository: Detail; onClose: () => void }) {
  const [values, setValues] = useState<Record<string, Value>>(() =>
    Object.fromEntries([...TEXTS, ...NUMBERS, ...CHOICES].map((p) => [p, setting(r.config, p)])),
  )
  const queries = useQueryClient()
  const params = { path: { owner: r.full_name.split("/")[0]!, name: shortName(r.full_name) } }
  const preview = api.useMutation("post", "/api/v1/repositories/{owner}/{name}/config/preview")
  const save = api.useMutation("post", "/api/v1/repositories/{owner}/{name}/config", {
    onSuccess: async () => {
      await queries.invalidateQueries()
      onClose()
    },
  })

  const set = (path: string, value: Value) => setValues((v) => ({ ...v, [path]: value }))
  const changes: Changes = Object.fromEntries(
    Object.entries(values).filter(([path, value]) => value !== setting(r.config, path)),
  )
  const text = (path: string) => ({
    className: "field font-mono",
    value: String(values[path] ?? ""),
    onChange: (e: { target: { value: string } }) => set(path, e.target.value || null),
  })
  const number = (path: string, min: number, max: number) => ({
    type: "number",
    required: true,
    min,
    max,
    className: "field",
    value: String(values[path] ?? ""),
    onChange: (e: { target: { value: string } }) =>
      set(path, e.target.value === "" ? null : Number(e.target.value)),
  })
  const name = shortName(r.full_name)

  if (preview.data) {
    const opens = preview.data.opens_pull_request
    return (
      <Dialog
        onClose={onClose}
        title={opens ? `Open a pull request on ${name}?` : "Save these settings?"}
        description={
          opens
            ? r.config_pull_url
              ? "The changes are added to the pull request that is already open. secubot uses them once it’s merged."
              : "secubot uses the new settings once you merge it."
            : `Nothing changes on GitHub yet. The next scan uses them, and they are proposed to ${name} when you go live.`
        }
      >
        <pre className="max-h-96 overflow-auto rounded-md bg-ground py-3 font-mono text-xs">
          {changedLines(preview.data.before, preview.data.after).map((line, i) => (
            <span
              key={i}
              className={
                line.isNew
                  ? "block border-l-2 border-proposed bg-proposed/12 px-3"
                  : "block border-l-2 border-transparent px-3"
              }
            >
              {line.isNew && <span className="sr-only">New: </span>}
              {line.text || " "}
            </span>
          ))}
        </pre>
        <Problem error={save.error} />
        <Actions>
          <Button onClick={() => preview.reset()}>Back</Button>
          <Button
            look="primary"
            disabled={save.isPending}
            onClick={() => save.mutate({ params, body: { changes } })}
          >
            {save.isPending ? "Saving…" : opens ? "Open the pull request" : "Save"}
          </Button>
        </Actions>
      </Dialog>
    )
  }

  return (
    <Dialog
      onClose={onClose}
      title={`Edit the configuration of ${name}`}
      description={
        <>
          Other settings, such as paths to skip, are in <code>.secfix.yml</code>.
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          preview.mutate({ params, body: { changes } })
        }}
      >
        <Field label="Setup command">
          <input {...text("commands.setup")} />
        </Field>
        <Field label="Build command">
          <input {...text("commands.build")} />
        </Field>
        <Field label="Test command" hint="A fix only becomes a pull request when this passes.">
          <input {...text("commands.test")} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Findings to handle">
            <select
              className="field"
              value={String(values["policy.min_severity"])}
              onChange={(e) => set("policy.min_severity", e.target.value)}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {capital(s)} and above
                </option>
              ))}
            </select>
          </Field>
          <Field label="Analysed per scan">
            <input {...number("policy.max_triage", 0, 50)} />
          </Field>
          <Field label="Fixes per scan">
            <input {...number("policy.max_prs", 0, 20)} />
          </Field>
        </div>
        <Field label="Dependency updates">
          <select
            className="field"
            value={String(values["policy.dependencies"])}
            onChange={(e) => set("policy.dependencies", e.target.value)}
          >
            {Object.entries(DEPENDENCIES).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        <div className="flex flex-col gap-3">
          <Check
            label="Build the container image and scan it"
            checked={values[`${IMAGE}.enabled`] === true}
            onChange={(e) => set(`${IMAGE}.enabled`, e.target.checked)}
          />
          {values[`${IMAGE}.enabled`] === true && (
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Dockerfile" hint="Without this file, no image is scanned.">
                <input {...text(`${IMAGE}.dockerfile`)} />
              </Field>
              <Field label="Build folder" hint="A dot is the whole repository.">
                <input {...text(`${IMAGE}.context`)} />
              </Field>
              <Field label="Stage" hint="Empty builds the last one.">
                <input {...text(`${IMAGE}.target`)} />
              </Field>
            </div>
          )}
        </div>
        <div className="flex flex-col gap-3">
          <Check
            label="Claude Security also reads the whole code base"
            checked={values["scanners.claude_security.enabled"] === true}
            onChange={(e) => set("scanners.claude_security.enabled", e.target.checked)}
          />
          {values["scanners.claude_security.enabled"] === true && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Days between these scans">
                <input {...number("scanners.claude_security.every_days", 1, 90)} />
              </Field>
              <Field label="Budget for each, in dollars">
                <input {...number("scanners.claude_security.budget_usd", 1, 1000)} />
              </Field>
            </div>
          )}
        </div>
        <Problem error={preview.error} />
        <Actions>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            type="submit"
            look="primary"
            disabled={preview.isPending || Object.keys(changes).length === 0}
          >
            {preview.isPending ? "Checking…" : "Preview the changes"}
          </Button>
        </Actions>
      </form>
    </Dialog>
  )
}
