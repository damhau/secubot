import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { localTime } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { Button } from "./button"
import { Dialog } from "./dialog"
import { Actions, Check, Field, Problem } from "./layout"

const HOURS = Array.from({ length: 24 }, (_, hour) => ({ hour, text: localTime(hour) })).sort((a, b) =>
  a.text.localeCompare(b.text),
)

export function ScheduleDialog({
  repository: r,
  onClose,
}: {
  repository: Schema["RepositoryDetail"]
  onClose: () => void
}) {
  const name = shortName(r.full_name)
  const central = r.origin === "central"
  const [hour, setHour] = useState(r.scan_hour)
  const [limit, setLimit] = useState(r.monthly_limit_usd?.toString() ?? "")
  const [paused, setPaused] = useState(r.state === "paused")
  const [leaving, setLeaving] = useState(false)
  const queries = useQueryClient()
  const navigate = useNavigate()
  const params = { path: { owner: r.full_name.split("/")[0]!, name } }
  const save = api.useMutation("patch", "/api/v1/repositories/{owner}/{name}", {
    onSuccess: async () => {
      await queries.invalidateQueries()
      onClose()
    },
  })
  const disconnect = api.useMutation("delete", "/api/v1/repositories/{owner}/{name}", {
    onSuccess: async () => {
      await navigate({ to: "/" })
      await queries.invalidateQueries()
    },
  })

  if (leaving) {
    return (
      <Dialog
        onClose={onClose}
        title={`Disconnect ${name}?`}
        description={
          central
            ? "Scans stop. Its open pull requests and issues stay on GitHub, and its history comes back if you connect it again."
            : "It leaves this console. Its own workflow keeps running on GitHub until you remove it there."
        }
      >
        <Problem error={disconnect.error} />
        <Actions>
          <Button onClick={() => setLeaving(false)}>Back</Button>
          <Button look="danger" disabled={disconnect.isPending} onClick={() => disconnect.mutate({ params })}>
            Disconnect
          </Button>
        </Actions>
      </Dialog>
    )
  }
  return (
    <Dialog onClose={onClose} title={`Schedule and limits of ${name}`}>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate({
            params,
            body: {
              scan_hour: hour,
              monthly_limit_usd: limit === "" ? null : Number(limit),
              state: paused ? "paused" : "active",
            },
          })
        }}
      >
        {central ? (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Daily scan at" hint="In your time zone.">
                <select className="field" value={hour} onChange={(e) => setHour(Number(e.target.value))}>
                  {HOURS.map((h) => (
                    <option key={h.hour} value={h.hour}>
                      {h.text}
                    </option>
                  ))}
                </select>
              </Field>
              <Field
                label="Monthly limit, in dollars"
                hint="No scan starts once the month has cost this much. Empty means no limit."
              >
                <input
                  type="number"
                  min={1}
                  max={100000}
                  step="any"
                  className="field"
                  value={limit}
                  onChange={(e) => setLimit(e.target.value)}
                />
              </Field>
            </div>
            <Check label="Pause its scans" checked={paused} onChange={(e) => setPaused(e.target.checked)} />
          </>
        ) : (
          <p>This repository runs secubot in its own workflow, which also sets the schedule.</p>
        )}
        <Problem error={save.error} />
        <Actions>
          <Button look="plain" className="mr-auto text-danger" onClick={() => setLeaving(true)}>
            Disconnect {name}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
          {central && (
            <Button type="submit" look="primary" disabled={save.isPending}>
              Save
            </Button>
          )}
        </Actions>
      </form>
    </Dialog>
  )
}
