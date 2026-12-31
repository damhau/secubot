import { useQueryClient } from "@tanstack/react-query"
import { useState } from "react"

import { api } from "@/api/client"
import { count } from "@/lib/format"
import { Button } from "./button"
import { Dialog } from "./dialog"
import { Field, Problem } from "./layout"

const SHORTEST = 10

export function DismissDialog({
  ids,
  title,
  repository,
  onClose,
}: {
  ids: number[]
  title: string
  repository: string
  onClose: () => void
}) {
  const [reason, setReason] = useState("")
  const queries = useQueryClient()
  const dismiss = api.useMutation("post", "/api/v1/findings/dismiss", {
    onSuccess: async () => {
      await queries.invalidateQueries()
      onClose()
    },
  })
  return (
    <Dialog
      onClose={onClose}
      title={ids.length === 1 ? "Dismiss this finding" : `Dismiss ${count(ids.length, "finding")}`}
      description={`${title}, in ${repository}`}
    >
      <form
        className="flex flex-col gap-5"
        onSubmit={(e) => {
          e.preventDefault()
          dismiss.mutate({ body: { ids, reason } })
        }}
      >
        <Field
          label="Why is this not a problem?"
          hint={`At least ${SHORTEST} characters. The reason is saved in ${repository}, on its secfix-state branch, so everyone who can read the repository can read it. Your name stays here.`}
        >
          <textarea
            required
            autoFocus
            rows={3}
            minLength={SHORTEST}
            maxLength={500}
            className="field"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
        <Problem error={dismiss.error} />
        <div className="flex flex-wrap gap-3">
          <Button type="submit" look="primary" disabled={dismiss.isPending || reason.trim().length < SHORTEST}>
            {dismiss.isPending ? "Dismissing…" : "Dismiss"}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  )
}
