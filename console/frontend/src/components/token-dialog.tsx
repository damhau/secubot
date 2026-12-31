import { useQueryClient } from "@tanstack/react-query"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { dateText } from "@/lib/format"
import { Button } from "./button"
import { Dialog } from "./dialog"
import { Actions, Check, Field, Problem } from "./layout"

const DAYS = [30, 90, 365]

export function TokenDialog({ url, onClose }: { url: string; onClose: () => void }) {
  const [name, setName] = useState("Claude Code")
  const [days, setDays] = useState(90)
  const [canChange, setCanChange] = useState(false)
  const queries = useQueryClient()
  const create = api.useMutation("post", "/api/v1/tokens", {
    onSuccess: () => queries.invalidateQueries(),
  })
  if (create.data) return <NewToken url={url} token={create.data} onClose={onClose} />
  return (
    <Dialog
      onClose={onClose}
      title="Create an access token"
      description="Claude signs in with it instead of your Microsoft account."
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate({ body: { name, days, can_change: canChange } })
        }}
      >
        <Field label="Name" hint="So that you recognise it later, such as the computer it’s used on.">
          <input
            required
            autoFocus
            maxLength={60}
            className="field"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Field>
        <Field label="Valid for">
          <select className="field" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d} days
              </option>
            ))}
          </select>
        </Field>
        <div>
          <Check
            label="Allow changes"
            checked={canChange}
            onChange={(e) => setCanChange(e.target.checked)}
          />
          <p className="text-xs text-quiet">
            Claude can then start scans, which cost money, and dismiss or reopen findings. Without it,
            Claude can only read.
          </p>
        </div>
        <Problem error={create.error} />
        <Actions>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" look="primary" disabled={create.isPending || !name.trim()}>
            {create.isPending ? "Creating…" : "Create token"}
          </Button>
        </Actions>
      </form>
    </Dialog>
  )
}

function NewToken({ url, token, onClose }: { url: string; token: Schema["NewToken"]; onClose: () => void }) {
  return (
    <Dialog
      onClose={onClose}
      title="Copy this now"
      description={`The token is shown only this once. It works until ${dateText(token.expires_at)}.`}
    >
      <Copyable
        label="Run this in a terminal to add secubot to Claude Code"
        text={`claude mcp add --scope user --transport http secubot ${url} --header "Authorization: Bearer ${token.token}"`}
      />
      <Copyable label="Or use the token itself in another MCP client" text={token.token} />
      <Actions>
        <Button look="primary" onClick={onClose}>
          Done
        </Button>
      </Actions>
    </Dialog>
  )
}

function Copyable({ label, text }: { label: string; text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center justify-between gap-3 text-sm">
        <span className="font-medium">{label}</span>
        <Button
          look="plain"
          aria-label={`Copy: ${label}`}
          onClick={async () => {
            await navigator.clipboard.writeText(text)
            setCopied(true)
          }}
        >
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <code className="rounded-md border bg-ground px-3 py-2 select-all">{text}</code>
    </div>
  )
}
