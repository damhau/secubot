import { useQueryClient } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { Dialog } from "@/components/dialog"
import { Actions, Failed, Loading, Page, Panel, Problem, Table } from "@/components/layout"
import { TokenDialog } from "@/components/token-dialog"
import { useCanChange } from "@/hooks/use-session"
import { dateText, onWhen, when } from "@/lib/format"

export const Route = createFileRoute("/access")({ component: AccessPage })

const TITLE = "Claude access"

function AccessPage() {
  const canChange = useCanChange()
  if (!canChange) return <Page title={TITLE} note="Only administrators can give Claude access." />
  return <Tokens />
}

function Tokens() {
  const [creating, setCreating] = useState(false)
  const [revoking, setRevoking] = useState<Schema["TokenOut"]>()
  const found = api.useQuery("get", "/api/v1/tokens")
  if (found.isPending) return <Loading what="the access tokens" />
  if (found.error) return <Failed error={found.error} title="The access tokens can’t be shown" />
  const { url, tokens } = found.data
  return (
    <Page
      title={TITLE}
      note="With an access token, Claude can answer questions about your repositories, findings and cost."
      actions={
        <Button look="primary" onClick={() => setCreating(true)}>
          Create token
        </Button>
      }
    >
      {tokens.length === 0 ? (
        <Panel className="flex flex-col gap-2">
          <h2>Ask Claude about your findings</h2>
          <p className="max-w-[80ch]">
            Create a token and add secubot to Claude Code with the command you get. Then ask, for example,
            “What should I fix first?” or “Why was this finding dismissed?”
          </p>
        </Panel>
      ) : (
        <Table className="min-w-[46rem]">
          <thead>
            <tr>
              {["Name", "Created by", "Can", "Last used", "Expires"].map((h) => (
                <th key={h} scope="col">
                  {h}
                </th>
              ))}
              <th scope="col">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {tokens.map((t) => (
              <tr key={t.id}>
                <th scope="row" className="wrap-anywhere">
                  <span className="font-medium">{t.name}</span>
                </th>
                <td className="wrap-anywhere">{t.owner}</td>
                <td>{t.can_change ? "Read and change" : "Read"}</td>
                <td>{t.last_used_at ? when(t.last_used_at) : "Never"}</td>
                <td>{new Date(t.expires_at) < new Date() ? "Expired" : dateText(t.expires_at)}</td>
                <td className="text-right">
                  <Button look="plain" aria-label={`Revoke ${t.name}`} onClick={() => setRevoking(t)}>
                    Revoke
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <p className="max-w-[90ch] text-sm text-quiet">
        MCP clients connect to <code>{url}</code>. A token works until it expires or you revoke it, even if
        its creator loses access to this console.
      </p>
      {creating && <TokenDialog url={url} onClose={() => setCreating(false)} />}
      {revoking && <RevokeDialog token={revoking} onClose={() => setRevoking(undefined)} />}
    </Page>
  )
}

function RevokeDialog({ token, onClose }: { token: Schema["TokenOut"]; onClose: () => void }) {
  const queries = useQueryClient()
  const revoke = api.useMutation("delete", "/api/v1/tokens/{token_id}", {
    onSuccess: async () => {
      await queries.invalidateQueries()
      onClose()
    },
  })
  return (
    <Dialog
      onClose={onClose}
      title={`Revoke ${token.name}?`}
      description={
        token.last_used_at
          ? `It was last used ${onWhen(token.last_used_at)}. Whatever uses it loses access at once.`
          : "It was never used."
      }
    >
      <Problem error={revoke.error} />
      <Actions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          look="danger"
          disabled={revoke.isPending}
          onClick={() => revoke.mutate({ params: { path: { token_id: token.id } } })}
        >
          {revoke.isPending ? "Revoking…" : "Revoke"}
        </Button>
      </Actions>
    </Dialog>
  )
}
