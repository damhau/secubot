import { Link } from "@tanstack/react-router"
import { useState } from "react"

import type { Schema } from "@/api/client"
import { useCanChange } from "@/hooks/use-session"
import { OPEN, STATUS, nextStep } from "@/lib/findings"
import { capital, count } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { DismissDialog } from "./dismiss-dialog"
import { Table } from "./layout"
import { Prose } from "./prose"

type Group = Schema["FindingGroup"]

function Places({ group }: { group: Group }) {
  const hidden = group.count - group.members.length
  return (
    <details className="text-sm">
      <summary className="py-1 text-petrol">{count(group.count, "place")}</summary>
      <ul className="flex flex-col gap-1 py-1">
        {group.members.map((m) => (
          <li key={m.id}>
            <Link to="/findings/$id" params={{ id: String(m.id) }}>
              <code>{m.path || "The whole repository"}</code>
            </Link>
          </li>
        ))}
        {hidden > 0 && <li className="text-quiet">and {hidden} more</li>}
      </ul>
    </details>
  )
}

export function FindingTable({ groups, repository = true }: { groups: Group[]; repository?: boolean }) {
  const canChange = useCanChange()
  const [chosen, setChosen] = useState<Group>()
  return (
    <>
      <Table>
        <thead>
          <tr>
            <th scope="col" className="w-[42%]">
              Finding
            </th>
            <th scope="col">Severity</th>
            {repository && <th scope="col">Repository</th>}
            <th scope="col">Status</th>
            <th scope="col" className="w-[24%]">
              What’s next
            </th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const first = g.members[0]
            const status = STATUS[g.status]
            const single = g.count === 1 && first
            return (
              <tr key={`${g.repository} ${g.title} ${g.severity} ${g.status} ${g.kind}`}>
                <th scope="row">
                  {single ? (
                    <>
                      <Link
                        to="/findings/$id"
                        params={{ id: String(first.id) }}
                        className="font-semibold wrap-anywhere"
                      >
                        {g.title}
                      </Link>
                      <br />
                      <code className="text-quiet">{first.path}</code>
                    </>
                  ) : (
                    <>
                      <strong className="wrap-anywhere">{g.title}</strong>
                      <Places group={g} />
                    </>
                  )}
                </th>
                <td>{capital(g.severity)}</td>
                {repository && (
                  <td>
                    <RepositoryLink fullName={g.repository} />
                  </td>
                )}
                <td>
                  <strong className={status.tone}>{status.label}</strong>
                </td>
                <td className="text-sm">
                  <Prose text={nextStep(g)} className="line-clamp-3" />
                  {g.item_url && (
                    <a href={g.item_url}>
                      {g.item_kind === "issue" ? "Issue" : "Pull request"} #{g.item_number}
                    </a>
                  )}
                  {canChange && OPEN.includes(g.status) && !g.item_url && (
                    <button type="button" className="py-1 text-petrol underline" onClick={() => setChosen(g)}>
                      {g.count > 1 ? `Dismiss all ${g.members.length}` : "Dismiss"}
                    </button>
                  )}
                </td>
              </tr>
            )
          })}
        </tbody>
      </Table>
      {chosen && (
        <DismissDialog
          ids={chosen.members.map((m) => m.id)}
          title={chosen.title}
          repository={chosen.repository}
          onClose={() => setChosen(undefined)}
        />
      )}
    </>
  )
}

export function RepositoryLink({ fullName, className }: { fullName: string; className?: string }) {
  const [owner = "", name = ""] = fullName.split("/")
  return (
    <Link to="/repositories/$owner/$name" params={{ owner, name }} className={className} title={fullName}>
      {shortName(fullName)}
    </Link>
  )
}
