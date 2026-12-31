import { Link } from "@tanstack/react-router"
import { useState } from "react"

import type { Schema } from "@/api/client"
import { useCanChange } from "@/hooks/use-session"
import { OPEN, nextStep } from "@/lib/findings"
import { count } from "@/lib/format"
import { shortName } from "@/lib/repositories"
import { DismissDialog } from "./dismiss-dialog"
import { SeverityTag, StatusLabel } from "./labels"
import { Table } from "./layout"
import { Prose } from "./prose"

type Group = Schema["FindingGroup"]

function Places({ group }: { group: Group }) {
  const hidden = group.count - group.members.length
  return (
    <details>
      <summary className="py-0.5 text-xs text-petrol">{count(group.count, "place")}</summary>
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
            <th scope="col" className="w-24">
              Severity
            </th>
            <th scope="col" className="w-[42%]">
              Finding
            </th>
            {repository && <th scope="col">Repository</th>}
            <th scope="col">Status</th>
            <th scope="col" className="w-[24%]">
              Next step
            </th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => {
            const first = g.members[0]
            const single = g.count === 1 && first
            return (
              <tr key={`${g.repository} ${g.title} ${g.severity} ${g.status} ${g.kind}`}>
                <td>
                  <SeverityTag severity={g.severity} />
                </td>
                <th scope="row">
                  {single ? (
                    <>
                      <Link
                        to="/findings/$id"
                        params={{ id: String(first.id) }}
                        className="font-medium wrap-anywhere"
                      >
                        {g.title}
                      </Link>
                      <br />
                      <code className="text-quiet">{first.path}</code>
                    </>
                  ) : (
                    <>
                      <span className="font-medium wrap-anywhere">{g.title}</span>
                      <Places group={g} />
                    </>
                  )}
                </th>
                {repository && (
                  <td>
                    <RepositoryLink fullName={g.repository} />
                  </td>
                )}
                <td>
                  <StatusLabel status={g.status} />
                </td>
                <td className="text-quiet">
                  <Prose text={nextStep(g)} className="line-clamp-3" />
                  {g.item_url && (
                    <a href={g.item_url}>
                      {g.item_kind === "issue" ? "Issue" : "Pull request"} #{g.item_number}
                    </a>
                  )}
                  {canChange && OPEN.includes(g.status) && !g.item_url && (
                    <button type="button" className="py-0.5 text-petrol hover:underline" onClick={() => setChosen(g)}>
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
