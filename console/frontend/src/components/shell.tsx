import { Link } from "@tanstack/react-router"
import type { ReactNode } from "react"

import { api } from "@/api/client"
import { useCanChange, useSession } from "@/hooks/use-session"
import { openCount } from "@/lib/findings"
import { Button } from "./button"
import { Panel, Problem } from "./layout"

const NAV = [
  {
    to: "/",
    label: "Repositories",
    icon: <path d="M4 19.5V5a2 2 0 0 1 2-2h14v14H6a2.5 2.5 0 0 0 0 5h14v-5" />,
  },
  {
    to: "/findings",
    label: "Findings",
    icon: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 8.5v4M12 15.8v.1" />,
  },
  { to: "/cost", label: "Cost", icon: <path d="M4 20V10M10 20V4M16 20v-7M21 20H3" /> },
  {
    to: "/access",
    label: "Claude",
    icon: <path d="M15.5 14.5a5.5 5.5 0 1 0-5.2-3.7L3 18v3h4v-2.5h2.5V16l1.7-1.7a5.5 5.5 0 0 0 4.3.2zM16.5 7.5v.1" />,
  },
] as const

function Icon({ children }: { children: ReactNode }) {
  return (
    <svg
      aria-hidden
      viewBox="0 0 24 24"
      className="size-4 shrink-0 fill-none stroke-current stroke-[1.8] max-md:hidden"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {children}
    </svg>
  )
}

function Brand() {
  return (
    <span className="flex items-center gap-2.5 text-[0.9375rem] font-semibold text-ink">
      <img src="/assets/icon.svg" alt="" className="size-6" />
      secubot
    </span>
  )
}

function OpenFindings() {
  const repositories = api.useQuery("get", "/api/v1/repositories").data ?? []
  const open = repositories.reduce((sum, r) => sum + openCount(r.important), 0)
  if (open === 0) return null
  return (
    <span className="text-xs font-normal text-quiet tabular-nums md:ml-auto">
      {open.toLocaleString("en-US")}
      <span className="sr-only"> open</span>
    </span>
  )
}

function Account() {
  const session = useSession().data
  const signOut = api.useMutation("delete", "/api/v1/session", {
    onSuccess: () => window.location.assign("/"),
  })
  if (!session?.can_sign_in) return null
  return (
    <div className="flex min-w-0 items-center gap-x-3 text-xs md:mt-auto md:flex-wrap md:justify-between md:border-t md:px-2 md:pt-3">
      <span className="truncate font-medium md:w-full" title={session.name ?? undefined}>
        {session.name}
      </span>
      <span className="text-quiet max-md:hidden">{session.role === "admin" ? "Administrator" : "Viewer"}</span>
      <button
        type="button"
        className="py-1 whitespace-nowrap text-petrol hover:underline"
        onClick={() => signOut.mutate({})}
      >
        Sign out
      </button>
    </div>
  )
}

export function Shell({ children }: { children: ReactNode }) {
  const canChange = useCanChange()
  return (
    <div className="min-h-dvh md:flex">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b bg-ground px-4 pt-3 pb-2 md:sticky md:top-0 md:h-dvh md:w-56 md:shrink-0 md:flex-col md:flex-nowrap md:items-stretch md:justify-start md:gap-5 md:overflow-y-auto md:border-r md:border-b-0 md:px-3 md:py-4">
        <Link to="/" className="rounded hover:no-underline md:px-2">
          <Brand />
        </Link>
        <nav aria-label="Main" className="flex gap-0.5 max-md:order-last max-md:w-full md:flex-col">
          {NAV.filter((n) => canChange || n.to !== "/access").map((n) => (
            <Link
              key={n.to}
              to={n.to}
              activeOptions={{ exact: n.to === "/", includeSearch: false }}
              className="flex items-center gap-2.5 rounded-md px-2.5 py-2 leading-4.5 font-medium text-[#3c4a50] hover:bg-[#ebeef0] hover:no-underline aria-[current=page]:bg-[#e3e9ea] aria-[current=page]:font-semibold aria-[current=page]:text-petrol"
            >
              <Icon>{n.icon}</Icon>
              {n.label}
              {n.to === "/findings" && <OpenFindings />}
            </Link>
          ))}
        </nav>
        <Account />
      </div>
      <div className="min-w-0 grow">{children}</div>
    </div>
  )
}

const REASONS: Record<string, string> = {
  setup: "Sign-in isn’t set up on this console yet.",
  unreachable: "The console can’t reach Microsoft. Try again in a moment.",
  expired: "That sign-in took too long or was already used. Start again.",
  "no-role": "Your account has no role here. Ask an administrator to add you to a group in Entra ID.",
}

export function SignIn({ available }: { available: boolean }) {
  const reason = new URLSearchParams(window.location.search).get("sign_in")
  return (
    <main className="flex min-h-dvh items-center justify-center bg-ground p-4">
      <Panel className="flex w-full max-w-sm flex-col gap-5 p-6">
        <Brand />
        <h1>Sign in to secubot</h1>
        {reason && (
          <Problem error={new Error(REASONS[reason] ?? "The sign-in failed. The console’s log says why.")} />
        )}
        {available ? (
          <Button asChild look="primary">
            <a href="/auth/entra/login">Sign in with Microsoft</a>
          </Button>
        ) : (
          <p>Sign-in with Entra ID isn’t set up on this console yet.</p>
        )}
      </Panel>
    </main>
  )
}
