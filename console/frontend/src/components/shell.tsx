import { Link } from "@tanstack/react-router"

import { api } from "@/api/client"
import { useSession } from "@/hooks/use-session"
import { Button } from "./button"
import { Page, Panel, Problem } from "./layout"

const NAV = [
  { to: "/", label: "Repositories" },
  { to: "/findings", label: "Findings" },
  { to: "/cost", label: "Cost" },
] as const

export function Header() {
  const session = useSession().data
  const signOut = api.useMutation("delete", "/api/v1/session", {
    onSuccess: () => window.location.assign("/"),
  })
  return (
    <header className="bg-petrol text-white">
      <div className="mx-auto flex max-w-[1240px] flex-wrap items-center gap-x-8 gap-y-3 px-4 py-3.5 sm:px-8">
        <Link
          to="/"
          className="font-display text-[1.4rem] font-bold text-white no-underline hover:text-white focus-visible:outline-white"
        >
          secubot
        </Link>
        <nav aria-label="Main" className="flex grow flex-wrap gap-2">
          {NAV.map((n) => (
            <Link
              key={n.to}
              to={n.to}
              activeOptions={{ exact: n.to === "/", includeSearch: false }}
              className="rounded-md px-3.5 py-2.5 font-semibold text-white no-underline hover:bg-petrol-deep hover:text-white focus-visible:outline-white aria-[current=page]:bg-petrol-deep"
            >
              {n.label}
            </Link>
          ))}
        </nav>
        {session?.can_sign_in && (
          <span className="flex flex-wrap items-center gap-x-3 text-sm">
            {session.name}
            <button
              type="button"
              className="py-2 underline focus-visible:outline-white"
              onClick={() => signOut.mutate({})}
            >
              Sign out
            </button>
          </span>
        )}
        {session?.role === "admin" && (
          <Button asChild look="onPetrol" className="focus-visible:outline-white">
            <Link to="/connect">Connect a repository</Link>
          </Button>
        )}
      </div>
    </header>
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
    <Page className="min-h-screen max-w-lg justify-center">
      <Panel className="flex flex-col items-start gap-5 p-8">
        <h1 className="text-[2.1rem]">Sign in to secubot</h1>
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
    </Page>
  )
}
