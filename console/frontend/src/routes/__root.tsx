import { Outlet, createRootRoute } from "@tanstack/react-router"

import { Failed, Loading, Page } from "@/components/layout"
import { Shell, SignIn } from "@/components/shell"
import { useSession } from "@/hooks/use-session"

export const Route = createRootRoute({
  component: Root,
  notFoundComponent: () => (
    <Page title="This page doesn’t exist" />
  ),
  errorComponent: ({ error }) => <Failed error={error} title="This page can’t be shown" />,
})

function Root() {
  const session = useSession()
  if (session.isPending) return <Loading what="who you are" />
  if (session.error) return <Failed error={session.error} title="The console can’t be reached" />
  if (!session.data.role) return <SignIn available={session.data.can_sign_in} />
  return (
    <Shell>
      <Outlet />
    </Shell>
  )
}
