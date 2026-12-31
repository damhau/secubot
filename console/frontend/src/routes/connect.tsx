import { useQueryClient } from "@tanstack/react-query"
import { Link, createFileRoute } from "@tanstack/react-router"
import { useState } from "react"

import { type Schema, api } from "@/api/client"
import { Button } from "@/components/button"
import { Actions, Check, Field, Page, Panel, Problem } from "@/components/layout"
import { useCanChange } from "@/hooks/use-session"
import { cn } from "@/lib/cn"
import { list } from "@/lib/format"
import { ownerOf, shortName } from "@/lib/repositories"

export const Route = createFileRoute("/connect")({ component: Connect })

const STEPS = ["Repository", "Setup", "Dry run"]

function Connect() {
  const canChange = useCanChange()
  const [chosen, setChosen] = useState<string>()
  const [step, setStep] = useState(0)
  if (!canChange) {
    return (
      <Page title="Only administrators can connect repositories" />
    )
  }
  return (
    <Page
      title="Connect a repository"
      note="It starts with a dry run, which opens nothing on GitHub"
      crumbs={[
        <Link key="repositories" to="/">
          Repositories
        </Link>,
        "Connect",
      ]}
    >
      <ol className="flex flex-wrap gap-x-7 gap-y-2 text-sm">
        {STEPS.map((name, i) => (
          <li
            key={name}
            aria-current={i === step ? "step" : undefined}
            className="flex items-center gap-2 text-quiet aria-[current=step]:font-semibold aria-[current=step]:text-ink"
          >
            <span
              className={cn(
                "flex size-5 items-center justify-center rounded-full border text-xs",
                i <= step ? "border-petrol bg-petrol text-white" : "border-field",
              )}
            >
              {i + 1}
            </span>
            {name}
          </li>
        ))}
      </ol>
      <Panel className="max-w-2xl p-5">
        {step === 0 && (
          <Choose
            chosen={chosen}
            onChoose={setChosen}
            onNext={() => setStep(1)}
          />
        )}
        {step === 1 && chosen && (
          <Setup fullName={chosen} onBack={() => setStep(0)} onDone={() => setStep(2)} />
        )}
        {step === 2 && chosen && (
          <Progress
            fullName={chosen}
            onAnother={() => {
              setChosen(undefined)
              setStep(0)
            }}
          />
        )}
      </Panel>
    </Page>
  )
}

function Choose({
  chosen,
  onChoose,
  onNext,
}: {
  chosen?: string
  onChoose: (fullName: string) => void
  onNext: () => void
}) {
  const [filter, setFilter] = useState("")
  const found = api.useQuery("get", "/api/v1/connect")
  if (found.isPending) return <p role="status">Asking GitHub for your repositories…</p>
  if (found.error) return <Problem error={found.error} title="GitHub’s list can’t be read" />
  const { repositories, owners, install_url } = found.data
  const free = repositories.filter((r) => !r.connected && r.full_name.toLowerCase().includes(filter.toLowerCase()))
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault()
        onNext()
      }}
    >
      <div>
        <h2>Which repository?</h2>
        <p className="text-quiet">These are the repositories the secubot GitHub App can reach.</p>
      </div>
      {repositories.length > 10 && (
        <input
          type="search"
          aria-label="Filter by name"
          placeholder="Filter by name"
          className="field"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      )}
      {owners.map((owner) => {
        const own = free.filter((r) => ownerOf(r.full_name) === owner)
        const connected = repositories.filter((r) => r.connected && ownerOf(r.full_name) === owner)
        return (
          <fieldset key={owner} className="flex flex-col">
            <legend className="pb-1.5 text-xs text-quiet">{owner}</legend>
            <div className="max-h-96 overflow-y-auto rounded-md border">
              {own.map((r) => (
                <label key={r.full_name} className="flex items-center gap-3 border-t px-3 py-2 first:border-t-0 hover:bg-ground">
                  <input
                    type="radio"
                    name="repository"
                    required
                    className="size-4 accent-petrol"
                    checked={chosen === r.full_name}
                    onChange={() => onChoose(r.full_name)}
                  />
                  <span>
                    <span className="font-medium">{shortName(r.full_name)}</span>
                    <span className="block text-xs text-quiet">
                      {r.private ? "Private" : "Public"}
                      {r.language && `, ${r.language}`}
                    </span>
                  </span>
                </label>
              ))}
            </div>
            {connected.length > 0 && (
              <p className="flex flex-wrap justify-between gap-x-4 px-1 pt-2 text-xs text-quiet">
                <span>{list(connected.map((r) => shortName(r.full_name)))}</span>
                <span>Already connected</span>
              </p>
            )}
          </fieldset>
        )
      })}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-md bg-ground px-4 py-3">
        <p className="flex-[1_1_18rem]">
          <strong className="block">Don’t see it, or is it in another organisation?</strong>
          Give the GitHub App access there first, then come back and reload this page.
        </p>
        <Button asChild>
          <a href={install_url} target="_blank" rel="noreferrer">
            Add on GitHub
          </a>
        </Button>
      </div>
      <Actions>
        <Button type="submit" look="primary" disabled={!chosen}>
          {chosen ? `Check ${shortName(chosen)}` : "Check the setup"}
        </Button>
      </Actions>
    </form>
  )
}

interface StepProps {
  fullName: string
  onBack: () => void
  onDone: () => void
}

function Setup({ fullName, onBack, onDone }: StepProps) {
  const path = { owner: ownerOf(fullName), name: shortName(fullName) }
  const found = api.useQuery(
    "get",
    "/api/v1/connect/{owner}/{name}",
    { params: { path } },
    { staleTime: Infinity, gcTime: 0 },
  )
  if (found.isPending) return <p role="status">Looking at the files of {path.name}…</p>
  if (found.error) {
    return (
      <div className="flex flex-col items-start gap-4">
        <Problem error={found.error} title={`${path.name} can’t be checked`} />
        <Button onClick={onBack}>Back</Button>
      </div>
    )
  }
  return <SetupForm setup={found.data} onBack={onBack} onDone={onDone} fullName={fullName} />
}

function SetupForm({ setup: s, fullName, onBack, onDone }: StepProps & { setup: Schema["SetupProposal"] }) {
  const name = shortName(fullName)
  const queries = useQueryClient()
  const [commands, setCommands] = useState(s.commands)
  const [prs, setPrs] = useState(String(s.max_prs))
  const [limit, setLimit] = useState("50")
  const [dependabot, setDependabot] = useState(true)
  const connect = api.useMutation("post", "/api/v1/repositories", {
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["get", "/api/v1/repositories"] })
      onDone()
    },
  })
  const own = s.workflow !== null
  const command = (key: "setup" | "build" | "test") => ({
    className: "field font-mono",
    value: commands[key] ?? "",
    onChange: (e: { target: { value: string } }) =>
      setCommands((c) => ({ ...c, [key]: e.target.value || null })),
  })
  const seen = [...s.projects, ...(s.has_dockerfile ? ["a Dockerfile"] : [])]
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault()
        connect.mutate({
          body: {
            full_name: s.full_name,
            origin: own ? "own" : "central",
            commands,
            max_prs: Number(prs),
            monthly_limit_usd: limit === "" ? null : Number(limit),
            dependabot: dependabot && !s.dependency_updates,
          },
        })
      }}
    >
      <div>
        <h2>Check the setup for {name}</h2>
        <p className="text-quiet">
          {seen.length > 0
            ? `Found: ${list(seen)}.`
            : "No Go, Python or Node project found. Secrets and infrastructure files are still scanned."}
        </p>
      </div>
      {own ? (
        <p className="rounded-md bg-ground px-4 py-3">
          <strong className="block">{name} already runs secubot itself</strong>
          Its workflow <code>{s.workflow}</code> keeps doing the scans. This console shows their results.
          To let the console start them instead, remove that file first.
        </p>
      ) : s.has_config ? (
        <p className="rounded-md bg-ground px-4 py-3">
          <strong className="block">It has a configuration already</strong>
          Scans use its <code>.secfix.yml</code>.
          {s.config_error && (
            <span className="block whitespace-pre-line text-attention-ink">It has a mistake: {s.config_error}</span>
          )}
        </p>
      ) : (
        <>
          <Field label="Setup command">
            <input {...command("setup")} />
          </Field>
          <Field label="Build command">
            <input {...command("build")} />
          </Field>
          <Field
            label="Test command"
            hint={
              commands.test
                ? "A fix only becomes a pull request when this passes."
                : "Without tests, a fix is only checked by the build and by scanning again."
            }
          >
            <input {...command("test")} />
          </Field>
        </>
      )}
      {!own && (
        <div className="grid gap-4 sm:grid-cols-2">
          {!s.has_config && (
            <Field label="Fixes per scan, at most">
              <input
                type="number"
                required
                min={0}
                max={20}
                className="field"
                value={prs}
                onChange={(e) => setPrs(e.target.value)}
              />
            </Field>
          )}
          <Field label="Monthly spending limit, in dollars" hint="Empty means no limit.">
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
      )}
      {!own && !s.has_config && !s.dependency_updates && (
        <Check
          label="Let Dependabot handle routine dependency updates"
          checked={dependabot}
          onChange={(e) => setDependabot(e.target.checked)}
        />
      )}
      <Problem error={connect.error} />
      <Actions>
        <Button className="mr-auto" onClick={onBack}>
          Back
        </Button>
        <Button type="submit" look="primary" disabled={connect.isPending}>
          {connect.isPending ? "Connecting…" : own ? `Connect ${name}` : "Start the dry run"}
        </Button>
      </Actions>
    </form>
  )
}

function Progress({ fullName, onAnother }: { fullName: string; onAnother: () => void }) {
  const path = { owner: ownerOf(fullName), name: shortName(fullName) }
  const found = api.useQuery(
    "get",
    "/api/v1/repositories/{owner}/{name}",
    { params: { path } },
    { refetchInterval: 5_000 },
  )
  const own = found.data?.origin === "own"
  const run = found.data?.last_run
  const texts = {
    waiting: "The dry run starts in a moment",
    running: "The dry run is running",
    succeeded: "The dry run is finished",
    failed: "The dry run failed",
  }
  return (
    <div className="flex flex-col gap-4">
      <div aria-live="polite">
        <h2>{own ? `${path.name} is connected` : run ? texts[run.status] : "Connected"}</h2>
        <p className="text-quiet">
          {own
            ? "Its past scans appear here in a few minutes."
            : "Nothing is opened on GitHub. A scan can take an hour or more, and you can leave this page."}
        </p>
        <Problem error={run?.status === "failed" && new Error(run.error ?? "GitHub has the details.")} />
      </div>
      {!own && (
        <ol className="flex list-decimal flex-col gap-1 pl-5">
          <li>Scanners read the code and the dependencies</li>
          <li>Claude checks which findings are real</li>
          <li>Claude writes fixes and runs your tests</li>
          <li>You review the result and go live</li>
        </ol>
      )}
      <Actions>
        <Button onClick={onAnother}>Connect another</Button>
        <Button asChild look="primary">
          <Link to="/repositories/$owner/$name" params={path}>
            Open {path.name}
          </Link>
        </Button>
      </Actions>
    </div>
  )
}
