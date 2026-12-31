# secubot

A daily GitHub Actions pipeline that finds security issues with deterministic scanners,
has Claude check whether each one is actually exploitable, and opens **draft** pull
requests with verified fixes. Anything it can't fix with confidence becomes an issue for a
human. It never merges anything.

```mermaid
flowchart LR
  subgraph scan["1 · scan (read-only)"]
    T[trivy fs / image] & G[govulncheck · gosec] & P[bandit · pip-audit] & S[semgrep]
    C[Claude Security<br/>opt-in, every N days]
  end
  scan -->|SARIF| CS[(Code Scanning)]
  scan -->|SARIF| N["2 · normalise + dedup<br/>fingerprint · cluster · state · top N"]
  N --> TR["3 · triage<br/>Claude, read-only<br/>analysis → adversarial challenge"]
  TR -->|false positive| SUP[(secfix-state<br/>suppressions + expiry)]
  TR -->|uncertain / secret / injection| ISS[issue]
  TR -->|true positive| FX["4 · fix (matrix)<br/>Claude, narrow tools<br/>build · test · rescan · ≤3 tries"]
  TR -->|uncertain dependency, minor/patch bump| FX
  FX -->|failed / blocked| ISS
  FX -->|verified patch| PUB["5 · publish (no model)<br/>re-validate patch<br/>branch secfix/&lt;id&gt;"]
  PUB --> PR[draft PR · label security]
```

| Stage | What runs | Tokens it holds |
|---|---|---|
| **claude-security** (opt-in) | The [Claude Security](docs/architecture.md#claude-security) plugin reviews the code with Claude every `every_days` days. The runs in between reuse its SARIF, which joins the scanners' | Anthropic key, `contents: read`, `actions: read` |
| **scan** | Pinned scanners → SARIF → Code Scanning; plain-code normaliser fingerprints, merges and dedups findings, drops what is suppressed or already in flight (`secfix/<id>` branch, PR, issue), keeps the top N | `GITHUB_TOKEN` read + `security-events: write` |
| **triage** | Claude Code, read-only tools (Read/Grep/Glob), two independent sessions: an analysis, then an adversarial review that tries to refute it. Code decides the outcome | Anthropic key, `contents: read` |
| **fix** | One job per cluster. Claude Code with Edit and an exact allowlist of Bash commands (build, test, rescan). secubot then re-runs build/test/rescan, validates the diff and retries with feedback (default max 3 attempts) | Anthropic key, `contents: read` |
| **publish** | No model, no repository code. Re-validates each patch, pushes `secfix/<id>`, opens a draft PR / issue, records suppressions | `contents/pull-requests/issues: write` |

Simple dependency bumps are left to Renovate/Dependabot by default. secubot only takes on
upgrades that break something (a major or 0.x minor bump), or vulnerable code that is
reachable and has no fixed version. A finding that no release fixes yet and that has no
code-level mitigation opens nothing: it waits until a fixed version is published.

## Enable secubot on a repository

You need `gh` logged in with admin access to the repository, and an Anthropic API key,
ideally from a dedicated workspace with a monthly spend limit. Replace `OWNER/REPO` below.
In a fork of secubot, also replace `damhau/secubot` with yours.

**The wizard** does steps 1 to 4 in one go. From a checkout of secubot:

```bash
uv run --extra onboard secubot onboard OWNER/REPO
```

It clones the repository into a temporary folder and detects its Go, Python and
Node/TypeScript projects and their tests. It asks a few questions (build and test commands,
Dependabot, GitHub App, API key) and shows the plan. Then it sets the secrets and
repository settings, and opens a PR with the caller workflow, `.secfix.yml` and a grouped
`.github/dependabot.yml`. Existing files are never overwritten. `--dry-run` shows the plan
and the files without changing anything, `--yes` takes every default. Defaults such as
the App ID and where to get the API key (`cred get …`, `pass show …`) can go in
`~/.config/secubot/config.toml`. Then continue at step 5.
[More in onboarding](docs/onboarding.md#the-wizard).

By hand:

**1. Add the API key as a secret** (`gh` prompts for it, so it never lands in your history):

```bash
gh secret set ANTHROPIC_API_KEY -R OWNER/REPO
```

**2. Allow GitHub Actions to open pull requests** (not needed with a GitHub App, see
[onboarding](docs/onboarding.md#3-github-app-for-publish-recommended)):

```bash
gh api -X PUT repos/OWNER/REPO/actions/permissions/workflow \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
```

**3. Add the caller workflow** as `.github/workflows/secfix.yml`:

```yaml
name: secfix
on:
  workflow_dispatch:
  # schedule: [{ cron: "23 3 * * *" }] # step 7; pick a different time per repository
permissions: {}
concurrency: { group: secfix, cancel-in-progress: false }
jobs:
  secfix:
    uses: damhau/secubot/.github/workflows/secfix.yml@v1 # pinned to a SHA in step 7
    permissions: { contents: write, pull-requests: write, issues: write, security-events: write, actions: read }
    with:
      dry-run: true # removed in step 6
      egress-policy: audit # removed in step 7
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

On a private repository without GitHub Code Security, add `code-scanning: false` under `with:`.

**4. Add `.secfix.yml`** at the repository root, so fixes are verified by your tests and not
only by a rescan ([all options](docs/configuration.md), [annotated
example](examples/target-repo/.secfix.yml)):

```yaml
version: 1
commands:
  setup: uv sync --frozen # Go: go mod download, Node: npm ci
  test: uv run pytest -q # Go: go test ./..., Node: npm test
paths:
  ignore_protected: true # optional: leave GitHub Actions findings to Code Scanning
policy:
  max_prs: 1 # optional: a slow start
```

Routine dependency bumps are left to Dependabot or Renovate, so enable one of them. For
Dependabot, turn on security updates and add a
[`dependabot.yml`](examples/target-repo/.github/dependabot.yml):

```bash
gh api -X PUT repos/OWNER/REPO/vulnerability-alerts
gh api -X PUT repos/OWNER/REPO/automated-security-fixes
```

secubot then takes only the upgrades that break something and the code-level findings
([how the two split the work](docs/onboarding.md#dependabot--renovate)). On a repository
with neither tool, set `policy.dependencies: all` so secubot takes every bump. Commit and
push the files.

**5. Do a dry run** and watch it:

```bash
gh workflow run secfix.yml -R OWNER/REPO && sleep 5 && gh run watch -R OWNER/REPO
```

Nothing is pushed or opened. On the run page, the summary shows:

- *Handled this run*: each finding triaged, its verdict and what would happen (draft PR,
  issue, suppression). The reasoning is under *Triage reasoning*.
- *Not handled this run*: everything left alone, grouped by reason.

The patches are in the `secubot-fix-<id>` artifacts. A dry run of a small repository costs
about $1. Add `paths.skip` or `suppressions` to `.secfix.yml` for noise and run again.

**6. Go live**: delete the `dry-run: true` line, push, and run it again. You get draft PRs
labelled `security` on `secfix/<id>` branches, `[secfix:<id>]` issues for what needs a
human, and a `secfix-state` branch holding the suppressions. Nothing is ever merged
automatically. If an issue is a false positive, close it as **Not planned** with a comment
saying why: secubot leaves the finding alone for 180 days. When a finding goes away (a
merged Dependabot PR, a manual fix), the next run closes its secubot issue or PR.

**7. Run it daily**:

1. Uncomment `schedule:`.
2. After a few runs, look at the harden-runner section of each job log for the outbound
   connections, then delete `egress-policy: audit` so the default `block` applies.
3. Optionally, pin `@v1` to the release's full commit SHA (`@<sha> # v1.0.0`). `@v1`
   follows every 1.x release on its next run. A SHA pin changes only through a PR from
   Dependabot's `github-actions` updates (or Renovate), so each secubot upgrade is reviewed.

**To turn it off**, delete `.github/workflows/secfix.yml`. The `secfix/*` branches and
`secfix-state` can be deleted at any time.

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | Stages, data flow, fingerprints and clusters, state and idempotency, the triage decision table, the fix loop |
| [Security model](docs/security.md) | Threat model, the controls in each layer, prompt-injection handling, residual risks |
| [Onboarding](docs/onboarding.md) | Secrets, repository settings, GitHub App, egress audit→block, GHAS, monorepo and cross-org variants, control plane |
| [Configuration](docs/configuration.md) | `.secfix.yml` reference and the reusable workflow's inputs/secrets |
| [Operations](docs/operations.md) | Releases and pinning, scanner upgrades, costs, troubleshooting, running locally |
| [Console](console/README.md) | A web app for many repositories: connect them, see every finding and the cost, scan from one private repository. Not released yet |
| [Alternatives](docs/alternatives.md) | Claude Security, claude-code-action, OpenHands, Copilot Autofix, and when to use them instead |

## Repository layout

```
.github/workflows/secfix.yml        reusable workflow (workflow_call), the pipeline itself
.github/workflows/central.yml       the same pipeline for the console's runner repository
.github/workflows/control-plane.yml optional: staggered dispatch + fleet dashboard
.github/actions/setup-secubot/      composite action: uv + secubot (+ bubblewrap for agents)
src/secubot/                        normaliser, state, triage, fix loop, publisher (Python, uv)
src/secubot/prompts/                system, triage (analyse/challenge) and fix prompts
scanners/                           pinned scanner versions + hash-locked requirements
scripts/                            install-scanners, lock-scanners, release
console/                            web app: repositories, findings, cost (FastAPI, React)
control-plane/fleet.yml             repositories driven by the control plane
examples/                           caller workflow + config for a repo and for a monorepo
tests/                              offline tests (fixtures, fake agent, local git remotes)
```

## Development

```bash
uv sync
uv run pytest
uv run ruff check src tests && uv run ruff format --check src tests
uv run secubot --help
```

The tests are offline. They use recorded SARIF fixtures, a scripted fake agent and a local
bare git remote, so no API key or network is needed.
