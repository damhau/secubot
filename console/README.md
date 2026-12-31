# Secubot console

A web app for the repositories secubot looks after. It connects them, starts their scans, and shows every finding, each repository's configuration, and the cost over time. Pull requests and issues stay in each repository.

The console is under construction. Follow the
[Central console milestone](https://github.com/damhau/secubot/milestone/1).

## How it works

- The console never runs a scan itself. It starts one in a private **runner repository**, on GitHub Actions, and reads the results.
- Each scan gets short-lived tokens for the one repository it scans. See [Central scans](../docs/security.md#central-scans).
- Commands and policy stay in the repository's `.secfix.yml`. Changing them in the console opens a pull request there.
- The mode, schedule and spending limit are kept in the console.
- A new repository starts in a dry run, which opens nothing. An administrator lets it go live.

## Set up

You need a PostgreSQL 17 database, an address with HTTPS that GitHub's runners can reach, a Microsoft Entra ID tenant, and an Anthropic API key. In the examples, the console is at `https://secubot.example.com` and your GitHub account is `OWNER`.

### 1. Create the GitHub App for repositories

The console uses it to read repositories, and to open pull requests and issues.

1. Open [this link](https://github.com/settings/apps/new?name=secubot-console-OWNER&url=https://github.com/damhau/secubot&public=false&webhook_active=false&contents=write&pull_requests=write&issues=write&actions=read&metadata=read), which fills in the form, and replace `OWNER` in the name.
2. Check the repository permissions: **Contents**, **Issues** and **Pull requests** read and write, **Actions** and **Metadata** read-only. Leave everything else, **Workflows** in particular, without access.
3. To connect repositories of other accounts or organizations too, select **Any account**. The console ignores accounts that you don't list in `CONSOLE_GITHUB_OWNERS`.
4. Create the app, note its **App ID**, and generate a private key.
5. Under **Install App**, install it on the repositories you want to connect. You can add more later.

### 2. Create the runner repository

1. Create a **private** repository, such as `OWNER/secubot-runner`. Give access only to people who may read the code of every connected repository.
2. Copy [`examples/runner-repo/scan.yml`](../examples/runner-repo/scan.yml) to `.github/workflows/scan.yml` on its default branch, and set `console` to the console's host name.
3. Add the Anthropic API key as the Actions secret `ANTHROPIC_API_KEY`. Use a key from its own workspace, with a monthly spend limit.

Scans use the Actions minutes of the account that owns this repository.

### 3. Create the GitHub App that starts scans

1. Open [this link](https://github.com/settings/apps/new?name=secubot-runner-OWNER&url=https://github.com/damhau/secubot&public=false&webhook_active=false&actions=write&metadata=read) and replace `OWNER` in the name. The app needs **Actions** read and write, and nothing else.
2. Create it, note its **App ID**, and generate a private key.
3. Install it on the runner repository only.

If you already have a dispatch app for the [control plane](../docs/onboarding.md#control-plane-optional), you can install that one on the runner repository instead.

### 4. Register the console in Entra ID

1. Register a web application with the redirect URI `https://secubot.example.com/auth/entra/callback`, and create a client secret.
2. Add two app roles for users: `Console.Viewer`, which sees everything, and `Console.Admin`, which can also connect repositories, start scans and dismiss findings.
3. In the enterprise application, turn on **Assignment required**, and assign people or groups to the roles.

### 5. Run it

The image is `ghcr.io/damhau/secubot-console`. It listens on port 8000, runs as user 1000, and needs only `/tmp` to be writable. Run one copy: a started sign-in is kept in memory.

Before each new version starts, bring the database up to date:

```bash
secubot-console migrate
```

| Setting | Value |
|---|---|
| `CONSOLE_DATABASE_URL` | `postgresql://user:password@host/database` |
| `CONSOLE_PUBLIC_URL` | `https://secubot.example.com` |
| `CONSOLE_ALLOWED_HOSTS` | `["secubot.example.com"]` |
| `CONSOLE_SESSION_KEY` | At least 32 random characters, for example from `openssl rand -hex 32` |
| `CONSOLE_ENTRA_TENANT_ID`, `CONSOLE_ENTRA_CLIENT_ID`, `CONSOLE_ENTRA_CLIENT_SECRET` | From step 4 |
| `CONSOLE_GITHUB_APP_ID`, `CONSOLE_GITHUB_APP_PRIVATE_KEY` | From step 1. The key is the content of the `.pem` file |
| `CONSOLE_GITHUB_OWNERS` | Accounts whose repositories can be connected: `["OWNER"]` |
| `CONSOLE_RUNNER_REPOSITORY` | `OWNER/secubot-runner` |
| `CONSOLE_RUNNER_APP_ID`, `CONSOLE_RUNNER_APP_PRIVATE_KEY` | From step 3 |
| `CONSOLE_MONTHLY_LIMIT_USD` | Optional. No scan starts once all repositories together have cost this much in a calendar month |
| `CONSOLE_MAX_RUNNING_SCANS` | Optional, 3 by default |

In a fork of secubot, also set `CONSOLE_CENTRAL_WORKFLOW` to `OWNER/secubot/.github/workflows/central.yml`.

To check the health of the console, call `/api/v1/health` with its host name in the `Host` header. It fails when the database can't be reached.

## Use it from Claude

The console is also an [MCP](https://modelcontextprotocol.io) server, at `/mcp`. Claude can then answer questions such as "What should I fix first?" from the console's data.

1. As an administrator, open **Claude** in the console and create a token.
2. Run the command it shows, which adds secubot to Claude Code.

| Token | What Claude can do |
|---|---|
| Every token | Read repositories, their configuration, findings, scans and cost |
| With **Allow changes** | Also start a scan, and dismiss or reopen findings |

Connecting a repository, letting it go live, and changing its configuration or spending limit are only possible in the console. Findings quote code that anyone may have written, and such text could try to steer Claude.

A token works until it expires, after 365 days at most, or until an administrator revokes it. Removing its creator's role in Entra ID doesn't end it. The audit entries name the token that made a change. The client must be able to send an `Authorization` header; connectors on claude.ai need OAuth, which the console doesn't offer.

## Operate

| Situation | What to do |
|---|---|
| GitHub can't be reached | Nothing. Pages show the last known state, and the console tries again by itself |
| Entra ID can't be reached | People who are signed in stay signed in, and scans go on. New sign-ins have to wait |
| The database is lost | Restore it, or start with an empty one and connect the repositories again. Runs and findings of central scans are read from GitHub only once, so without a backup their history is gone. Suppressions, pull requests and issues are in the repositories |
| A GitHub App's key may have leaked | Delete the key in the app's settings, which stops it at once. Generate a new one, set it, and restart the console |
| Sign everyone out | Set a new `CONSOLE_SESSION_KEY` and restart the console |
| The Entra client secret expires | Create a new one, set it, and restart the console |

A run that fails: see [Troubleshooting](../docs/operations.md#central-scans).

## Develop

You need [uv](https://docs.astral.sh/uv/) and Node.js 24. The tests start their own PostgreSQL, so you don't need Docker.

```bash
cd console
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

To run the console, give it a PostgreSQL database and turn sign-in off:

```bash
export CONSOLE_DATABASE_URL=postgresql://localhost/secubot_console
export CONSOLE_AUTH=false
uv run secubot-console migrate
uv run secubot-console serve
```

With `CONSOLE_ENV=prod`, as in the image, the console refuses to start without sign-in, HTTPS and a session key.

### Change the pages

```bash
cd console/frontend
npm ci
npm run dev        # sends API requests to localhost:8000
npm test
npm run build      # checks the types too; the console serves the result
```

After you change the API, run `npm run api:gen` and commit the result. CI fails when it doesn't match.

### Change the database

Change the models, import new ones in `src/secubot_console/models.py`, then write a migration and read it before you commit it:

```bash
uv run secubot-console revision "what changed"
```

A test fails when the migrations and the models don't match.
