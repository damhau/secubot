# Secubot console

A web app that shows every repository secubot looks after: its findings, configuration, runs and cost.
Pull requests and issues stay in each repository.

The console is under construction. Follow the
[Central console milestone](https://github.com/damhau/secubot/milestone/1).

## Develop

You need [uv](https://docs.astral.sh/uv/). The tests start their own PostgreSQL, so you don't need Docker.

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

With `CONSOLE_ENV=prod`, the console refuses to start without sign-in, HTTPS and a session key.

### Change the database

Change the models, import new ones in `src/secubot_console/models.py`, then write a migration and read it before you commit it:

```bash
uv run secubot-console revision "what changed"
```

A test fails when the migrations and the models don't match.
