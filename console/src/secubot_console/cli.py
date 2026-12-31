import argparse
import json
import sys

import uvicorn
from alembic import command
from alembic.config import Config

from secubot_console.core.config import Settings, get_settings


def alembic_config(settings: Settings) -> Config:
    config = Config()
    config.set_main_option("script_location", "secubot_console:migrations")
    # Alembic reads this through configparser, where % starts an interpolation.
    config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secubot-console")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="Run the web server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    commands.add_parser("migrate", help="Bring the database up to date")
    revision = commands.add_parser("revision", help="Write a migration from the models")
    revision.add_argument("message")
    commands.add_parser("check", help="Fail when the migrations don't match the models")
    commands.add_parser("openapi", help="Print the API schema")
    args = parser.parse_args(argv)

    if args.command == "serve":
        uvicorn.run(
            "secubot_console.main:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            log_config=None,
        )
    elif args.command == "migrate":
        command.upgrade(alembic_config(get_settings()), "head")
    elif args.command == "revision":
        command.revision(alembic_config(get_settings()), args.message, autogenerate=True)
    elif args.command == "check":
        command.check(alembic_config(get_settings()))
    else:
        from secubot_console.main import create_app

        json.dump(create_app(Settings(LOG_LEVEL="ERROR")).openapi(), sys.stdout, indent=2)
        print()
    return 0
