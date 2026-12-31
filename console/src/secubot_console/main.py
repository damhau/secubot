import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.routing import Route

from secubot_console.access.entra import Entra
from secubot_console.access.router import pages as entra_pages
from secubot_console.api.v1 import router as api_router
from secubot_console.core.config import Settings, get_settings
from secubot_console.core.db import create_engine, create_sessions
from secubot_console.core.exceptions import NotFoundError, register_exception_handlers
from secubot_console.core.logging import RequestLoggingMiddleware, configure_logging
from secubot_console.core.security import Auth, SecurityMiddleware
from secubot_console.github.client import GitHubAccess
from secubot_console.mcp.server import PATH as MCP_PATH
from secubot_console.mcp.server import McpEndpoint
from secubot_console.repositories.sync import RepositorySync
from secubot_console.scans.identity import IdentityVerifier
from secubot_console.scans.router import router as runner_router
from secubot_console.scans.runner import ScanRunner
from secubot_console.worker.loop import Worker

logger = logging.getLogger(__name__)


def _operation_id(route: APIRoute) -> str:
    return route.name


def _mount_frontend(app: FastAPI, settings: Settings) -> None:
    dist = settings.STATIC_DIR
    index = dist / "index.html"
    if not index.is_file():
        logger.info("frontend.missing", extra={"dir": str(dist)})
        return
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str) -> FileResponse:
        # MCP clients look for a sign-in server here, and must not mistake a page for one.
        if path.startswith(("api/", ".well-known/")):
            raise NotFoundError(f"/{path} not found")
        candidate = (dist / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(dist.resolve()):
            return FileResponse(candidate)
        return FileResponse(index, headers={"cache-control": "no-cache"})


def create_app(settings: Settings | None = None, github: GitHubAccess | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.LOG_LEVEL, settings.ENV)
    engine = create_engine(settings.database_url)
    sessions = create_sessions(engine)
    auth = Auth(settings)
    github = github or GitHubAccess(settings)
    runner = ScanRunner(sessions, github, settings)
    worker = Worker(
        engine,
        [
            runner.follow,
            runner.schedule,
            runner.start_waiting,
            RepositorySync(sessions, github).sync_due,
        ],
    )

    mcp = McpEndpoint(settings, sessions, auth, github, worker)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.WORKER:
            worker.start()
        logger.info("app.started", extra={"env": settings.ENV, "worker": settings.WORKER})
        try:
            async with mcp.manager.run():
                yield
        finally:
            await worker.stop()
            await engine.dispose()
            logger.info("app.stopped")

    app = FastAPI(
        title="Secubot console",
        version="0.1.0",
        lifespan=lifespan,
        generate_unique_id_function=_operation_id,
        docs_url="/api/docs" if settings.ENV == "dev" else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.ENV == "dev" else None,
    )
    app.state.sessions = sessions
    app.state.worker = worker
    app.state.auth = auth
    app.state.entra = Entra(settings)
    app.state.github = github
    app.state.identities = IdentityVerifier(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    register_exception_handlers(app)
    app.add_middleware(SecurityMiddleware, auth=auth)
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)
    app.include_router(entra_pages)
    app.include_router(runner_router)
    app.include_router(api_router)
    app.router.routes.append(Route(MCP_PATH, endpoint=mcp, include_in_schema=False))
    _mount_frontend(app, settings)
    return app
