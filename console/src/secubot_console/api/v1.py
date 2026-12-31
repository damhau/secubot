from fastapi import APIRouter

from secubot_console.access.router import router as session_router
from secubot_console.api.health import router as health_router
from secubot_console.connect.router import router as connect_router
from secubot_console.core.exceptions import ErrorOut
from secubot_console.cost.router import router as cost_router
from secubot_console.findings.router import router as findings_router
from secubot_console.repositories.router import router as repositories_router
from secubot_console.runs.router import router as runs_router
from secubot_console.tokens.router import router as tokens_router

router = APIRouter(prefix="/api/v1", responses={"default": {"model": ErrorOut}})
router.include_router(health_router)
router.include_router(session_router)
router.include_router(repositories_router)
router.include_router(findings_router)
router.include_router(cost_router)
router.include_router(runs_router)
router.include_router(connect_router)
router.include_router(tokens_router)
