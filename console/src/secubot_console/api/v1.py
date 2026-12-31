from fastapi import APIRouter

from secubot_console.access.router import router as session_router
from secubot_console.api.health import router as health_router

router = APIRouter(prefix="/api/v1")
router.include_router(health_router)
router.include_router(session_router)
