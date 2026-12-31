import logging
from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from secubot_console.core.db import DbSession
from secubot_console.core.exceptions import UnavailableError

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"


@router.get("/health")
async def get_health(session: DbSession) -> HealthOut:
    try:
        await session.execute(text("select 1"))
    except (SQLAlchemyError, OSError) as e:
        logger.warning("health.database.unreachable", extra={"error": type(e).__name__})
        raise UnavailableError("The database can't be reached.") from e
    return HealthOut()
