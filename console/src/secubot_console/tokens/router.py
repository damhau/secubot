import logging

from fastapi import APIRouter, Depends, status
from sqlalchemy import select

from secubot_console.audit.crud import record
from secubot_console.core.config import SettingsDep
from secubot_console.core.db import DbSession
from secubot_console.core.exceptions import NotFoundError
from secubot_console.core.security import UserDep, require_admin
from secubot_console.mcp.server import PATH
from secubot_console.tokens.crud import create_token
from secubot_console.tokens.models import AccessToken
from secubot_console.tokens.schemas import NewToken, TokenList, TokenOut, TokenRequest

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/tokens", tags=["tokens"], dependencies=[Depends(require_admin)])


@router.get("")
async def list_tokens(session: DbSession, settings: SettingsDep) -> TokenList:
    """Everyone's, so that an administrator can revoke the token of someone who left."""
    found = await session.scalars(select(AccessToken).order_by(AccessToken.id.desc()))
    return TokenList(
        url=settings.PUBLIC_URL.rstrip("/") + PATH,
        tokens=[TokenOut.model_validate(t) for t in found],
    )


@router.post("", status_code=status.HTTP_201_CREATED)
async def add_token(asked: TokenRequest, user: UserDep, session: DbSession) -> NewToken:
    saved, token = await create_token(session, user, asked.name, asked.can_change, asked.days)
    record(session, user, "token.created", token=asked.name, can_change=asked.can_change)
    return NewToken(**TokenOut.model_validate(saved).model_dump(), token=token)


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(token_id: int, user: UserDep, session: DbSession) -> None:
    found = await session.get(AccessToken, token_id)
    if found is None:
        raise NotFoundError("This token doesn't exist.")
    await session.delete(found)
    record(session, user, "token.revoked", token=found.name, owner=found.owner)
