import logging
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from starlette.responses import Response

from secubot_console.access.entra import FLOW_TTL_S, Entra, SignInError
from secubot_console.core.security import Auth, Role

logger = logging.getLogger(__name__)

FLOW_COOKIE = "secubot_signin"

pages = APIRouter(prefix="/auth/entra", tags=["auth"], include_in_schema=False)
router = APIRouter(prefix="/session", tags=["session"])


class SessionOut(BaseModel):
    name: str | None
    role: Role | None
    can_sign_in: bool


def _back(reason: str | None = None) -> RedirectResponse:
    target = f"/?sign_in={reason}" if reason else "/"
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


@pages.get("/login")
def entra_login(request: Request) -> Response:
    entra: Entra = request.app.state.entra
    public = urlsplit(entra.settings.PUBLIC_URL)
    if request.url.hostname != public.hostname:
        # Cookies belong to one host name, and Microsoft sends people back to PUBLIC_URL.
        return RedirectResponse(f"{entra.settings.PUBLIC_URL.rstrip('/')}/auth/entra/login")
    try:
        url, browser = entra.start()
    except SignInError as e:
        return _back(e.reason)
    response = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    # Lax, because the browser returns here from Microsoft's site.
    response.set_cookie(
        FLOW_COOKIE,
        browser,
        max_age=FLOW_TTL_S,
        httponly=True,
        samesite="lax",
        secure=public.scheme == "https",
        path="/auth/entra",
    )
    return response


@pages.get("/callback")
def entra_callback(request: Request) -> Response:
    entra: Entra = request.app.state.entra
    auth: Auth = request.app.state.auth
    try:
        user = entra.finish(request.cookies.get(FLOW_COOKIE), dict(request.query_params))
    except SignInError as e:
        logger.warning("auth.entra.rejected", extra={"reason": e.reason})
        response = _back(e.reason)
    else:
        logger.info("auth.entra.accepted", extra={"user": user.name, "role": user.role})
        response = _back()
        auth.sign_in(response, user)
    response.delete_cookie(FLOW_COOKIE, path="/auth/entra")
    return response


@router.get("")
def get_session_info(request: Request) -> SessionOut:
    """Who is signed in; readable without a session."""
    user = request.app.state.auth.user(request)
    return SessionOut(
        name=user.name if user else None,
        role=user.role if user else None,
        can_sign_in=request.app.state.entra.enabled,
    )


@router.delete("", status_code=status.HTTP_204_NO_CONTENT)
def sign_out(request: Request, response: Response) -> None:
    request.app.state.auth.sign_out(response)
