"""Sessions, roles and request checks.

The API needs a session cookie, which only a sign-in with Entra ID sets. Changes also need the
admin role and a header that cross-site requests can't send without CORS, which is not enabled.
"""

import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Literal

from fastapi import Depends, Request, status
from fastapi.responses import JSONResponse
from itsdangerous import BadSignature, URLSafeSerializer
from pydantic import BaseModel, ValidationError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from starlette.types import ASGIApp

from secubot_console.core.config import Settings
from secubot_console.core.exceptions import AppError

logger = logging.getLogger(__name__)


class ReadOnlyError(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    code = "read_only"


CSRF_HEADER = "x-console-csrf"
# Entra ID is asked again after this long, so a removed role stops working the same day.
SESSION_S = 8 * 3600
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_PATH = "/api/v1/session"
PUBLIC_PATHS = {"/api/v1/health", SESSION_PATH}
Role = Literal["admin", "viewer"]
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


class User(BaseModel):
    name: str
    role: Role


class Session(User):
    expires: float


class Auth:
    def __init__(self, settings: Settings) -> None:
        self.enabled = settings.AUTH
        # Without a configured key, sessions end when the console restarts.
        key = settings.SESSION_KEY.get_secret_value() if settings.SESSION_KEY else ""
        self._sessions = URLSafeSerializer(key or secrets.token_hex(32), salt="session")
        self._secure = settings.PUBLIC_URL.startswith("https://")
        # Browsers only accept a __Host- cookie from this exact host, over HTTPS.
        self.cookie = "__Host-secubot" if self._secure else "secubot"

    def sign_in(self, response: Response, user: User) -> None:
        session = Session(**user.model_dump(), expires=time.time() + SESSION_S)
        response.set_cookie(
            self.cookie,
            self._sessions.dumps(session.model_dump()),
            max_age=SESSION_S,
            httponly=True,
            samesite="strict",
            secure=self._secure,
            path="/",
        )

    def sign_out(self, response: Response) -> None:
        response.delete_cookie(
            self.cookie, path="/", secure=self._secure, httponly=True, samesite="strict"
        )

    def user(self, request: Request) -> User | None:
        if not self.enabled:
            return User(name="local", role="admin")
        try:
            session = Session.model_validate(
                self._sessions.loads(request.cookies.get(self.cookie, ""))
            )
        except (BadSignature, ValidationError):
            return None
        return session if session.expires > time.time() else None


def current_user(request: Request) -> User:
    user: User = request.state.user
    return user


UserDep = Annotated[User, Depends(current_user)]


def require_admin(user: UserDep) -> None:
    """For reads that only make sense before a change; changes are checked for every path."""
    if user.role != "admin":
        raise ReadOnlyError("Your role can only view.")


def _refuse(code: str, detail: str, status_code: int) -> JSONResponse:
    return JSONResponse({"code": code, "detail": detail}, status_code=status_code)


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, auth: Auth) -> None:
        super().__init__(app)
        self.auth = auth

    def _check(self, request: Request) -> Response | None:
        path = request.url.path
        if not path.startswith("/api/"):
            return None
        changes = request.method not in SAFE_METHODS
        if path not in PUBLIC_PATHS:
            user = self.auth.user(request)
            if user is None:
                return _refuse("unauthenticated", "Sign in first.", status.HTTP_401_UNAUTHORIZED)
            request.state.user = user
            if changes and user.role != "admin":
                logger.warning("auth.role.rejected", extra={"path": path, "user": user.name})
                return _refuse("read_only", "Your role can only view.", status.HTTP_403_FORBIDDEN)
        if changes and request.headers.get(CSRF_HEADER) != "1":
            logger.warning("auth.csrf.rejected", extra={"path": path})
            return _refuse("csrf", f"Missing {CSRF_HEADER} header.", status.HTTP_403_FORBIDDEN)
        return None

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = self._check(request) or await call_next(request)
        response.headers["content-security-policy"] = CSP
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["cross-origin-opener-policy"] = "same-origin"
        if request.url.path.startswith("/api/"):
            response.headers["cache-control"] = "no-store"
        return response
