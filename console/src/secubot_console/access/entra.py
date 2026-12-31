"""Sign-in with Microsoft Entra ID (OpenID Connect, authorization code flow with PKCE)."""

import logging
import secrets
import threading
import time
from typing import Any

import jwt
import msal

from secubot_console.core.config import Settings
from secubot_console.core.security import Role, User

logger = logging.getLogger(__name__)

FLOW_TTL_S = 600
MAX_FLOWS = 200
ROLES: dict[str, Role] = {"Console.Admin": "admin", "Console.Viewer": "viewer"}


class SignInError(Exception):
    """`reason` is a fixed word that is safe to put in a URL."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Entra:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.redirect_uri = f"{settings.PUBLIC_URL.rstrip('/')}/auth/entra/callback"
        self._authority = f"https://login.microsoftonline.com/{settings.ENTRA_TENANT_ID}"
        self._issuer = f"{self._authority}/v2.0"
        self._keys = jwt.PyJWKClient(f"{self._authority}/discovery/v2.0/keys", timeout=15)
        self._flows: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        s = self.settings
        return bool(s.ENTRA_TENANT_ID and s.ENTRA_CLIENT_ID and s.ENTRA_CLIENT_SECRET)

    def _app(self) -> Any:
        secret = self.settings.ENTRA_CLIENT_SECRET
        return msal.ConfidentialClientApplication(
            str(self.settings.ENTRA_CLIENT_ID),
            client_credential=secret.get_secret_value().strip() if secret else None,
            authority=self._authority,
            timeout=15,
            exclude_scopes=["offline_access"],
        )

    def start(self) -> tuple[str, str]:
        """The Microsoft page to open, and a value that ties the answer to this browser."""
        if not self.enabled:
            raise SignInError("setup")
        try:
            flow = self._app().initiate_auth_code_flow([], redirect_uri=self.redirect_uri)
        except (OSError, ValueError, RuntimeError) as e:
            logger.warning("auth.entra.unreachable", extra={"error": type(e).__name__})
            raise SignInError("unreachable") from e
        if "auth_uri" not in flow:
            logger.warning("auth.entra.refused", extra={"error": flow.get("error")})
            raise SignInError("setup")
        browser = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._flows = {k: v for k, v in self._flows.items() if now - v[0] < FLOW_TTL_S}
            while len(self._flows) >= MAX_FLOWS:
                self._flows.pop(next(iter(self._flows)))
            self._flows[browser] = (now, flow)
        return str(flow["auth_uri"]), browser

    def _verified(self, id_token: str) -> dict[str, Any]:
        # msal decodes the token without checking it. The issuer names the tenant, so this
        # also keeps accounts from every other organisation out.
        try:
            return jwt.decode(
                id_token,
                self._keys.get_signing_key_from_jwt(id_token),
                algorithms=["RS256"],
                audience=str(self.settings.ENTRA_CLIENT_ID),
                issuer=self._issuer,
                leeway=120,
                options={"require": ["exp", "aud", "iss"]},
            )
        except jwt.PyJWTError as e:
            logger.warning("auth.entra.bad_token", extra={"error": type(e).__name__})
            raise SignInError("failed") from e

    def finish(self, browser: str | None, answer: dict[str, str]) -> User:
        """The signed-in user; each started sign-in can be finished once."""
        with self._lock:
            pending = self._flows.pop(browser or "", None)
        if pending is None or time.monotonic() - pending[0] > FLOW_TTL_S:
            raise SignInError("expired")
        try:
            result = self._app().acquire_token_by_auth_code_flow(pending[1], answer)
        except (OSError, ValueError, RuntimeError) as e:
            logger.warning("auth.entra.failed", extra={"error": type(e).__name__})
            raise SignInError("failed") from e
        if "id_token" not in result:
            logger.warning(
                "auth.entra.failed",
                extra={"error": result.get("error"), "codes": result.get("error_codes")},
            )
            raise SignInError("failed")
        claims = self._verified(result["id_token"])
        granted = {ROLES[r] for r in claims.get("roles") or [] if r in ROLES}
        if not granted:
            logger.warning("auth.entra.no_role", extra={"user_oid": claims.get("oid")})
            raise SignInError("no-role")
        name = str(claims.get("preferred_username") or claims.get("name") or claims.get("oid"))
        return User(name=name, role="admin" if "admin" in granted else "viewer")
