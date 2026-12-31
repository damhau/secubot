"""Checks which workflow run a job belongs to, from the token GitHub signed for it."""

import logging
from typing import Any

import jwt
from anyio import to_thread
from fastapi import status
from pydantic import BaseModel

from secubot_console.core.config import Settings
from secubot_console.core.exceptions import AppError

logger = logging.getLogger(__name__)

ISSUER = "https://token.actions.githubusercontent.com"


class IdentityError(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    code = "runner_identity"


class RunnerIdentity(BaseModel):
    run_id: int
    repository: str
    repository_visibility: str
    ref: str
    event_name: str
    job_workflow_ref: str


class IdentityVerifier:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._keys = jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks", timeout=10)

    def _key(self, token: str) -> Any:
        return self._keys.get_signing_key_from_jwt(token).key

    async def verify(self, token: str) -> RunnerIdentity:
        s = self._settings
        try:
            key = await to_thread.run_sync(self._key, token)
            identity = RunnerIdentity.model_validate(
                jwt.decode(
                    token,
                    key,
                    algorithms=["RS256"],
                    issuer=ISSUER,
                    audience=s.PUBLIC_URL,
                    options={"require": ["exp", "iat", "aud", "iss"]},
                )
            )
        except (jwt.PyJWTError, ValueError) as e:
            logger.warning("runner.identity.invalid", extra={"error": type(e).__name__})
            raise IdentityError("This isn't a valid identity of a GitHub workflow run.") from e
        expected = {
            "repository": s.RUNNER_REPOSITORY,
            "ref": f"refs/heads/{s.RUNNER_BRANCH}",
            "event_name": "workflow_dispatch",
        }
        for name, value in expected.items():
            if not value or getattr(identity, name).lower() != value.lower():
                logger.warning("runner.identity.rejected", extra={"claim": name})
                raise IdentityError("Only the runner repository's scan workflow gets access.")
        if identity.job_workflow_ref.split("@")[0].lower() != s.CENTRAL_WORKFLOW.lower():
            logger.warning("runner.identity.rejected", extra={"claim": "job_workflow_ref"})
            raise IdentityError("Only the runner repository's scan workflow gets access.")
        if identity.repository_visibility == "public":
            raise IdentityError(
                "The runner repository is public, so anyone could read the scanned code. "
                "Make it private."
            )
        return identity
