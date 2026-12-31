from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID

from fastapi import Depends
from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

CONSOLE_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CONSOLE_", env_file=".env", extra="ignore")

    ENV: Literal["dev", "prod"] = "dev"
    LOG_LEVEL: str = "INFO"
    DATABASE_URL: SecretStr = SecretStr("postgresql://localhost/secubot_console")
    STATIC_DIR: Path = CONSOLE_DIR / "frontend/dist"

    # Off in a process that should only answer requests.
    WORKER: bool = True

    AUTH: bool = True
    ALLOWED_HOSTS: list[str] = ["localhost", "127.0.0.1"]
    # Where browsers reach the console; Entra ID sends people back here after sign-in.
    PUBLIC_URL: str = "http://localhost:8000"
    SESSION_KEY: SecretStr | None = None
    ENTRA_TENANT_ID: UUID | None = None
    ENTRA_CLIENT_ID: UUID | None = None
    ENTRA_CLIENT_SECRET: SecretStr | None = None

    # Installed on every connected repository.
    GITHUB_APP_ID: str = ""
    GITHUB_APP_PRIVATE_KEY: SecretStr | None = None
    GITHUB_OWNERS: list[str] = []
    # Installed on the runner repository only, to start scans there.
    RUNNER_APP_ID: str = ""
    RUNNER_APP_PRIVATE_KEY: SecretStr | None = None
    RUNNER_REPOSITORY: str = ""
    RUNNER_BRANCH: str = "main"
    RUNNER_WORKFLOW: str = "scan.yml"
    # The only workflow whose jobs get access to a repository.
    CENTRAL_WORKFLOW: str = "damhau/secubot/.github/workflows/central.yml"
    MAX_RUNNING_SCANS: int = Field(default=3, ge=1)

    # No scan starts once all repositories together have cost this much in a month.
    MONTHLY_LIMIT_USD: float | None = None

    @model_validator(mode="after")
    def _safe_in_production(self) -> Self:
        if self.ENV != "prod":
            return self
        problems = []
        if not self.AUTH:
            problems.append("CONSOLE_AUTH must stay on")
        if not self.PUBLIC_URL.startswith("https://"):
            problems.append("CONSOLE_PUBLIC_URL must start with https://")
        if self.SESSION_KEY is None or len(self.SESSION_KEY.get_secret_value()) < 32:
            problems.append("CONSOLE_SESSION_KEY needs at least 32 characters")
        if not (self.ENTRA_TENANT_ID and self.ENTRA_CLIENT_ID and self.ENTRA_CLIENT_SECRET):
            problems.append("CONSOLE_ENTRA_TENANT_ID, _CLIENT_ID and _CLIENT_SECRET are required")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def database_url(self) -> str:
        """With the driver SQLAlchemy needs; CloudNativePG's secret has a plain URL."""
        url = self.DATABASE_URL.get_secret_value()
        for scheme in ("postgresql://", "postgres://"):
            if url.startswith(scheme):
                return "postgresql+psycopg://" + url.removeprefix(scheme)
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()


SettingsDep = Annotated[Settings, Depends(get_settings)]
