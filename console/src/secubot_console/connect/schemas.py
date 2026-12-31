from pydantic import BaseModel, Field

from secubot_console.repositories.models import Origin


class Commands(BaseModel):
    setup: str | None = Field(default=None, max_length=2000)
    build: str | None = Field(default=None, max_length=2000)
    test: str | None = Field(default=None, max_length=2000)


class Candidate(BaseModel):
    full_name: str
    private: bool
    language: str | None
    connected: bool


class Candidates(BaseModel):
    repositories: list[Candidate]
    owners: list[str]
    """Accounts whose repositories can be connected."""
    install_url: str
    """Where to give the GitHub App access to more repositories."""


class SetupProposal(BaseModel):
    full_name: str
    private: bool
    projects: list[str]
    has_dockerfile: bool
    commands: Commands
    has_config: bool
    config_error: str | None
    dependency_updates: str | None
    """The file that sets up Dependabot or Renovate."""
    workflow: str | None
    """A workflow that already runs secubot in this repository."""
    max_prs: int


class ConnectRequest(BaseModel):
    full_name: str = Field(pattern=r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", max_length=200)
    origin: Origin = Origin.CENTRAL
    commands: Commands = Commands()
    max_prs: int = Field(default=3, ge=0, le=20)
    monthly_limit_usd: float | None = Field(default=None, gt=0, le=100_000)
    dependabot: bool = False
