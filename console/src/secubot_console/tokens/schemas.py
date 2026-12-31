from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    owner: str
    can_change: bool
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


class TokenList(BaseModel):
    url: str
    """Where an MCP client connects."""
    tokens: list[TokenOut]


class TokenRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=60)
    can_change: bool = False
    days: int = Field(default=90, ge=1, le=365)


class NewToken(TokenOut):
    token: str
    """Only in this answer; the console keeps a hash of it."""
