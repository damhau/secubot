import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from pydantic import ValidationError
from starlette.requests import Request

from conftest import CLIENT, TENANT, client_for
from secubot_console.access.entra import Entra
from secubot_console.access.router import FLOW_COOKIE
from secubot_console.core.config import Settings
from secubot_console.core.security import SESSION_S, Auth, User

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def id_token(key: rsa.RSAPrivateKey = KEY, **claims: Any) -> str:
    base = {
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "aud": CLIENT,
        "exp": time.time() + 600,
        "preferred_username": "ada@example.com",
        "roles": ["Console.Admin"],
    }
    return jwt.encode(base | claims, key, algorithm="RS256")


@pytest.fixture
def answer(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """What Microsoft returns when a sign-in finishes; a test changes it."""
    result: dict[str, Any] = {"id_token": id_token()}

    class FakeMsal:
        def initiate_auth_code_flow(self, scopes: list[str], redirect_uri: str) -> dict[str, str]:
            return {"auth_uri": "https://login.microsoftonline.com/authorize", "state": "s"}

        def acquire_token_by_auth_code_flow(self, flow: Any, query: Any) -> dict[str, Any]:
            return result

    entra: Entra = app.state.entra
    monkeypatch.setattr(entra, "_app", FakeMsal)
    monkeypatch.setattr(
        entra._keys, "get_signing_key_from_jwt", lambda _: jwt.PyJWK.from_dict(PUBLIC)
    )
    return result


PUBLIC = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True) | {"alg": "RS256"}


async def test_sign_in_sets_a_session(anonymous, answer):
    login = await anonymous.get("/auth/entra/login")
    assert login.headers["location"].startswith("https://login.microsoftonline.com/")
    done = await anonymous.get("/auth/entra/callback?code=x&state=s")
    assert done.headers["location"] == "/"
    cookie = next(c for c in done.headers.get_list("set-cookie") if c.startswith("secubot="))
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    session = (await anonymous.get("/api/v1/session")).json()
    assert session == {"name": "ada@example.com", "role": "admin", "can_sign_in": True}


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        (id_token(iss="https://login.microsoftonline.com/someone-else/v2.0"), "failed"),
        (id_token(aud="another-app"), "failed"),
        (id_token(exp=time.time() - 3600), "failed"),
        (id_token(key=OTHER_KEY), "failed"),
        (id_token(roles=[]), "no-role"),
        (id_token(roles=["Something.Else"]), "no-role"),
    ],
    ids=["tenant", "audience", "expired", "signature", "no role", "unknown role"],
)
async def test_sign_in_is_refused(anonymous, answer, token, reason):
    answer["id_token"] = token
    await anonymous.get("/auth/entra/login")
    done = await anonymous.get("/auth/entra/callback?code=x&state=s")
    assert done.headers["location"] == f"/?sign_in={reason}"
    assert (await anonymous.get("/api/v1/session")).json()["name"] is None


async def test_a_sign_in_finishes_once_and_only_in_its_browser(app, anonymous, answer):
    await anonymous.get("/auth/entra/login")
    browser = anonymous.cookies[FLOW_COOKIE]
    async with client_for(app) as other:
        stolen = await other.get("/auth/entra/callback?code=x&state=s")
        assert stolen.headers["location"] == "/?sign_in=expired"
    await anonymous.get("/auth/entra/callback?code=x&state=s")
    async with client_for(app) as replay:
        replay.cookies.set(FLOW_COOKIE, browser)
        again = await replay.get("/auth/entra/callback?code=x&state=s")
        assert again.headers["location"] == "/?sign_in=expired"


async def test_sessions_expire_and_cannot_be_forged(app, admin, monkeypatch):
    assert (await admin.get("/api/v1/session")).json()["name"] == "admin@example.com"
    now = time.time()
    monkeypatch.setattr("secubot_console.core.security.time.time", lambda: now + SESSION_S + 1)
    assert (await admin.get("/api/v1/session")).json()["name"] is None
    monkeypatch.undo()
    admin.cookies.clear()
    admin.cookies.set(app.state.auth.cookie, "eyJyb2xlIjoiYWRtaW4ifQ.forged")
    assert (await admin.get("/api/v1/session")).json()["name"] is None


async def test_the_api_needs_a_session(anonymous):
    for path in ("/api/v1/anything", "/api/openapi.json", "/api/docs"):
        assert (await anonymous.get(path)).status_code == 401


async def test_changes_need_the_admin_role_and_the_header(app, viewer, admin):
    @app.post("/api/v1/change")
    def change() -> str:
        return "changed"

    refused = await viewer.post("/api/v1/change")
    assert (refused.status_code, refused.json()["code"]) == (403, "read_only")
    assert (await admin.post("/api/v1/change")).status_code == 200
    del admin.headers["x-console-csrf"]
    refused = await admin.post("/api/v1/change")
    assert (refused.status_code, refused.json()["code"]) == (403, "csrf")


async def test_other_host_names_are_refused(anonymous):
    answer = await anonymous.get("/api/v1/health", headers={"host": "attacker.example"})
    assert answer.status_code == 400


async def test_sign_out(admin):
    assert (await admin.delete("/api/v1/session")).status_code == 204
    assert (await admin.get("/api/v1/session")).json()["name"] is None


def test_production_refuses_unsafe_settings():
    with pytest.raises(ValidationError) as e:
        Settings(_env_file=None, ENV="prod", AUTH=False, SESSION_KEY="short")
    for name in ("AUTH", "PUBLIC_URL", "SESSION_KEY", "ENTRA_TENANT_ID"):
        assert f"CONSOLE_{name}" in str(e.value)


def test_local_mode_signs_in_as_administrator(settings):
    local = Auth(settings.model_copy(update={"AUTH": False}))
    request = Request({"type": "http", "headers": []})
    assert local.user(request) == User(name="local", role="admin")
