import io
import json
import urllib.error

import pytest
from pydantic import ValidationError

from secubot import central
from secubot.cli import main

ANSWER = {
    "repository": "octo/shop",
    "branch": "main",
    "token": "ghs_abc",
    "dry_run": True,
    "run_url": "https://console.example.com/runs/7",
    "app_slug": "secubot-console",
    "config": None,
}


@pytest.fixture(autouse=True)
def identity(monkeypatch):
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://actions.example/token?v=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime")


class Server:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if "actions.example" in request.full_url:
            return json.dumps({"value": "signed"}).encode()
        answer = self.answers.pop(0)
        if isinstance(answer, int):
            body = io.BytesIO(json.dumps({"detail": "This run is over."}).encode())
            raise urllib.error.HTTPError(request.full_url, answer, "", {}, body)
        if isinstance(answer, Exception):
            raise answer
        return json.dumps(answer).encode()


def test_shows_the_run_to_the_console_it_was_made_for():
    server = Server(ANSWER)
    access = central.request_access("console.example.com", "7", "source", send=server)
    assert access.repository == "octo/shop"
    asked, told = server.requests
    assert asked.full_url.endswith("&audience=https%3A%2F%2Fconsole.example.com")
    assert told.full_url == "https://console.example.com/runner/runs/7/access"
    assert told.get_header("Authorization") == "Bearer signed"
    assert json.loads(told.data) == {"purpose": "source"}


def test_tries_again_only_when_that_can_help():
    server = Server(503, TimeoutError("slow"), ANSWER)
    assert central.request_access("c.example", "7", "publish", send=server, pause=0).dry_run
    with pytest.raises(central.AccessError, match="HTTP 409 This run is over"):
        central.request_access("c.example", "7", "publish", send=Server(409), pause=0)
    with pytest.raises(central.AccessError, match="HTTP 502"):
        central.request_access("c.example", "7", "publish", send=Server(*[502] * 4), pause=0)


@pytest.mark.parametrize(
    ("console", "run"),
    [("https://c.example", "7"), ("c.example/x", "7"), ("c.example", "7/../8"), ("", "7")],
)
def test_refuses_strange_addresses(console, run):
    with pytest.raises(central.AccessError):
        central.request_access(console, run, "source", send=Server(ANSWER))


def test_needs_the_permission_to_identify_itself(monkeypatch):
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    with pytest.raises(central.AccessError, match="id-token"):
        central.request_access("c.example", "7", "source", send=Server(ANSWER))


@pytest.mark.parametrize(
    "bad", [{"branch": "main\nx=1"}, {"token": "a\nb"}, {"repository": "octo"}, {"run_url": "x"}]
)
def test_checks_the_answer(bad):
    with pytest.raises(ValidationError):
        central.request_access("c.example", "7", "source", send=Server(ANSWER | bad))


def test_command_masks_the_token_and_saves_the_configuration(tmp_path, monkeypatch, capsys):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(central, "_open", Server(ANSWER | {"config": "version: 1\n"}))
    monkeypatch.setattr(
        central.request_access, "__kwdefaults__", {"send": central._open, "pause": 0}
    )
    args = ["central-access", "--console", "c.example", "--run", "7", "--purpose", "source"]
    assert main([*args, "--out", str(tmp_path / "access")]) == 0
    assert capsys.readouterr().out == "::add-mask::ghs_abc\n"
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["key"] == "octo--shop"
    assert values["dry_run"] == "true"
    assert (tmp_path / "access/secfix.yml").read_text() == "version: 1\n"
    assert values["config"] == str(tmp_path / "access/secfix.yml")
