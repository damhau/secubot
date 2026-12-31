import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx2
import pytest
from githubkit import GitHub

from secubot_console.github.client import (
    GitHubBusyError,
    GitHubError,
    NoAccessError,
    NotConfiguredError,
    RepoClient,
)
from secubot_console.github.schemas import Artifact


@pytest.fixture
def github(fake_github, github_access):
    fake_github.add_repository("octo/app")
    fake_github.add_repository("octo/other")
    return github_access


async def test_a_token_is_limited_to_one_repository_and_operation(fake_github, github):
    client = await github.app.repository("octo/app", {"contents": "read"})
    (granted,) = fake_github.tokens.values()
    assert granted["repositories"] == ["octo/app"]
    assert granted["permissions"] == {"contents": "read"}
    with pytest.raises(NoAccessError):
        await client.artifacts(1)


async def test_tokens_are_reused_but_never_logged(fake_github, github, caplog):
    caplog.set_level(logging.DEBUG)
    for _ in range(3):
        await (await github.app.repository("octo/app")).info()
    assert len(fake_github.tokens) == 1
    token = await github.app.issue_token("octo/app", {"contents": "write"})
    assert token.token not in caplog.text
    assert "ghs_" not in repr(token)
    assert "ghs_" not in caplog.text


async def test_owners_outside_the_allowlist_are_ignored(fake_github, github):
    fake_github.installations[2] = "stranger"
    fake_github.add_repository("stranger/app")
    assert [i.account.login for i in await github.app.installations(refresh=True)] == ["octo"]
    with pytest.raises(NoAccessError):
        await github.app.repository("stranger/app")


async def test_a_removed_installation_is_an_access_error(fake_github, github):
    await github.app.installations()
    fake_github.installations.clear()
    with pytest.raises(NoAccessError):
        await github.app.repository("octo/app")


async def test_a_long_rate_limit_fails_at_once(fake_github, github):
    client = await github.app.repository("octo/app")
    reset = str(int(time.time()) + 3000)
    headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset}
    fake_github.failures = [httpx2.Response(403, headers=headers, json={"message": "limit"})]
    started = time.monotonic()
    with pytest.raises(GitHubBusyError):
        await client.info()
    assert time.monotonic() - started < 2


async def test_a_short_rate_limit_is_retried(fake_github, github):
    client = await github.app.repository("octo/app")
    fake_github.failures = [
        httpx2.Response(403, headers={"retry-after": "1"}, json={"message": "secondary rate limit"})
    ]
    assert (await client.info()).full_name == "octo/app"


async def test_downloads_stop_at_the_limit(fake_github, github):
    fake_github.add_run("octo/app", 7, {"big": b"x" * 5000})
    client = await github.app.repository("octo/app")
    lying = Artifact(id=700, name="big", size_in_bytes=10)
    assert len(await client.download(lying, 5000)) == 5000
    with pytest.raises(GitHubError):
        await client.download(lying, 4999)


async def test_a_download_is_read_to_its_end_from_where_github_redirects():
    """Over real connections: a fake transport doesn't notice that one was closed too early."""
    content = b"x" * 3_000_000
    seen: dict[str, str | None] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen[self.path] = self.headers.get("authorization")
            if self.path.startswith("/repos/"):
                self.send_response(302)
                self.send_header("location", f"http://localhost:{self.server.server_port}/file")
                self.send_header("content-length", "0")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("content-length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        client = RepoClient(
            GitHub("secret", base_url=url, http_cache=False, trust_env=False), "octo/app"
        )
        for _ in range(2):
            assert await client.tarball("main", len(content)) == content
        server.shutdown()
    assert seen == {"/repos/octo/app/tarball/main": "token secret", "/file": None}


async def test_a_broken_download_is_explained_and_its_link_is_not_logged(app, caplog):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("content-length", "100")
            self.end_headers()
            self.wfile.write(b"half")

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/signed/"
        client = RepoClient(
            GitHub("secret", base_url=url, http_cache=False, trust_env=False), "octo/app"
        )
        with pytest.raises(GitHubError, match="could not"):
            await client.tarball("main", 1000)
        server.shutdown()
    assert "github.download.failed" in caplog.text
    assert "signed" not in caplog.text


async def test_the_runner_app_can_only_reach_the_runner_repository(fake_github, github):
    fake_github.add_repository("octo/runner")
    await (await github.runner()).dispatch("scan.yml", "main", {"scan": "1"})
    assert fake_github.dispatched == [
        {
            "repo": "octo/runner",
            "workflow": "scan.yml",
            "ref": "main",
            "inputs": {"scan": "1"},
            "return_run_details": True,
        }
    ]
    (granted,) = fake_github.tokens.values()
    assert granted["repositories"] == ["octo/runner"]


async def test_without_an_app_the_console_says_so(settings):
    from secubot_console.github.client import GitHubAccess

    access = GitHubAccess(settings.model_copy(update={"GITHUB_APP_ID": "", "RUNNER_APP_ID": ""}))
    assert not access.configured
    with pytest.raises(NotConfiguredError):
        _ = access.app
    with pytest.raises(NotConfiguredError):
        await access.runner()
