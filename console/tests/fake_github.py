"""A GitHub API that lives in memory and refuses what a token doesn't allow."""

import base64
import io
import json
import re
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

Handler = Callable[[httpx.Request, re.Match[str]], httpx.Response]


def zipped(files: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content if isinstance(content, str | bytes) else json.dumps(content))
    return buffer.getvalue()


class FakeGitHub(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.installations: dict[int, str] = {1: "octo"}
        self.repositories: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, list[dict[str, Any]]] = {}
        self.artifacts: dict[int, list[tuple[str, bytes]]] = {}
        self.files: dict[str, dict[str, str]] = {}
        self.pulls: dict[str, list[dict[str, Any]]] = {}
        self.issues: dict[str, list[dict[str, Any]]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.dispatched: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str]] = []
        self.failures: list[httpx.Response] = []
        self.routes: list[tuple[str, re.Pattern[str], str, str, Handler]] = []
        repo = r"^/repos/(?P<repo>[^/]+/[^/]+)"
        self.route("GET", repo + "$", "metadata", "read", self._info)
        self.route("GET", repo + r"/contents/(?P<path>.+)$", "contents", "read", self._file)
        self.route(
            "GET", repo + r"/actions/workflows/(?P<wf>[^/]+)/runs$", "actions", "read", self._runs
        )
        self.route("GET", repo + r"/actions/runs/(?P<id>\d+)$", "actions", "read", self._run)
        self.route(
            "GET", repo + r"/actions/runs/(?P<id>\d+)/artifacts$", "actions", "read", self._list
        )
        self.route(
            "GET", repo + r"/actions/artifacts/(?P<id>\d+)/zip$", "actions", "read", self._zip
        )
        self.route(
            "POST",
            repo + r"/actions/workflows/(?P<wf>[^/]+)/dispatches$",
            "actions",
            "write",
            self._dispatch,
        )
        self.route("GET", repo + "/pulls$", "pull_requests", "read", self._pulls)
        self.route("GET", repo + "/issues$", "issues", "read", self._issues)

    def route(
        self, method: str, pattern: str, permission: str, level: str, handler: Handler
    ) -> None:
        self.routes.append((method, re.compile(pattern), permission, level, handler))

    def add_repository(self, full_name: str, **info: Any) -> None:
        defaults = {"id": len(self.repositories) + 1, "private": True, "default_branch": "main"}
        self.repositories[full_name] = defaults | {"full_name": full_name} | info

    def add_run(self, repo: str, run_id: int, artifacts: dict[str, bytes], **extra: Any) -> None:
        when = extra.pop("at", datetime.now(UTC))
        self.runs.setdefault(repo, []).insert(
            0,
            {
                "id": run_id,
                "status": "completed",
                "conclusion": "success",
                "event": "schedule",
                "html_url": f"https://github.com/{repo}/actions/runs/{run_id}",
                "created_at": when.isoformat(),
                "updated_at": (when + timedelta(minutes=9)).isoformat(),
            }
            | extra,
        )
        self.artifacts[run_id] = list(artifacts.items())

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests.append((request.method, path))
        if self.failures:
            answer = self.failures.pop(0)
            answer.request = request
            return answer
        token = request.headers.get("authorization", "").split(" ")[-1]
        if path.startswith("/app"):
            return self._as_app(request, path)
        granted = self.tokens.get(token)
        if granted is None:
            return httpx.Response(401, json={"message": "Bad credentials"}, request=request)
        if path == "/installation/repositories":
            found = [
                r for n, r in self.repositories.items() if n.startswith(granted["owner"] + "/")
            ]
            return httpx.Response(200, json={"repositories": found}, request=request)
        for method, pattern, permission, level, handler in self.routes:
            match = pattern.match(path)
            if method != request.method or not match:
                continue
            allowed = granted["permissions"].get(permission)
            if match["repo"] not in granted["repositories"] or allowed not in {level, "write"}:
                return httpx.Response(403, json={"message": "Not accessible"}, request=request)
            answer = handler(request, match)
            answer.request = request
            return answer
        return httpx.Response(404, json={"message": f"no route {path}"}, request=request)

    def _as_app(self, request: httpx.Request, path: str) -> httpx.Response:
        if path == "/app":
            return httpx.Response(200, json={"slug": "secubot-console"}, request=request)
        if path == "/app/installations":
            found = [{"id": i, "account": {"login": o}} for i, o in self.installations.items()]
            return httpx.Response(200, json=found, request=request)
        installation = int(path.split("/")[3])
        owner = self.installations.get(installation)
        if owner is None:
            return httpx.Response(404, json={"message": "Not Found"}, request=request)
        body = json.loads(request.content)
        names = [f"{owner}/{r}" for r in body.get("repositories", [])]
        if any(n not in self.repositories for n in names):
            return httpx.Response(422, json={"message": "no such repository"}, request=request)
        token = f"ghs_{len(self.tokens)}"
        self.tokens[token] = {
            "owner": owner,
            "repositories": names,
            "permissions": body["permissions"],
        }
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        return httpx.Response(201, json={"token": token, "expires_at": expires}, request=request)

    def _info(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        return httpx.Response(200, json=self.repositories[m["repo"]])

    def _file(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        ref = request.url.params.get("ref", "")
        found = self.files.get(m["repo"], {})
        text = found.get(f"{ref}:{m['path']}", found.get(m["path"]))
        if text is None:
            return httpx.Response(404, json={"message": "Not Found"})
        content = base64.b64encode(text.encode()).decode()
        return httpx.Response(200, json={"encoding": "base64", "content": content, "sha": "f1"})

    def _runs(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        page = int(request.url.params.get("page", 1))
        found = self.runs.get(m["repo"], [])
        since = request.url.params.get("created", "").removeprefix(">=")
        if since:
            limit = datetime.fromisoformat(since)
            found = [r for r in found if datetime.fromisoformat(r["created_at"]) >= limit]
        return httpx.Response(200, json={"workflow_runs": found[(page - 1) * 100 : page * 100]})

    def _run(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        for run in self.runs.get(m["repo"], []):
            if run["id"] == int(m["id"]):
                return httpx.Response(200, json=run)
        return httpx.Response(404, json={"message": "Not Found"})

    def _list(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        run_id = int(m["id"])
        found = [
            {"id": run_id * 100 + n, "name": name, "size_in_bytes": len(data)}
            for n, (name, data) in enumerate(self.artifacts.get(run_id, []))
        ]
        return httpx.Response(200, json={"artifacts": found})

    def _zip(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        run_id, n = divmod(int(m["id"]), 100)
        return httpx.Response(200, content=self.artifacts[run_id][n][1])

    def _dispatch(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        self.dispatched.append(
            {"repo": m["repo"], "workflow": m["wf"]} | json.loads(request.content)
        )
        return httpx.Response(204)

    def _pulls(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        return httpx.Response(200, json=self.pulls.get(m["repo"], []))

    def _issues(self, request: httpx.Request, m: re.Match[str]) -> httpx.Response:
        return httpx.Response(200, json=self.issues.get(m["repo"], []))
