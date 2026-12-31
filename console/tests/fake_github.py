"""A GitHub API that lives in memory and refuses what a token doesn't allow."""

import base64
import io
import json
import re
import tarfile
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2

Handler = Callable[[httpx2.Request, re.Match[str]], httpx2.Response]


def zipped(files: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content if isinstance(content, str | bytes) else json.dumps(content))
    return buffer.getvalue()


class FakeGitHub(httpx2.AsyncBaseTransport):
    def __init__(self) -> None:
        self.installations: dict[int, str] = {1: "octo"}
        self.repositories: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, list[dict[str, Any]]] = {}
        self.artifacts: dict[int, list[tuple[str, bytes]]] = {}
        self.files: dict[str, dict[str, str]] = {}
        self.pulls: dict[str, list[dict[str, Any]]] = {}
        self.issues: dict[str, list[dict[str, Any]]] = {}
        self.branches: dict[str, set[str]] = {}
        self.commits: dict[str, dict[str, str]] = {}
        self.jobs: dict[int, list[dict[str, Any]]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.dispatched: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str]] = []
        self.failures: list[httpx2.Response] = []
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
        self.route("GET", repo + r"/actions/runs/(?P<id>\d+)/jobs$", "actions", "read", self._jobs)
        self.route("PUT", repo + r"/contents/(?P<path>.+)$", "contents", "write", self._save)
        self.route("GET", repo + r"/tarball/(?P<ref>.+)$", "contents", "read", self._tarball)
        ref = r"/git/refs?/heads/(?P<ref>.+)$"
        self.route("GET", repo + ref, "contents", "read", self._ref)
        self.route("PATCH", repo + ref, "contents", "write", self._reset)
        self.route("POST", repo + r"/git/refs$", "contents", "write", self._branch)
        self.route("POST", repo + r"/git/trees$", "contents", "write", self._tree)
        self.route("POST", repo + r"/git/commits$", "contents", "write", self._commit)
        self.route("POST", repo + "/pulls$", "pull_requests", "write", self._open)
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

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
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
            return httpx2.Response(401, json={"message": "Bad credentials"}, request=request)
        if path == "/installation/repositories":
            found = [
                r for n, r in self.repositories.items() if n.startswith(granted["owner"] + "/")
            ]
            return httpx2.Response(200, json={"repositories": found}, request=request)
        for method, pattern, permission, level, handler in self.routes:
            match = pattern.match(path)
            if method != request.method or not match:
                continue
            allowed = granted["permissions"].get(permission)
            if match["repo"] not in granted["repositories"] or allowed not in {level, "write"}:
                return httpx2.Response(403, json={"message": "Not accessible"}, request=request)
            answer = handler(request, match)
            answer.request = request
            return answer
        return httpx2.Response(404, json={"message": f"no route {path}"}, request=request)

    def _as_app(self, request: httpx2.Request, path: str) -> httpx2.Response:
        if path == "/app":
            return httpx2.Response(200, json={"slug": "secubot-console"}, request=request)
        if path == "/app/installations":
            found = [{"id": i, "account": {"login": o}} for i, o in self.installations.items()]
            return httpx2.Response(200, json=found, request=request)
        installation = int(path.split("/")[3])
        owner = self.installations.get(installation)
        if owner is None:
            return httpx2.Response(404, json={"message": "Not Found"}, request=request)
        body = json.loads(request.content)
        names = [f"{owner}/{r}" for r in body.get("repositories", [])]
        if any(n not in self.repositories for n in names):
            return httpx2.Response(422, json={"message": "no such repository"}, request=request)
        token = f"ghs_{len(self.tokens)}"
        self.tokens[token] = {
            "owner": owner,
            "repositories": names,
            "permissions": body["permissions"],
        }
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        return httpx2.Response(201, json={"token": token, "expires_at": expires}, request=request)

    def _info(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        return httpx2.Response(200, json=self.repositories[m["repo"]])

    def _file(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        ref = request.url.params.get("ref", "")
        found = self.files.get(m["repo"], {})
        text = found.get(f"{ref}:{m['path']}")
        if text is None and ref in ("", self.repositories[m["repo"]]["default_branch"]):
            text = found.get(m["path"])
        if text is None:
            return httpx2.Response(404, json={"message": "Not Found"})
        content = base64.b64encode(text.encode()).decode()
        sha = f"sha-{hash(text)}"
        return httpx2.Response(200, json={"encoding": "base64", "content": content, "sha": sha})

    def _save(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        body = json.loads(request.content)
        files = self.files.setdefault(m["repo"], {})
        key = f"{body['branch']}:{m['path']}"
        known = files.get(key)
        if body["branch"] not in self.branches.get(m["repo"], set()):
            return httpx2.Response(404, json={"message": "Branch not found"})
        if body.get("sha") != (f"sha-{hash(known)}" if known is not None else None):
            return httpx2.Response(409, json={"message": "sha does not match"})
        files[key] = base64.b64decode(body["content"]).decode()
        return httpx2.Response(200, json={})

    def _tarball(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for path, text in self.files.get(m["repo"], {}).items():
                if ":" not in path:
                    info = tarfile.TarInfo(f"octo-app-a1b2/{path}")
                    info.size = len(text.encode())
                    tar.addfile(info, io.BytesIO(text.encode()))
        return httpx2.Response(200, content=buffer.getvalue())

    def _ref(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        default = self.repositories[m["repo"]]["default_branch"]
        if m["ref"] != default and m["ref"] not in self.branches.get(m["repo"], set()):
            return httpx2.Response(404, json={"message": "Not Found"})
        return httpx2.Response(200, json={"object": {"sha": f"head-{m['ref']}"}})

    def _clear(self, repo: str, branch: str) -> dict[str, str]:
        files = self.files.setdefault(repo, {})
        for key in [k for k in files if k.startswith(f"{branch}:")]:
            del files[key]
        self.branches.setdefault(repo, set()).add(branch)
        return files

    def _reset(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        files = self._clear(m["repo"], m["ref"])
        files.update({f"{m['ref']}:{k}": v for k, v in files.items() if ":" not in k})
        return httpx2.Response(200, json={})

    def _branch(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        body = json.loads(request.content)
        branch = body["ref"].removeprefix("refs/heads/")
        files = self._clear(m["repo"], branch)
        made = self.commits.get(body["sha"])
        start = made if made is not None else {k: v for k, v in files.items() if ":" not in k}
        files.update({f"{branch}:{k}": v for k, v in start.items()})
        return httpx2.Response(201, json={})

    def _tree(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        sha = f"tree-{len(self.commits)}"
        tree = json.loads(request.content)["tree"]
        self.commits[sha] = {t["path"]: t["content"] for t in tree}
        return httpx2.Response(201, json={"sha": sha})

    def _commit(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        sha = f"commit-{len(self.commits)}"
        self.commits[sha] = self.commits[json.loads(request.content)["tree"]]
        return httpx2.Response(201, json={"sha": sha})

    def _open(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        body = json.loads(request.content)
        pulls = self.pulls.setdefault(m["repo"], [])
        number = 100 + len(pulls)
        pull = {
            "number": number,
            "title": body["title"],
            "state": "open",
            "html_url": f"https://github.com/{m['repo']}/pull/{number}",
            "head": {"ref": body["head"], "repo": {"full_name": m["repo"]}},
            "updated_at": datetime.now(UTC).isoformat(),
            "merged_at": None,
        }
        pulls.append(pull)
        return httpx2.Response(201, json=pull)

    def _runs(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        page = int(request.url.params.get("page", 1))
        found = self.runs.get(m["repo"], [])
        since = request.url.params.get("created", "").removeprefix(">=")
        if since:
            limit = datetime.fromisoformat(since)
            found = [r for r in found if datetime.fromisoformat(r["created_at"]) >= limit]
        return httpx2.Response(200, json={"workflow_runs": found[(page - 1) * 100 : page * 100]})

    def _run(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        for run in self.runs.get(m["repo"], []):
            if run["id"] == int(m["id"]):
                return httpx2.Response(200, json=run)
        return httpx2.Response(404, json={"message": "Not Found"})

    def _list(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        run_id = int(m["id"])
        found = [
            {"id": run_id * 100 + n, "name": name, "size_in_bytes": len(data)}
            for n, (name, data) in enumerate(self.artifacts.get(run_id, []))
        ]
        return httpx2.Response(200, json={"artifacts": found})

    def _zip(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        run_id, n = divmod(int(m["id"]), 100)
        return httpx2.Response(200, content=self.artifacts[run_id][n][1])

    def _dispatch(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        self.dispatched.append(
            {"repo": m["repo"], "workflow": m["wf"]} | json.loads(request.content)
        )
        run_id = 9000 + len(self.dispatched)
        self.add_run(m["repo"], run_id, {}, status="queued", conclusion=None)
        url = f"https://github.com/{m['repo']}/actions/runs/{run_id}"
        return httpx2.Response(200, json={"workflow_run_id": run_id, "html_url": url})

    def finish(self, repo: str, run_id: int, artifacts: dict[str, bytes], **extra: Any) -> None:
        for run in self.runs[repo]:
            if run["id"] == run_id:
                run |= {"status": "completed", "conclusion": "success"} | extra
        self.artifacts[run_id] = list(artifacts.items())

    def _jobs(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        return httpx2.Response(200, json={"jobs": self.jobs.get(int(m["id"]), [])})

    def _pulls(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        found = self.pulls.get(m["repo"], [])
        if head := request.url.params.get("head"):
            branch = head.split(":", 1)[1]
            found = [p for p in found if p["head"]["ref"] == branch and p["state"] == "open"]
        return httpx2.Response(200, json=found)

    def _issues(self, request: httpx2.Request, m: re.Match[str]) -> httpx2.Response:
        return httpx2.Response(200, json=self.issues.get(m["repo"], []))
