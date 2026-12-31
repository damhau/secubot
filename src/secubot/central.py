"""Access to the target repository for a run that a console started in a runner repository.

The job shows the console GitHub's signed statement of which run it is, and gets a token for
that run's repository. Only jobs that never run repository code may do this.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, Field

HOST_RE = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?")
RUN_RE = re.compile(r"[0-9]{1,18}")
ATTEMPTS = 4

Purpose = Literal["source", "publish"]


class AccessError(RuntimeError):
    pass


class Access(BaseModel):
    repository: str = Field(pattern=r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
    branch: str = Field(pattern=r"^[^\s:~^?*\[\\]+$")
    token: str = Field(pattern=r"^[A-Za-z0-9_.-]+$")
    dry_run: bool
    run_url: str = Field(pattern=r"^https://[^\s]+$")
    app_slug: str = Field(pattern=r"^[a-z0-9-]+$")
    config: str | None = None
    """Configuration to use while the repository has none of its own."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the job's identity to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


def _open(request: urllib.request.Request) -> bytes:
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=30) as answer:
        return answer.read(1_000_000)


Open = Callable[[urllib.request.Request], bytes]


def _send(request: urllib.request.Request, what: str, send: Open, pause: float) -> dict:
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return json.loads(send(request))
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == ATTEMPTS:
                raise AccessError(f"{what}: HTTP {e.code} {_detail(e)}".rstrip()) from e
        except OSError as e:
            if attempt == ATTEMPTS:
                raise AccessError(f"{what}: {e}") from e
        time.sleep(pause * attempt)
    raise AssertionError("unreachable")


def _detail(error: urllib.error.HTTPError) -> str:
    try:
        return str(json.loads(error.read(10_000)).get("detail", ""))[:300]
    except (OSError, ValueError, AttributeError):
        return ""


def request_access(
    console: str, run: str, purpose: Purpose, *, send: Open = _open, pause: float = 3
) -> Access:
    """`console` is a host name; the exchange always uses HTTPS."""
    if not HOST_RE.fullmatch(console):
        raise AccessError(f"not a host name: {console[:100]!r}")
    if not RUN_RE.fullmatch(run):
        raise AccessError(f"not a run number: {run[:40]!r}")
    try:
        url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        bearer = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    except KeyError as e:
        raise AccessError("this job has no `id-token: write` permission") from e
    origin = f"https://{console}"
    identity = _send(
        urllib.request.Request(  # noqa: S310
            f"{url}&audience={urllib.parse.quote(origin, safe='')}",
            headers={"Authorization": f"Bearer {bearer}"},
        ),
        "GitHub gave no identity token",
        send,
        pause,
    )["value"]
    answer = _send(
        urllib.request.Request(  # noqa: S310
            f"{origin}/runner/runs/{run}/access",
            data=json.dumps({"purpose": purpose}).encode(),
            headers={"Authorization": f"Bearer {identity}", "Content-Type": "application/json"},
            method="POST",
        ),
        "the console refused access",
        send,
        pause,
    )
    return Access.model_validate(answer)
