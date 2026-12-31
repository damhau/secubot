"""Changes to files of a connected repository, always as commits of the GitHub App."""

import base64
import logging
from collections.abc import Callable, Mapping

from secubot_console.github.client import Permissions, RepoClient

logger = logging.getLogger(__name__)

WRITE_FILES: Permissions = {
    "metadata": "read",
    "contents": "write",
    "pull_requests": "write",
}
CONFIG_BRANCH = "secubot/config"


async def _save(client: RepoClient, branch: str, path: str, text: str, message: str) -> None:
    known = await client.file(path, branch)
    if known and known.text == text:
        return
    body = {
        "branch": branch,
        "message": message,
        "content": base64.b64encode(text.encode()).decode(),
    }
    if known:
        body["sha"] = known.sha
    await client.call("PUT", f"{client.base}/contents/{path}", f"save {path}", json=body)


async def open_proposal(client: RepoClient) -> str | None:
    """The address of the open pull request with configuration changes."""
    owner = client.full_name.split("/")[0]
    found = await client.call(
        "GET",
        f"{client.base}/pulls",
        "list pull requests",
        params={"state": "open", "head": f"{owner}:{CONFIG_BRANCH}"},
    )
    return str(found[0]["html_url"]) if found else None


async def propose_files(
    client: RepoClient, default_branch: str, files: Mapping[str, str], title: str, body: str
) -> str:
    """The address of the pull request; one that is still open is brought up to date."""
    known = await open_proposal(client)
    if known is None:
        start = await client.branch_sha(default_branch)
        if await client.branch_sha(CONFIG_BRANCH):
            await client.call(
                "PATCH",
                f"{client.base}/git/refs/heads/{CONFIG_BRANCH}",
                "reset a branch",
                json={"sha": start, "force": True},
            )
        else:
            await client.call(
                "POST",
                f"{client.base}/git/refs",
                "create a branch",
                json={"ref": f"refs/heads/{CONFIG_BRANCH}", "sha": start},
            )
    for path, text in files.items():
        await _save(client, CONFIG_BRANCH, path, text, f"Update {path}")
    if known:
        return known
    pull = await client.call(
        "POST",
        f"{client.base}/pulls",
        "open a pull request",
        json={"title": title, "body": body, "head": CONFIG_BRANCH, "base": default_branch},
    )
    logger.info("config.pull.opened", extra={"repository": client.full_name})
    return str(pull["html_url"])


async def change_state_file(
    client: RepoClient, branch: str, path: str, change: Callable[[str], str], message: str
) -> None:
    """Changes a file of the state branch, which has no history in common with the code."""
    known = await client.file(path, branch)
    if known or await client.branch_sha(branch):
        await _save(client, branch, path, change(known.text if known else ""), message)
        return
    tree = await client.call(
        "POST",
        f"{client.base}/git/trees",
        "create the state branch",
        json={
            "tree": [{"path": path, "mode": "100644", "type": "blob", "content": change("")}],
        },
    )
    commit = await client.call(
        "POST",
        f"{client.base}/git/commits",
        "create the state branch",
        json={"message": message, "tree": tree["sha"], "parents": []},
    )
    await client.call(
        "POST",
        f"{client.base}/git/refs",
        "create the state branch",
        json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]},
    )
