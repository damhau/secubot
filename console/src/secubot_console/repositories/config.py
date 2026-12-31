import io
from collections.abc import Mapping
from typing import Any

import yaml
from fastapi import status
from pydantic import ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap
from ruamel.yaml.error import YAMLError
from ruamel.yaml.util import load_yaml_guess_indent
from secubot.config import SecfixConfig

from secubot_console.core.exceptions import AppError
from secubot_console.repositories.schemas import ConfigOut


def config_error(text: str) -> str | None:
    """What is wrong with a .secfix.yml, in one line for each problem."""
    try:
        data = yaml.safe_load(text) or {}
        if not isinstance(data, dict):
            return "The file must contain settings, not a list or plain text."
        SecfixConfig.model_validate(data)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" on line {mark.line + 1}" if mark else ""
        return f"This isn't valid YAML{where}."
    except ValidationError as e:
        lines = (f"{'.'.join(map(str, p['loc']))}: {p['msg']}" for p in e.errors()[:10])
        return "\n".join(lines)
    return None


def given_settings(data: Any, prefix: str = "") -> list[str]:
    if not isinstance(data, dict):
        return [prefix]
    return [
        path
        for key, value in data.items()
        for path in given_settings(value, f"{prefix}.{key}" if prefix else str(key))
    ]


def parse_config(text: str | None) -> SecfixConfig:
    """The defaults when there is no file, or when it can't be used."""
    try:
        return SecfixConfig.model_validate(yaml.safe_load(text or "") or {})
    except (yaml.YAMLError, ValidationError):
        return SecfixConfig()


def describe_config(text: str | None, *, draft: bool = False) -> ConfigOut:
    try:
        data = yaml.safe_load(text or "") or {}
    except yaml.YAMLError:
        data = {}
    return ConfigOut(
        values=parse_config(text).model_dump(mode="json"),
        given=given_settings(data) if isinstance(data, dict) and data else [],
        text=text,
        draft=draft,
    )


# Settings that can be changed here; anything else is edited in the file itself.
EDITABLE = {
    "commands.setup",
    "commands.build",
    "commands.test",
    "policy.min_severity",
    "policy.max_triage",
    "policy.max_prs",
    "policy.dependencies",
    "scanners.trivy_image.enabled",
    "scanners.trivy_image.dockerfile",
    "scanners.trivy_image.context",
    "scanners.trivy_image.target",
    "scanners.claude_security.enabled",
    "scanners.claude_security.every_days",
    "scanners.claude_security.budget_usd",
}


class ConfigChangeError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    code = "config_invalid"


def change_config(text: str, changes: Mapping[str, Any]) -> str:
    """The file with some settings changed, comments kept; None goes back to the default."""
    if unknown := changes.keys() - EDITABLE:
        raise ConfigChangeError(f"Change {', '.join(sorted(unknown))} in the file itself.")
    try:
        data, indent, offset = load_yaml_guess_indent(text or "version: 1\n")
    except YAMLError as e:
        raise ConfigChangeError("The file isn't valid YAML. Repair it on GitHub first.") from e
    if not isinstance(data, dict):
        raise ConfigChangeError("The file has no settings. Repair it on GitHub first.")
    for path, value in changes.items():
        *parents, name = path.split(".")
        place = data
        for key in parents:
            if not isinstance(place.get(key), dict):
                if value is None:
                    break
                place[key] = CommentedMap()
            place = place[key]
        else:
            if value is None:
                place.pop(name, None)
            else:
                place[name] = value
    writer = YAML()
    writer.preserve_quotes = True
    writer.width = 4096
    writer.indent(mapping=2, sequence=indent or 4, offset=offset or 2)
    out = io.StringIO()
    writer.dump(data, out)
    changed = out.getvalue()
    if problem := config_error(changed):
        raise ConfigChangeError(problem)
    return changed
