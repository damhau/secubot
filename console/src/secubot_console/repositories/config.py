from typing import Any

import yaml
from pydantic import ValidationError
from secubot.config import SecfixConfig

from secubot_console.repositories.schemas import ConfigOut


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
