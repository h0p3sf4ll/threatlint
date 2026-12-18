"""Microsoft Foundry API-key configuration: a resource name and its key, isolated from every other provider.

The host is always https://<resource>.services.ai.azure.com. Only a validated resource name (letters, digits and
hyphens) is taken from the user; a URL, a dot, a port or a path is refused, so no user value becomes a host of
its own. --provider foundry uses the resource's OpenAI-compatible v1 API, --provider foundry-claude its Anthropic
Messages API. Neither reads Claude settings files, endpoint overrides or another provider's key.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Mapping

RESOURCE_ENV_NAMES = ("AZURE_FOUNDRY_RESOURCE", "ANTHROPIC_FOUNDRY_RESOURCE")
KEY_ENV_NAMES = ("AZURE_FOUNDRY_API_KEY",)
"""The key variables --provider foundry reads, in precedence order."""
CLAUDE_KEY_ENV_NAMES = ("AZURE_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_API_KEY")
"""The key variables --provider foundry-claude reads, in precedence order."""
HOST_SUFFIX = "services.ai.azure.com"
# 2 to 64 ASCII letters, digits and hyphens, starting and ending with a letter or digit.
_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}[A-Za-z0-9]")
_INVALID_RESOURCE = (
    "Invalid Microsoft Foundry resource. Enter a Foundry resource name such as my-foundry "
    "(2 to 64 letters, digits and hyphens), not a URL."
)


def resource_name(resource: str) -> str:
    """The resource name lowercased for the host; raises ValueError, never echoing the value, for anything else."""
    if not isinstance(resource, str) or not _RESOURCE.fullmatch(resource):
        raise ValueError(_INVALID_RESOURCE)
    return resource.lower()


def openai_base_url(resource: str) -> str:
    """The resource's OpenAI-compatible v1 base URL (the chat runner adds /chat/completions)."""
    return f"https://{resource_name(resource)}.{HOST_SUFFIX}/openai/v1"


def anthropic_base_url(resource: str) -> str:
    """The resource's Anthropic base URL (the foundry-claude row adds /messages)."""
    return f"https://{resource_name(resource)}.{HOST_SUFFIX}/anthropic/v1"


def messages_url(resource: str) -> str:
    """The one Messages endpoint a Foundry resource has; claude_api accepts exactly this URL."""
    return f"{anthropic_base_url(resource)}/messages"


@dataclass(frozen=True)
class Configuration:
    resource: str
    api_key: str = field(repr=False)

    @property
    def openai_base_url(self) -> str:
        return openai_base_url(self.resource)

    @property
    def anthropic_base_url(self) -> str:
        return anthropic_base_url(self.resource)


def configuration(
    api_key: str = "",
    resource: str = "",
    *,
    claude: bool = False,
    env: Mapping[str, str] | None = None,
) -> Configuration:
    """Explicit option > process environment, for the resource and then the key.

    The resource is validated before the key is looked at, so a credential is never paired with a bad host.
    claude selects foundry-claude's key variables (CLAUDE_KEY_ENV_NAMES) instead of foundry's (KEY_ENV_NAMES).
    """
    environment = env if env is not None else os.environ
    key_names = CLAUDE_KEY_ENV_NAMES if claude else KEY_ENV_NAMES

    def first(names: tuple[str, ...]) -> str:
        return next(
            (
                environment[name].strip()
                for name in names
                if isinstance(environment.get(name), str) and environment[name].strip()
            ),
            "",
        )

    selected_resource = (resource or "").strip() or first(RESOURCE_ENV_NAMES)
    if not selected_resource:
        raise ValueError(
            "Microsoft Foundry resource required. Pass --foundry-resource or set AZURE_FOUNDRY_RESOURCE "
            "to a Foundry resource name such as my-foundry."
        )
    selected_resource = resource_name(selected_resource)
    selected_key = (api_key or "").strip() or first(key_names)
    if not selected_key:
        raise ValueError(
            f"Microsoft Foundry API key required. Pass --api-key or set {' or '.join(key_names)}."
        )
    if any(character in selected_key for character in "\r\n\0"):
        raise ValueError("Invalid Microsoft Foundry API key.")
    return Configuration(selected_resource, selected_key)
