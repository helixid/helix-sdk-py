# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""Per-tool "credentials required" (parity with helix-sdk-js's ``credentials-required.ts``): a tool that needs a
verified agent (KYA-OS or HelixID OAuth) refuses a provider's own key or a third-party OAuth token, with an upgrade
message."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional
from urllib.parse import urlsplit

#: What a caller refused for ``credentials_required`` is told unless ``upgrade["message"]`` says otherwise.
DEFAULT_UPGRADE_MESSAGE = (
    "This tool needs a verified agent: connect through HelixID (sign in with OAuth, or send a KYA-OS credential) instead of an API key"
)

#: The reason code a ``credentials_required`` refusal is audited with.
CREDENTIALS_REQUIRED_REASON = "credentials_required"

_MAX_UPGRADE_MESSAGE = 300


def _tool_setting(tools: Optional[Mapping[str, Any]], tool_name: Optional[str]) -> Any:
    settings = (tools or {}).get(tool_name) if tool_name is not None else None
    return settings.get("credentials_required") if isinstance(settings, Mapping) else None


def assert_credentials_policy(credentials_required: Any, tools: Optional[Mapping[str, Any]], upgrade: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    """Checks the settings once, when the gate is built (a typo raises, never opens a tool); returns the upgrade."""

    def flag(where: str, value: Any) -> None:
        if value is not None and not isinstance(value, bool):
            raise ValueError(f"helixid_mcp_middleware: {where} must be True or False")

    flag("credentials_required", credentials_required)
    for name, settings in (tools or {}).items():
        if isinstance(settings, Mapping):
            flag(f"tools.{name}.credentials_required", settings.get("credentials_required"))
    message = (upgrade or {}).get("message", DEFAULT_UPGRADE_MESSAGE)
    if not isinstance(message, str) or not message.strip() or len(message) > _MAX_UPGRADE_MESSAGE:
        raise ValueError(f"helixid_mcp_middleware: upgrade message must be 1 to {_MAX_UPGRADE_MESSAGE} characters")
    url = (upgrade or {}).get("url")
    if url is None:
        return {"message": message}
    parts = urlsplit(url) if isinstance(url, str) else None
    if parts is None or not parts.scheme or not parts.netloc:
        raise ValueError(f"helixid_mcp_middleware: upgrade url is not a URL: {url}")
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"helixid_mcp_middleware: upgrade url must be http(s), got {url}")
    return {"message": message, "url": url}


def credentials_required_for(credentials_required: Optional[bool], tools: Optional[Mapping[str, Any]], tool_name: Optional[str]) -> bool:
    """Whether a call needs a verified agent: the tool's own setting, else the global one, else no."""
    own = _tool_setting(tools, tool_name)
    if own is not None:
        return bool(own)
    return bool(credentials_required)


__all__ = ["CREDENTIALS_REQUIRED_REASON", "DEFAULT_UPGRADE_MESSAGE", "assert_credentials_policy", "credentials_required_for"]
