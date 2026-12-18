# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The three ways in beside KYA-OS, from the environment (parity with the JS sample's access-env.ts; same names):

- ``HELIX_OAUTH_URL``: MCP clients sign in through HelixID's OAuth authorization server, with no SDK. Its tokens are
  accepted for MCP_RESOURCE (``helix_oauth()``), and the gate advertises HelixID in its RFC 9728 metadata.
  ``HELIX_OAUTH_LOGIN_USERS`` (demo accounts, ``name:password,...``) turns on this service's sign-in page
  ``/oauth/login``, the ``loginUrl`` the resource is registered with at Helix; ``HELIX_OAUTH_SERVICE_NAME`` brands it.
- ``LEGACY_API_KEYS``: this service's own API keys (a JSON object, key -> ``{principal, scopes?, label?}``), in
  ``LEGACY_API_KEY_HEADER`` (default ``x-api-key``; ``authorization`` takes them as ``Authorization`` values).
- ``CREDENTIALS_REQUIRED_TOOLS``: tools only verified agents may call (KYA-OS or HelixID OAuth), comma-separated, or
  ``*`` for all; ``UPGRADE_MESSAGE`` and ``UPGRADE_URL`` say what everyone else is told."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from helix_mcp_middleware import LegacyAuthOptions, LegacyCredential, LegacyPrincipal

#: The variables ``read_access_settings`` reads.
ACCESS_VARIABLES = (
    "HELIX_OAUTH_URL",
    "HELIX_OAUTH_LOGIN_USERS",
    "HELIX_OAUTH_SERVICE_NAME",
    "LEGACY_API_KEYS",
    "LEGACY_API_KEY_HEADER",
    "CREDENTIALS_REQUIRED_TOOLS",
    "UPGRADE_MESSAGE",
    "UPGRADE_URL",
)

#: Where ``/oauth/login`` lives on this server.
OAUTH_LOGIN_PATH = "/oauth/login"

_HEADER_NAME = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]+$")


@dataclass(frozen=True)
class HelixOAuthSettings:
    """The Helix API the resource is registered with, and the demo users ``/oauth/login`` signs in."""

    helix_url: str
    users: Optional[Dict[str, str]] = None
    service_name: Optional[str] = None


@dataclass(frozen=True)
class LegacySettings:
    """This service's own keys, by the sha256 of the key (the key itself is not kept)."""

    header: str
    keys: Dict[str, LegacyPrincipal] = field(default_factory=dict)


@dataclass(frozen=True)
class CredentialsRequiredSettings:
    """Tools only verified agents may call; ``all`` marks every gated method."""

    all: bool
    tools: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AccessSettings:
    helix_oauth: Optional[HelixOAuthSettings] = None
    legacy: Optional[LegacySettings] = None
    credentials_required: Optional[CredentialsRequiredSettings] = None
    upgrade: Optional[Dict[str, str]] = None


def _value(env: Mapping[str, str], name: str) -> Optional[str]:
    raw = (env.get(name) or "").strip()
    return raw or None


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _http_url(name: str, raw: str) -> str:
    parts = urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        raise ValueError(f"{name}: {raw} is not a URL")
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"{name} must be http(s)")
    return raw


def _users(name: str, raw: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for entry in (item.strip() for item in raw.split(",")):
        if not entry:
            continue
        at = entry.find(":")
        if at < 1 or at == len(entry) - 1:
            raise ValueError(f"{name}: {entry} is not name:password")
        result[entry[:at]] = entry[at + 1 :]
    if not result:
        raise ValueError(f"{name} names no user")
    return result


def _legacy_keys(raw: str) -> Dict[str, LegacyPrincipal]:
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise ValueError("LEGACY_API_KEYS is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise ValueError("LEGACY_API_KEYS must be a JSON object: key -> { principal, scopes?, label? }")
    keys: Dict[str, LegacyPrincipal] = {}
    for key, entry in parsed.items():
        where = f"LEGACY_API_KEYS[{json.dumps(key[:4] + '…')}]"
        if len(key) < 16:
            raise ValueError(f"{where}: a key must be at least 16 characters")
        if not isinstance(entry, dict):
            raise ValueError(f"{where}: expected {{ principal, scopes?, label? }}")
        rest = sorted(set(entry) - {"principal", "scopes", "label"})
        if rest:
            raise ValueError(f"{where}: unknown key(s) {', '.join(rest)}")
        principal, scopes, label = entry.get("principal"), entry.get("scopes"), entry.get("label")
        if not isinstance(principal, str) or not 0 < len(principal) <= 256:
            raise ValueError(f"{where}: principal must be 1 to 256 characters")
        if scopes is not None and (not isinstance(scopes, list) or any(not isinstance(s, str) or not s for s in scopes)):
            raise ValueError(f"{where}: scopes must be a list of scopes")
        if label is not None and not isinstance(label, str):
            raise ValueError(f"{where}: label must be text")
        keys[_digest(key)] = LegacyPrincipal(principal_id=principal, scopes=list(scopes) if scopes is not None else None, label=label)
    if not keys:
        raise ValueError("LEGACY_API_KEYS names no key")
    return keys


def read_access_settings(env: Mapping[str, str], tool_names: Sequence[str]) -> AccessSettings:
    """Reads the settings; raises ValueError on anything malformed, or on a variable set without the one it belongs to."""
    helix_oauth: Optional[HelixOAuthSettings] = None
    helix_url = _value(env, "HELIX_OAUTH_URL")
    if helix_url:
        login_users = _value(env, "HELIX_OAUTH_LOGIN_USERS")
        helix_oauth = HelixOAuthSettings(
            helix_url=_http_url("HELIX_OAUTH_URL", helix_url).rstrip("/"),
            users=_users("HELIX_OAUTH_LOGIN_USERS", login_users) if login_users else None,
            service_name=_value(env, "HELIX_OAUTH_SERVICE_NAME"),
        )
    else:
        for name in ("HELIX_OAUTH_LOGIN_USERS", "HELIX_OAUTH_SERVICE_NAME"):
            if _value(env, name):
                raise ValueError(f"{name} needs HELIX_OAUTH_URL")

    legacy: Optional[LegacySettings] = None
    keys = _value(env, "LEGACY_API_KEYS")
    if keys:
        header = (_value(env, "LEGACY_API_KEY_HEADER") or "x-api-key").lower()
        if not _HEADER_NAME.match(header):
            raise ValueError(f"LEGACY_API_KEY_HEADER: {header} is not a header name")
        legacy = LegacySettings(header=header, keys=_legacy_keys(keys))
    elif _value(env, "LEGACY_API_KEY_HEADER"):
        raise ValueError("LEGACY_API_KEY_HEADER needs LEGACY_API_KEYS")

    credentials_required: Optional[CredentialsRequiredSettings] = None
    upgrade: Optional[Dict[str, str]] = None
    required = _value(env, "CREDENTIALS_REQUIRED_TOOLS")
    if required:
        if required == "*":
            credentials_required = CredentialsRequiredSettings(all=True)
        else:
            tools = tuple(tool.strip() for tool in required.split(",") if tool.strip())
            unknown = [tool for tool in tools if tool not in tool_names]
            if unknown:
                raise ValueError(f"CREDENTIALS_REQUIRED_TOOLS: no such tool {', '.join(unknown)} (tools: {', '.join(tool_names)})")
            credentials_required = CredentialsRequiredSettings(all=False, tools=tools)
        message, url = _value(env, "UPGRADE_MESSAGE"), _value(env, "UPGRADE_URL")
        if message or url:
            upgrade = {**({"message": message} if message else {}), **({"url": _http_url("UPGRADE_URL", url)} if url else {})}
    else:
        for name in ("UPGRADE_MESSAGE", "UPGRADE_URL"):
            if _value(env, name):
                raise ValueError(f"{name} needs CREDENTIALS_REQUIRED_TOOLS")
    return AccessSettings(helix_oauth=helix_oauth, legacy=legacy, credentials_required=credentials_required, upgrade=upgrade)


def legacy_from_settings(legacy: LegacySettings) -> LegacyAuthOptions:
    """The gate's ``legacy`` option: a key is looked up by its digest, so the keys themselves are not held."""

    def validate(credential: LegacyCredential) -> Optional[LegacyPrincipal]:
        return legacy.keys.get(_digest(credential.value))

    return LegacyAuthOptions(validate=validate, headers=[legacy.header])


def credentials_required_options(tools: Optional[Mapping[str, Any]], settings: AccessSettings) -> Dict[str, Any]:
    """The gate's ``credentials_required``, per-tool settings and ``upgrade`` (for ``dataclasses.replace``), other
    per-tool settings kept."""
    marked = settings.credentials_required
    result: Dict[str, Any] = {"upgrade": settings.upgrade} if settings.upgrade is not None else {}
    if marked is None:
        return result
    if marked.all:
        return {**result, "credentials_required": True}
    merged: Dict[str, Any] = {name: dict(value) for name, value in (tools or {}).items()}
    for tool in marked.tools:
        merged[tool] = {**merged.get(tool, {}), "credentials_required": True}
    return {**result, "tools": merged}


def describe_access(settings: AccessSettings) -> Dict[str, str]:
    """The startup lines for these settings."""
    helix, legacy, marked = settings.helix_oauth, settings.legacy, settings.credentials_required
    if helix is None:
        helix_line = "off (set HELIX_OAUTH_URL)"
    elif helix.users:
        count = len(helix.users)
        helix_line = f"tokens from {helix.helix_url}, sign-in at {OAUTH_LOGIN_PATH} for {count} demo user{'' if count == 1 else 's'}"
    else:
        helix_line = f"tokens from {helix.helix_url}, no sign-in page (set HELIX_OAUTH_LOGIN_USERS)"
    if legacy is None:
        legacy_line = "off (set LEGACY_API_KEYS)"
    else:
        count = len(legacy.keys)
        legacy_line = f"{count} key{'' if count == 1 else 's'} in {legacy.header}"
    if marked is None:
        required_line = "off (set CREDENTIALS_REQUIRED_TOOLS)"
    elif marked.all:
        required_line = "every tool: verified agents only"
    else:
        required_line = f"{', '.join(marked.tools)}: verified agents only"
    return {"helix_oauth": helix_line, "legacy": legacy_line, "credentials_required": required_line}


__all__ = [
    "ACCESS_VARIABLES",
    "OAUTH_LOGIN_PATH",
    "AccessSettings",
    "CredentialsRequiredSettings",
    "HelixOAuthSettings",
    "LegacySettings",
    "credentials_required_options",
    "describe_access",
    "legacy_from_settings",
    "read_access_settings",
]
