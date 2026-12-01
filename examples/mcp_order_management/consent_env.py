# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""Consent from the environment (parity with the JS sample's consent-env.ts): ``KYAOS_HELIX_CONSENT_URL``
(Helix's API base) turns consent on: the challenge points at this service's own ``/consent`` page, which logs the
user in and then sends them to Helix's page with a pass it signed, where the user's own did:key signs the grant.
``KYAOS_CONSENT_USERS`` (required: the users that page logs in, ``name:password,...``, demo accounts),
``KYAOS_CONSENT_WINDOW_SECONDS`` (the longest the user may allow, default one day; the user chooses this or less on
the page) and ``KYAOS_CONSENT_SERVICE_NAME`` (the pages' branding)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from helix_mcp_middleware import (
    AuthorizationTarget,
    RetryAuthorization,
    RetryAuthorizer,
    RetryAuthorizerInput,
    consent_retry_authorizer,
    create_service_login_consent,
)
from helix_sdk.crypto.jws import Signer

CONSENT_VARIABLES = ("KYAOS_HELIX_CONSENT_URL", "KYAOS_CONSENT_WINDOW_SECONDS", "KYAOS_CONSENT_USERS", "KYAOS_CONSENT_SERVICE_NAME")


@dataclass(frozen=True)
class ConsentSettings:
    helix_url: str
    window_seconds: int = 86_400
    #: The users this sample logs in on its consent page (username -> password): demo accounts only.
    users: Dict[str, str] = field(default_factory=dict)
    service_name: Optional[str] = None


def _seconds(env: Mapping[str, str], name: str) -> Optional[int]:
    raw = (env.get(name) or "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1 or str(value) != raw:
        raise ValueError(f"{name}: {raw} is not a positive whole number of seconds")
    return value


def read_consent_settings(env: Mapping[str, str]) -> Optional[ConsentSettings]:
    """None when the URL is unset; raises ValueError on anything malformed, or on another variable set without it."""
    helix_url = (env.get("KYAOS_HELIX_CONSENT_URL") or "").strip()
    if not helix_url:
        stray = next((name for name in CONSENT_VARIABLES[1:] if (env.get(name) or "").strip()), None)
        if stray is not None:
            raise ValueError(f"{stray} needs KYAOS_HELIX_CONSENT_URL")
        return None
    parts = urlsplit(helix_url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"KYAOS_HELIX_CONSENT_URL: {helix_url} is not an http(s) URL")
    window = _seconds(env, "KYAOS_CONSENT_WINDOW_SECONDS")
    users: Dict[str, str] = {}
    for entry in [item.strip() for item in (env.get("KYAOS_CONSENT_USERS") or "").split(",") if item.strip()]:
        at = entry.find(":")
        if at < 1 or at == len(entry) - 1:
            raise ValueError(f"KYAOS_CONSENT_USERS: {entry} is not name:password")
        users[entry[:at]] = entry[at + 1 :]
    if not users:
        raise ValueError("KYAOS_HELIX_CONSENT_URL needs KYAOS_CONSENT_USERS: consent starts with this service logging its user in")
    return ConsentSettings(
        helix_url=helix_url.rstrip("/"),
        window_seconds=window if window is not None else 86_400,
        users=users,
        service_name=(env.get("KYAOS_CONSENT_SERVICE_NAME") or "").strip() or None,
    )


def consent_from_settings(
    settings: ConsentSettings, service_did: str, signer: Signer, verifier_of: Callable[[], Any], login_url: str, http: Any = None
) -> Tuple[Callable[..., AuthorizationTarget], RetryAuthorizer, Callable[[str, str], Optional[str]]]:
    """The challenge's consent page (this service's own, ``login_url``, with the challenge's ``helixConsent``), the
    retry authorizer, and the step after the login (``start``: the Helix page with the pass, or None when the user's
    live grant already answered the request); the verifier is read when a retry arrives."""
    consent = create_service_login_consent(
        settings.helix_url,
        service_did,
        signer,
        settings.window_seconds,
        login_url,
        display={"serviceName": settings.service_name} if settings.service_name else None,
        http=http,
    )

    def authorize(details: RetryAuthorizerInput) -> RetryAuthorization:
        verifier = verifier_of()
        if verifier is None:
            raise ValueError("no local verifier: the retry cannot be verified here")
        return consent_retry_authorizer(verifier)(details)

    def start(start_id: str, username: str) -> Optional[str]:
        return consent.start(start_id, username).url

    return consent.authorization_url, authorize, start


def describe_consent(settings: Optional[ConsentSettings]) -> str:
    if settings is None:
        return "off (set KYAOS_HELIX_CONSENT_URL)"
    count = len(settings.users)
    return f"Helix {settings.helix_url}, window {settings.window_seconds} s, sign-in at /consent for {count} demo user{'' if count == 1 else 's'}"


def require_consent_for(tools: Optional[Mapping[str, Any]], tool_names: Any) -> dict:
    """With Helix consent on, every tool needs the user's consent: the agent's own base visas do not cover it,
    only a grant from a consent (or a chain it starts) does. Without this, an agent holding the scope calls on
    its own authority and the consent page is never shown. Other per-tool settings stay."""
    result = {name: dict(setting) for name, setting in (tools or {}).items()}
    for tool in tool_names:
        result[tool] = {**result.get(tool, {}), "require_delegation": True}
    return result


__all__ = ["CONSENT_VARIABLES", "ConsentSettings", "consent_from_settings", "describe_consent", "read_consent_settings", "require_consent_for"]
