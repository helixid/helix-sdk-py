# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""
User consent that starts at the service (parity with helix-sdk-js's
``createServiceLoginConsent``): the service logs its user in with its own
login, and only then sends them to Helix's consent page, with a pass it signed
for that consent request and that user. Helix runs no end-user login and opens
the page only with such a pass.

1. ``authorization_url`` is the challenge's ``authorization_url`` function: per
   challenge it keeps what the challenge is for (the agent, the tool, the
   scopes) under a fresh start id, and answers the service's own page,
   ``login_url?start=<id>``, with the challenge's ``helixConsent`` (this
   service's Helix and the start id, which the agent asks Helix about).
2. The service's page logs the user in, however the service does that, then
   calls ``start(start_id, user_id)``: the consent request is created at Helix
   for that user (who logged in, so there is no separate check of a named
   user), the pass is signed, and the answer is the Helix page URL to redirect
   to. When the user's live grant already answers the request, Helix answers
   it at once: no Helix page, no second Allow.
3. On Helix's page the user chooses; Helix signs the grant with the user's own
   key and sends them back to ``return_url``. The agent's retry carries the
   grant, which :func:`consent_retry_authorizer` verifies.

The service never holds a key able to sign as a user.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from helix_sdk import consent as helix_consent_api
from helix_sdk.crypto.jws import Signer

from .needs_authorization import AuthorizationTarget, ChallengeContext, HelixConsentRef


@dataclass(frozen=True)
class ConsentStart:
    """What a challenge asked for, kept until the user starts consent at the service."""

    agent_did: str
    tool: str
    scopes: List[str]
    #: Unix seconds after which the start id is no longer valid.
    expires_at: float


class ConsentStartStore(Protocol):
    """Where pending starts are kept. Each is taken once. A multi-instance service passes a shared store."""

    def put(self, start_id: str, start: ConsentStart) -> None: ...

    def take(self, start_id: str) -> Optional[ConsentStart]: ...


@dataclass
class MemoryConsentStartStore:
    """One process's pending starts."""

    _starts: Dict[str, ConsentStart] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def put(self, start_id: str, start: ConsentStart) -> None:
        with self._lock:
            self._starts[start_id] = start

    def take(self, start_id: str) -> Optional[ConsentStart]:
        with self._lock:
            start = self._starts.pop(start_id, None)
            # Expired ones are dropped as they are met.
            now = time.time()
            for key in [key for key, value in self._starts.items() if value.expires_at <= now]:
                del self._starts[key]
            return start


class ConsentStartUnknownError(Exception):
    """The start id is unknown, already used or expired: the user should go back to the agent and try again."""

    def __init__(self) -> None:
        super().__init__("This consent link is no longer valid: go back to the agent and try again")


@dataclass(frozen=True)
class StartedConsent:
    #: Where to send the logged-in user: Helix's consent page with the pass; or, when the user's live grant already
    #: answered the request, the return URL. None when it was reused and no return URL is set: tell the user they can
    #: go back to the agent.
    url: Optional[str]
    #: The consent request at Helix.
    request_id: str
    #: True when the user had already given this agent a live grant covering the request: no Helix page, no second Allow.
    reused: bool


@dataclass
class ServiceLoginConsent:
    #: The challenge's ``authorization_url``: keeps the challenge under a start id and answers this service's page,
    #: with the challenge's ``helixConsent`` (this service's Helix and the start id, which the agent asks Helix about).
    authorization_url: Callable[[ChallengeContext], AuthorizationTarget]
    start: Callable[..., StartedConsent]
    withdraw: Callable[[str], Dict[str, Any]]


def _positive(name: str, value: Any) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0 or value == float("inf"):
        raise ValueError(f"create_service_login_consent: {name} must be a positive number")


def create_service_login_consent(
    helix_url: str,
    service_did: str,
    signer: Signer,
    window_seconds: float,
    login_url: str,
    *,
    store: Optional[ConsentStartStore] = None,
    start_ttl_seconds: float = 600,
    display: Optional[Mapping[str, Any]] = None,
    return_url: Optional[str] = None,
    http: Any = None,
    now: Optional[Callable[[], float]] = None,
) -> ServiceLoginConsent:
    """Consent that starts at this service. ``login_url`` is this service's page that logs the user in and calls
    ``start``; ``window_seconds`` is the longest the user may allow (the user chooses this or less on Helix's page);
    a start id stays valid ``start_ttl_seconds`` (default 600 s, as long as a consent request at Helix)."""
    _positive("window_seconds", window_seconds)
    _positive("start_ttl_seconds", start_ttl_seconds)
    if signer.did != service_did:
        raise ValueError("create_service_login_consent: the signer must be the service DID")
    login = urlsplit(login_url)
    if login.scheme not in ("http", "https") or not login.netloc:
        raise ValueError(f"create_service_login_consent: login_url must be http(s), got {login_url}")
    starts: ConsentStartStore = store if store is not None else MemoryConsentStartStore()
    clock = now if now is not None else time.time

    def authorization_url(context: ChallengeContext) -> AuthorizationTarget:
        start_id = secrets.token_urlsafe(18)
        starts.put(start_id, ConsentStart(agent_did=context.agent_did, tool=context.tool, scopes=list(context.scopes), expires_at=clock() + start_ttl_seconds))
        query = urlencode([*parse_qsl(login.query, keep_blank_values=True), ("start", start_id)])
        url = urlunsplit((login.scheme, login.netloc, login.path, query, login.fragment))
        return AuthorizationTarget(url=url, helix_consent=HelixConsentRef(helix_url=helix_url.rstrip("/"), ref=start_id))

    def start(start_id: str, service_user_id: str, *, return_url: Optional[str] = None) -> StartedConsent:
        if not service_user_id:
            raise ValueError("start: service_user_id names the user this service logged in")
        pending = starts.take(start_id) if isinstance(start_id, str) and start_id else None
        if pending is None or pending.expires_at <= clock():
            raise ConsentStartUnknownError()
        back = return_url if return_url is not None else default_return_url
        created = helix_consent_api.create_consent_request(
            helix_url,
            signer,
            service_user_id,
            helix_consent_api.unsigned_root_grant(
                pending.agent_did, service_did, pending.scopes, datetime.fromtimestamp(clock() + window_seconds, timezone.utc)
            ),
            display=display,
            return_url=back,
            # The agent finds this request by the start id; and a live grant this user already gave the agent answers it at once.
            challenge_ref=start_id,
            reuse_live_grant=True,
            http=http,
            now=clock(),
        )
        request_id = str(created["id"])
        if created.get("status") == "approved":
            return StartedConsent(url=back, request_id=request_id, reused=True)
        consent_pass = helix_consent_api.sign_consent_pass(helix_url, signer, request_id, service_user_id, now=clock())
        return StartedConsent(url=helix_consent_api.consent_page_url(helix_url, request_id, consent_pass), request_id=request_id, reused=False)

    default_return_url = return_url

    def withdraw(consent_id: str) -> Dict[str, Any]:
        return helix_consent_api.withdraw_consent(helix_url, signer, consent_id, http=http, now=clock())

    return ServiceLoginConsent(authorization_url=authorization_url, start=start, withdraw=withdraw)


__all__ = [
    "ConsentStart",
    "ConsentStartStore",
    "ConsentStartUnknownError",
    "MemoryConsentStartStore",
    "ServiceLoginConsent",
    "StartedConsent",
    "create_service_login_consent",
]
