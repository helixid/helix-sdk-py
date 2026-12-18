# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""
Sign-in for MCP clients that use HelixID as their OAuth authorization server, on the provider's side (parity with
helix-sdk-js's ``createHelixOAuthLogin``). Helix runs no end-user login: when an MCP client sends a user to Helix's
``/oauth/authorize``, Helix sends the browser on to the login page registered for the provider's OAuth resource,
with ``?helix_authorization=<id>``.

1. The provider's page logs the user in, however the provider does that.
2. It then calls ``complete(authorization_id, service_user_id)``: the login assertion (``helix-oauth-login+jwt``) is
   signed with the service's DID key and the answer is the Helix URL to redirect the browser to.
3. Helix checks the assertion, finds or creates the user's agent for that client, shows its consent page (skipped
   while a live grant covers the scopes), and returns an authorization code to the client.

The provider never holds a key able to sign as the user, and Helix never stores the user id: only a hash of it with
the service DID (the token's ``sub``).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Sequence, Union
from urllib.parse import parse_qs, urlsplit

from helix_sdk import consent as helix_consent_api
from helix_sdk.crypto.jws import Signer

#: The query parameter Helix adds to the login page: the authorization the user is signing in for.
HELIX_AUTHORIZATION_PARAM = helix_consent_api.OAUTH_AUTHORIZATION_PARAM


@dataclass(frozen=True)
class CompletedLogin:
    #: Helix's ``/oauth/authorize/login`` with the signed assertion: where to send the browser.
    url: str


@dataclass
class HelixOAuthLogin:
    #: The authorization id on a request to the login page (its URL, or its query as a mapping of lists), or None when
    #: the request names none: the page was not opened by Helix.
    authorization_id_of: Callable[[Union[str, Mapping[str, Sequence[str]]]], Optional[str]]
    #: After the provider logged its user in: signs the login assertion and answers where to redirect the browser.
    complete: Callable[[str, str], CompletedLogin]


def create_helix_oauth_login(
    helix_url: str,
    service_did: str,
    signer: Signer,
    *,
    ttl_seconds: Optional[int] = None,
    now: Optional[Callable[[], float]] = None,
) -> HelixOAuthLogin:
    """The provider's side of HelixID OAuth sign-in. ``helix_url`` is the Helix API the OAuth resource is registered
    with, and is required: there is no default. ``signer`` must be the service DID's."""
    if not isinstance(helix_url, str) or not helix_url.strip():
        raise ValueError("create_helix_oauth_login: helix_url is required (the Helix API your OAuth resource is registered with)")
    parts = urlsplit(helix_url.strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"create_helix_oauth_login: helix_url must be http(s), got {helix_url}")
    if signer.did != service_did:
        raise ValueError("create_helix_oauth_login: the signer must be the service DID")
    base = helix_url.strip().rstrip("/")
    clock = now if now is not None else time.time

    def authorization_id_of(request: Union[str, Mapping[str, Sequence[str]]]) -> Optional[str]:
        query = parse_qs(urlsplit(request).query) if isinstance(request, str) else request
        values = query.get(HELIX_AUTHORIZATION_PARAM) or []
        first = values[0] if values else ""
        return first if isinstance(first, str) and first else None

    def complete(authorization_id: str, service_user_id: str) -> CompletedLogin:
        assertion = helix_consent_api.sign_oauth_login_assertion(
            base,
            signer,
            authorization_id,
            service_user_id,
            **({} if ttl_seconds is None else {"ttl_seconds": ttl_seconds}),
            now=clock(),
        )
        return CompletedLogin(url=helix_consent_api.oauth_login_url(base, assertion))

    return HelixOAuthLogin(authorization_id_of=authorization_id_of, complete=complete)


__all__ = ["HELIX_AUTHORIZATION_PARAM", "CompletedLogin", "HelixOAuthLogin", "create_helix_oauth_login"]
