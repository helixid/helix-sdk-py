# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""
The retry half of user consent in the middleware (parity with helix-sdk-js's ``consentRetryAuthorizer``): the
credential a retry carries (the signed root hop the user's own did:key signed on Helix's consent page, or a chain
under it) is verified in full by this service's local verifier, must delegate to the agent the resume token was
issued to, and grants what the verifier derives. Completing consent alone never authorises a call.

Asking for consent starts at the service: see :func:`create_service_login_consent` (the service logs its user in,
then sends them to Helix's page with a pass).
"""

from __future__ import annotations

from typing import Any

from .needs_authorization import RetryAuthorization, RetryAuthorizer, RetryAuthorizerInput


def consent_retry_authorizer(verifier: Any) -> RetryAuthorizer:
    """The L3-E retry authorizer over the local verifier: the retry's credential (one hop or a chain, root
    first) is verified in full, without a request proof of its own, every status read live; it must delegate
    to the agent the token was issued to. Grants the verifier's effective scopes."""

    def authorize(details: RetryAuthorizerInput) -> RetryAuthorization:
        chain = list(details.credential) if isinstance(details.credential, list) else [details.credential]
        result = verifier.verify(None, chain=chain, require_proof=False, live_status=True)
        if not result.ok:
            raise ValueError(f"the delegation did not verify: {', '.join(result.reasons)}")
        if result.agent_did != details.agent_did:
            raise ValueError(f"the delegation is for {result.agent_did}, not {details.agent_did}")
        return RetryAuthorization(scopes=list(result.effective_scopes))

    return authorize


__all__ = ["consent_retry_authorizer"]
