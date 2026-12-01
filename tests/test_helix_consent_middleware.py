# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The retry half of user consent in the middleware (parity with helix-sdk-js's helix-consent tests): the challenge's
authorizationUrl function, and a retry's credential verified in full by the local verifier before it grants anything."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from helix_mcp_middleware import (
    ChallengeContext,
    MemoryResumeTokenStore,
    NeedsAuthorizationOptions,
    RetryAuthorizerInput,
    consent_retry_authorizer,
    create_needs_authorization,
)
from helix_mcp_middleware.resume_token_store import ResumeTokenRecord
from helix_sdk.crypto.jws import EnvSigner
from helix_sdk.keys import generate_key_pair

HELIX = "https://helix.example"
SERVICE = "did:web:shop.example:services:aa"
AGENT = "did:web:helix.example:agents:bb"
SIGNER = EnvSigner(did=SERVICE, env_var="K", env={"K": generate_key_pair().private_key})


def test_puts_the_consent_page_in_the_signed_challenge() -> None:
    two_args = create_needs_authorization(NeedsAuthorizationOptions(authorization_url=lambda c, d: f"{HELIX}/consent/abc?user={d.oauth_subject}", store=MemoryResumeTokenStore()))
    challenge = two_args.challenge(agent_did=AGENT, tool="list_orders", scopes=["orders:read"], oauth_subject="user-1")
    assert challenge.challenge["authorizationUrl"] == f"{HELIX}/consent/abc?user=user-1"
    one_arg = create_needs_authorization(NeedsAuthorizationOptions(authorization_url=lambda c: f"{HELIX}/static?agent={c.agent_did}", store=MemoryResumeTokenStore()))
    assert "agent=" in one_arg.challenge(agent_did=AGENT, tool="t", scopes=["a"]).challenge["authorizationUrl"]
    star = create_needs_authorization(NeedsAuthorizationOptions(authorization_url=lambda *args: f"{HELIX}/x?n={len(args)}", store=MemoryResumeTokenStore()))
    assert star.challenge(agent_did=AGENT, tool="t", scopes=["a"]).challenge["authorizationUrl"].endswith("n=2")

    class Odd:
        __signature__ = None

        def __call__(self, context: ChallengeContext) -> str:
            return f"{HELIX}/odd"

    odd = Odd()
    import inspect as _inspect

    original = _inspect.signature
    try:
        _inspect.signature = lambda f: (_ for _ in ()).throw(ValueError("no signature"))  # type: ignore[assignment]
        assert create_needs_authorization(NeedsAuthorizationOptions(authorization_url=odd, store=MemoryResumeTokenStore())).challenge(agent_did=AGENT, tool="t", scopes=["a"]).challenge["authorizationUrl"] == f"{HELIX}/odd"
    finally:
        _inspect.signature = original  # type: ignore[assignment]


TOKEN = ResumeTokenRecord(agent_did=AGENT, tool="list_orders", scopes=["orders:read"], expires_at=0)


def result(**overrides: Any) -> SimpleNamespace:
    return SimpleNamespace(**{"ok": True, "agent_did": AGENT, "effective_scopes": ["orders:read"], "reasons": [], **overrides})


def test_retry_authorizer_verifies_with_the_local_verifier() -> None:
    calls: List[Dict[str, Any]] = []

    class Verifier:
        def verify(self, proof: Any, **kwargs: Any) -> SimpleNamespace:
            calls.append({"proof": proof, **kwargs})
            return result()

    authorize = consent_retry_authorizer(Verifier())
    granted = authorize(RetryAuthorizerInput(credential={"id": "hop"}, token=TOKEN, agent_did=AGENT, tool="list_orders", scopes=["orders:read"]))
    assert granted.scopes == ["orders:read"]
    assert calls[0] == {"proof": None, "chain": [{"id": "hop"}], "require_proof": False, "live_status": True}
    authorize(RetryAuthorizerInput(credential=[{"id": "root"}, {"id": "leaf"}], token=TOKEN, agent_did=AGENT, tool="t", scopes=[]))
    assert calls[1]["chain"] == [{"id": "root"}, {"id": "leaf"}]


def test_retry_authorizer_refuses() -> None:
    class Refusing:
        def __init__(self, answer: SimpleNamespace) -> None:
            self.answer = answer

        def verify(self, proof: Any, **kwargs: Any) -> SimpleNamespace:
            return self.answer

    with pytest.raises(ValueError, match="status_revoked"):
        consent_retry_authorizer(Refusing(result(ok=False, reasons=["status_revoked"])))(RetryAuthorizerInput(credential={}, token=TOKEN, agent_did=AGENT, tool="t", scopes=[]))
    with pytest.raises(ValueError, match="not did:web"):
        consent_retry_authorizer(Refusing(result(agent_did="did:web:other")))(RetryAuthorizerInput(credential={}, token=TOKEN, agent_did=AGENT, tool="t", scopes=[]))
