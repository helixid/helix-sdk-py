# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""Consent that starts at the service (parity with helix-sdk-js's service-login-consent tests): the challenge points
at the service's own page; after its login the service creates the consent request for the user who logged in and
sends them to Helix with a pass."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Union
from urllib.parse import parse_qs, urlsplit

import pytest

from helix_mcp_middleware import (
    AuthorizationTarget,
    ChallengeContext,
    ConsentStart,
    ConsentStartUnknownError,
    HelixConsentRef,
    MemoryConsentStartStore,
    MemoryResumeTokenStore,
    NeedsAuthorizationOptions,
    StartedConsent,
    create_needs_authorization,
    create_service_login_consent,
)
from helix_sdk import consent as consent_api
from helix_sdk.crypto.jws import EnvSigner
from helix_sdk.errors import ConsentFlowError
from helix_sdk.keys import generate_key_pair

HELIX = "https://helix.example"
SERVICE = "did:web:air.example:services:aa"
AGENT = "did:web:helix.example:agents:bb"
SIGNER = EnvSigner(did=SERVICE, env_var="K", env={"K": generate_key_pair().private_key})
CONTEXT = ChallengeContext(agent_did=AGENT, tool="book_flight", scopes=["flights:book"])


class Response:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        return self._body


class FakeHelix:
    def __init__(self, status: int = 201, answer: str = "pending") -> None:
        self.status = status
        self.answer = answer
        self.requests: List[str] = []

    def post(self, url: str, json: Any = None, timeout: float = 0) -> Response:
        self.requests.append(json["request"])
        if url.endswith("/withdrawals"):
            return Response(200, {"consentId": "c1", "userDid": "did:key:z", "revoked": ["c1"]})
        if self.status >= 300:
            return Response(self.status, {"error": {"code": "X"}})
        created = {"id": "req-7", "authorizationUrl": f"{HELIX}/consent/req-7", "resultUrl": "", "expiresAt": 1, "status": self.answer}
        return Response(201, {**created, **({"consentId": "grant-1"} if self.answer == "approved" else {})})


def claims(jws: str) -> Dict[str, Any]:
    part = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def start_id_of(target: Union[str, AuthorizationTarget]) -> str:
    return parse_qs(urlsplit(target if isinstance(target, str) else target.url).query)["start"][0]


def test_points_the_challenge_at_the_service_then_creates_the_request_for_the_logged_in_user_and_signs_the_pass() -> None:
    helix = FakeHelix()
    now = 1_796_000_000.0
    consent = create_service_login_consent(
        HELIX, SERVICE, SIGNER, 3600, "https://air.example/consent?lang=en",
        display={"serviceName": "Helix Air"}, return_url="https://air.example/done", http=helix, now=lambda: now,
    )

    link = consent.authorization_url(CONTEXT)
    assert link.url.startswith("https://air.example/consent?lang=en&start=")
    # The challenge also names this service's Helix and the start id, which the agent asks Helix about.
    assert link.helix_consent == HelixConsentRef(helix_url=HELIX, ref=start_id_of(link))
    # Nothing reaches Helix until the user has logged in at the service.
    assert helix.requests == []

    started = consent.start(start_id_of(link), "ada")
    assert started.request_id == "req-7" and started.reused is False
    assert started.url is not None
    consent_pass = parse_qs(urlsplit(started.url).query)["pass"][0]
    assert started.url.startswith(f"{HELIX}/consent/req-7?pass=")
    assert claims(consent_pass)["aud"] == f"{HELIX}/consent/req-7"
    assert {k: claims(consent_pass)[k] for k in ("iss", "consentRequestId", "serviceUserId", "exp")} == {
        "iss": SERVICE, "consentRequestId": "req-7", "serviceUserId": "ada", "exp": int(now) + 120,
    }
    request = claims(helix.requests[0])
    assert request["serviceUserId"] == "ada"
    assert request["display"] == {"serviceName": "Helix Air"}
    assert request["returnUrl"] == "https://air.example/done"
    assert request["challengeRef"] == start_id_of(link) and request["reuseLiveGrant"] is True
    assert request["grant"]["credentialSubject"]["invoker"] == AGENT
    assert request["grant"]["credentialSubject"]["allowedAction"] == ["flights:book"]
    assert request["grant"]["validUntil"].startswith(datetime.fromtimestamp(now + 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))


def test_sends_the_user_back_at_once_when_their_live_grant_already_answered_the_request() -> None:
    helix = FakeHelix(201, "approved")
    consent = create_service_login_consent(f"{HELIX}/", SERVICE, SIGNER, 60, "https://air.example/consent", return_url="https://air.example/done", http=helix)
    # No Helix page, no pass.
    assert consent.start(start_id_of(consent.authorization_url(CONTEXT)), "ada") == StartedConsent(url="https://air.example/done", request_id="req-7", reused=True)
    assert len(helix.requests) == 1
    bare = create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", http=helix)
    assert bare.start(start_id_of(bare.authorization_url(CONTEXT)), "ada") == StartedConsent(url=None, request_id="req-7", reused=True)


def test_uses_each_start_once_and_refuses_unknown_or_expired_ones() -> None:
    helix = FakeHelix()
    clock = [1_000_000.0]
    consent = create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", start_ttl_seconds=30, http=helix, now=lambda: clock[0])

    once = start_id_of(consent.authorization_url(CONTEXT))
    consent.start(once, "ada", return_url="https://air.example/other")
    assert claims(helix.requests[0])["returnUrl"] == "https://air.example/other"
    with pytest.raises(ConsentStartUnknownError):
        consent.start(once, "ada")
    with pytest.raises(ConsentStartUnknownError, match="no longer valid"):
        consent.start("never-issued", "ada")
    with pytest.raises(ConsentStartUnknownError):
        consent.start("", "ada")
    late = start_id_of(consent.authorization_url(CONTEXT))
    clock[0] += 31
    with pytest.raises(ConsentStartUnknownError):
        consent.start(late, "ada")
    with pytest.raises(ValueError, match="logged in"):
        consent.start(start_id_of(consent.authorization_url(CONTEXT)), "")


def test_passes_helix_refusal_on_and_withdraws_through_helix() -> None:
    refused = create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", http=FakeHelix(403))
    with pytest.raises(ConsentFlowError) as raised:
        refused.start(start_id_of(refused.authorization_url(CONTEXT)), "ada")
    assert raised.value.reason == "consent_request_refused"

    helix = FakeHelix()
    withdrawing = create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", http=helix)
    assert withdrawing.withdraw("c1")["revoked"] == ["c1"]
    assert claims(helix.requests[0])["aud"] == f"{HELIX}/v1/consent/withdrawals"


def test_refuses_options_that_cannot_work() -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        create_service_login_consent(HELIX, SERVICE, SIGNER, 0, "https://air.example/consent")
    with pytest.raises(ValueError, match="start_ttl_seconds"):
        create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", start_ttl_seconds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="signer must be the service DID"):
        create_service_login_consent(HELIX, "did:web:other.example", SIGNER, 60, "https://air.example/consent")
    with pytest.raises(ValueError, match="http"):
        create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "ftp://air.example/consent")


def test_is_the_challenges_authorization_url() -> None:
    consent = create_service_login_consent(HELIX, SERVICE, SIGNER, 60, "https://air.example/consent", http=FakeHelix())
    layer = create_needs_authorization(NeedsAuthorizationOptions(authorization_url=consent.authorization_url, store=MemoryResumeTokenStore()))
    challenge = layer.challenge(agent_did=AGENT, tool="book_flight", scopes=["flights:book"])
    assert challenge.challenge["authorizationUrl"].startswith("https://air.example/consent?start=")
    assert challenge.challenge["helixConsent"] == {"helixUrl": HELIX, "ref": start_id_of(challenge.challenge["authorizationUrl"])}


def test_memory_store_gives_each_start_back_once_and_drops_expired_ones() -> None:
    import time

    store = MemoryConsentStartStore()
    store.put("a", ConsentStart(agent_did=AGENT, tool="t", scopes=["x"], expires_at=time.time() + 60))
    store.put("old", ConsentStart(agent_did=AGENT, tool="t", scopes=["x"], expires_at=time.time() - 1))
    assert store.take("a") is not None
    assert store.take("a") is None
    assert store.take("old") is None


def test_signs_a_pass_for_one_request_and_one_user() -> None:
    now = 1_796_000_000.0
    consent_pass = consent_api.sign_consent_pass(f"{HELIX}/", SIGNER, "req-1", "ada", now=now)
    assert claims(consent_pass)["aud"] == f"{HELIX}/consent/req-1"
    assert claims(consent_pass)["exp"] == int(now) + 120
    assert claims(consent_api.sign_consent_pass(HELIX, SIGNER, "req-1", "ada", ttl_seconds=30, now=now))["exp"] == int(now) + 30
    for ttl in (0, 121, True, 1.5):
        with pytest.raises(ValueError, match="ttl_seconds"):
            consent_api.sign_consent_pass(HELIX, SIGNER, "r", "ada", ttl_seconds=ttl)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="logged-in user"):
        consent_api.sign_consent_pass(HELIX, SIGNER, "r", "")
    assert consent_api.consent_page_url(f"{HELIX}//", "a/b") == f"{HELIX}/consent/a%2Fb"
    assert consent_api.consent_page_url(HELIX, "req-1", "x.y+z") == f"{HELIX}/consent/req-1?pass=x.y%2Bz"
