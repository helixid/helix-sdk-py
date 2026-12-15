# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""User consent, the SDK's side (parity with helix-sdk-js's kyaos.consent tests): consent requests and withdrawals
(service); the grant the user signed, the grants read back from Helix, and the whole loop in one call (agent).
Against a stand-in for Helix's consent API that signs real grants with a did:key, and a stand-in service that
signs its challenges."""

from __future__ import annotations

import base64
import gc
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest

from helix_sdk import consent as consent_module
from helix_sdk import kyaos
from helix_sdk import response_proof as rp
from helix_sdk.consent import (
    CONSENT_LOOKUP_TYP,
    CONSENT_REQUEST_TYP,
    CONSENT_WITHDRAWAL_TYP,
    AuthorizationRequired,
    CalledWithConsent,
    ConsentGrantKey,
    ConsentGrants,
    ConsentPrompt,
    await_challenge_consent,
    await_consent_hop,
    call_with_consent,
    consent_result_url,
    create_consent_request,
    fetch_consent_result,
    find_challenge_consent,
    find_consent_grants,
    find_filed_consent_grants,
    helix_url_of,
    list_consent_grants,
    unsigned_root_grant,
    verify_consent_hop,
    verify_service_helix,
    withdraw_consent,
)
from helix_sdk.credential_store import sign_attestation_document
from helix_sdk.crypto.jws import EnvSigner, read_jws_header, sign_jws, verify_jws_by_kid
from helix_sdk.did import build_did_document
from helix_sdk.errors import ConsentFlowError
from helix_sdk.keys import generate_key_pair, public_key_to_multibase
from helix_sdk.needs_authorization import NEEDS_AUTHORIZATION
from helix_sdk.request_proof import DELEGATION_CHAIN_META_KEY
from helix_sdk.verifier.resolve import did_key_document

HELIX = "https://helix.example"
SERVICE = "did:web:shop.example:services:aa"
AGENT = "did:web:helix.example:agents:bb"


def did_key_signer() -> EnvSigner:
    keys = generate_key_pair()
    return EnvSigner(did=f"did:key:{public_key_to_multibase(keys.public_key)}", env_var="K", env={"K": keys.private_key})


USER = did_key_signer()
AGENT_SIGNER = EnvSigner(did=AGENT, env_var="K", env={"K": generate_key_pair().private_key})
SERVICE_KEYS = generate_key_pair()
SERVICE_SIGNER = EnvSigner(did=SERVICE, env_var="K", env={"K": SERVICE_KEYS.private_key})
SERVICE_DOCUMENT = build_did_document(SERVICE, SERVICE_KEYS.public_key)
_counter = [0]


def resolve_did(did: str) -> Optional[Dict[str, Any]]:
    return SERVICE_DOCUMENT if did == SERVICE else None


def iso(seconds_from_now: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds_from_now)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def hop(
    issuer: EnvSigner = USER,
    invoker: str = AGENT,
    target: str = SERVICE,
    valid_for: float = 3600,
    parent: Optional[str] = None,
    allowed: Optional[List[str]] = None,
    origin: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    _counter[0] += 1
    hop_id = f"urn:zcap:{_counter[0]}"
    # As Helix signs a grant: on behalf of the user who issued it.
    said = origin if origin is not None else {"onBehalfOf": issuer.did, "issuerType": "user"}
    return sign_attestation_document(
        {
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/zcap/v1", "https://kya-os.org/ns/delegation/v1"],
            "id": hop_id,
            "type": ["VerifiableCredential", "DelegationCredential"],
            "issuer": issuer.did,
            "validUntil": iso(valid_for),
            "credentialSubject": {"id": hop_id, "invoker": invoker, "parentCapability": parent or target, "invocationTarget": target, "allowedAction": allowed or ["orders:read"], **said},
            "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": f"{HELIX}/v1/status-list/x"},
        },
        issuer,
        iso(0),
    )


class Response:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeHelix:
    """``requests``-shaped: routes keyed by ``"<METHOD> <url>"``."""

    def __init__(self, routes: Dict[str, Callable[[Optional[Dict[str, Any]]], Response]]) -> None:
        self.routes = routes
        self.calls: List[Dict[str, Any]] = []

    def _answer(self, method: str, url: str, body: Optional[Dict[str, Any]]) -> Response:
        self.calls.append({"method": method, "url": url, "request": (body or {}).get("request")})
        route = self.routes.get(f"{method} {url}")
        return route(body) if route else Response(404, {"error": {"code": "NOT_FOUND", "message": url}})

    def get(self, url: str, timeout: float = 0) -> Response:
        return self._answer("GET", url, None)

    def post(self, url: str, json: Optional[Dict[str, Any]] = None, timeout: float = 0) -> Response:
        return self._answer("POST", url, json)


def claims_of(jws: str) -> Dict[str, Any]:
    part = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def test_kyaos_exposes_consent() -> None:
    assert kyaos.consent.create_consent_request is create_consent_request
    assert kyaos.consent.call_with_consent is call_with_consent and kyaos.consent.ConsentGrants is ConsentGrants
    assert kyaos.consent.find_consent_grants is find_consent_grants
    # Renewal is gone: a grant is valid as long as the user chose and is never renewed.
    for gone in ("renew_consent_hop", "renew_before", "ConsentHopKeeper", "CONSENT_RENEWAL_TYP", "DEFAULT_RENEW_MARGIN_SECONDS"):
        assert not hasattr(kyaos.consent, gone)
    reasons = {value for name, value in vars(kyaos.consent.ConsentReasons).items() if not name.startswith("_")}
    assert "consent_lookup_refused" in reasons
    assert reasons.isdisjoint({"step_up_required", "consent_window_ended", "consent_withdrawn", "consent_renewal_refused"})
    assert kyaos.ConsentFlowError is ConsentFlowError


def test_unsigned_root_grant() -> None:
    grant = unsigned_root_grant(AGENT, SERVICE, ["a", "b"], datetime(2027, 1, 1, tzinfo=timezone.utc), caveats=[{"type": "Expiry"}])
    assert grant == {
        "validUntil": "2027-01-01T00:00:00.000Z",
        "credentialSubject": {"invoker": AGENT, "invocationTarget": SERVICE, "parentCapability": SERVICE, "allowedAction": ["a", "b"], "caveats": [{"type": "Expiry"}]},
    }
    assert unsigned_root_grant(AGENT, SERVICE, ["a"], "2027-01-01T00:00:00Z")["validUntil"] == "2027-01-01T00:00:00Z"


def test_create_consent_request_signs_as_the_service() -> None:
    page = f"{HELIX}/consent/abc"
    helix = FakeHelix({f"POST {HELIX}/v1/consent/requests": lambda body: Response(201, {"id": "abc", "authorizationUrl": page, "resultUrl": "", "expiresAt": 1, "status": "pending"})})
    grant = unsigned_root_grant(AGENT, SERVICE, ["orders:read"], iso(86400))
    created = create_consent_request(f"{HELIX}/", SERVICE_SIGNER, "u1", grant, display={"serviceName": "Shop"}, return_url="https://shop.example/back", http=helix)
    assert created["authorizationUrl"] == page
    jws = helix.calls[0]["request"]
    assert read_jws_header(jws)["typ"] == CONSENT_REQUEST_TYP
    claims = claims_of(jws)
    assert claims["iss"] == SERVICE and claims["aud"] == f"{HELIX}/v1/consent/requests" and claims["serviceUserId"] == "u1"
    assert claims["grant"] == grant and claims["display"] == {"serviceName": "Shop"} and claims["returnUrl"] == "https://shop.example/back"
    assert claims["jti"].startswith("urn:uuid:")
    assert "privateKey" not in jws
    create_consent_request(HELIX, SERVICE_SIGNER, "u1", grant, http=helix, now=time.time())
    assert "display" not in claims_of(helix.calls[1]["request"])


def test_create_consent_request_refusals() -> None:
    grant = unsigned_root_grant(AGENT, SERVICE, ["x"], iso(10))
    refused = FakeHelix({f"POST {HELIX}/v1/consent/requests": lambda body: Response(403, {"error": {"code": "CONSENT_SERVICE_UNKNOWN", "message": "unknown"}})})
    with pytest.raises(ConsentFlowError) as error:
        create_consent_request(HELIX, SERVICE_SIGNER, "u", grant, http=refused)
    assert error.value.reason == "consent_request_refused" and error.value.http_status == 403 and "CONSENT_SERVICE_UNKNOWN" in str(error.value)
    assert error.value.helix_code == "CONSENT_SERVICE_UNKNOWN" and error.value.details == {"reason": "consent_request_refused", "helixCode": "CONSENT_SERVICE_UNKNOWN"}
    odd = FakeHelix({f"POST {HELIX}/v1/consent/requests": lambda body: Response(201, {})})
    with pytest.raises(ConsentFlowError) as error:
        create_consent_request(HELIX, SERVICE_SIGNER, "u", grant, http=odd)
    assert error.value.http_status == 502
    broken = FakeHelix({f"POST {HELIX}/v1/consent/requests": lambda body: Response(500, ValueError("not json"))})
    with pytest.raises(ConsentFlowError, match="500") as error:
        create_consent_request(HELIX, SERVICE_SIGNER, "u", grant, http=broken)
    assert error.value.helix_code is None

    class Down:
        def post(self, url: str, json: Any = None, timeout: float = 0) -> Response:
            raise ConnectionError("connection refused")

    # No answer at all: an outage (503, consent_unreachable), whatever the transport raised.
    with pytest.raises(ConsentFlowError) as error:
        create_consent_request(HELIX, SERVICE_SIGNER, "u", grant, http=Down())
    assert error.value.reason == "consent_unreachable" and error.value.http_status == 503
    assert str(error.value) == "Helix could not be reached: connection refused"


def test_withdraw_consent_signs_as_the_service() -> None:
    helix = FakeHelix({f"POST {HELIX}/v1/consent/withdrawals": lambda body: Response(200, {"consentId": "c1", "userDid": USER.did, "revoked": ["urn:zcap:1"]})})
    assert withdraw_consent(HELIX, SERVICE_SIGNER, "c1", http=helix)["revoked"] == ["urn:zcap:1"]
    assert read_jws_header(helix.calls[0]["request"])["typ"] == CONSENT_WITHDRAWAL_TYP
    assert claims_of(helix.calls[0]["request"])["consentId"] == "c1"
    with pytest.raises(ConsentFlowError) as error:
        withdraw_consent(HELIX, SERVICE_SIGNER, "c1", http=FakeHelix({}), now=time.time())
    assert error.value.reason == "consent_withdrawal_refused"
    assert error.value.fix_url is None and "fixUrl" not in (error.value.details or {})
    # A refusal with an obvious fix in the console carries the link through.
    unverified = FakeHelix({f"POST {HELIX}/v1/consent/withdrawals": lambda body: Response(403, {"error": {"code": "EMAIL_NOT_VERIFIED", "message": "Verify your email", "fixUrl": "https://app.helixid.dev/account/verify-email"}})})
    with pytest.raises(ConsentFlowError) as fixable:
        withdraw_consent(HELIX, SERVICE_SIGNER, "c1", http=unverified)
    assert (fixable.value.helix_code, fixable.value.fix_url) == ("EMAIL_NOT_VERIFIED", "https://app.helixid.dev/account/verify-email")
    assert fixable.value.details == {"reason": "consent_withdrawal_refused", "helixCode": "EMAIL_NOT_VERIFIED", "fixUrl": "https://app.helixid.dev/account/verify-email"}


def test_consent_result_url() -> None:
    assert consent_result_url(f"{HELIX}/consent/abc") == f"{HELIX}/v1/consent/requests/abc"
    assert consent_result_url("http://127.0.0.1:3000/base/consent/x_y") == "http://127.0.0.1:3000/base/v1/consent/requests/x_y"
    assert helix_url_of(f"{HELIX}/consent/abc") == HELIX
    for bad in ["not a url", f"{HELIX}/elsewhere/abc", "ftp://helix.example/consent/abc", "http://[::1/consent/x"]:
        with pytest.raises(ConsentFlowError):
            consent_result_url(bad)


def test_verify_consent_hop_from_the_did_key_alone() -> None:
    good = hop()
    assert verify_consent_hop(good, AGENT, SERVICE)["issuer"] == USER.did
    assert did_key_document(USER.did) is not None
    tampered = {**good, "credentialSubject": {**good["credentialSubject"], "allowedAction": ["orders:write"]}}
    cases = [
        ({"not": "a hop"}, "DelegationCredential"),
        (hop(issuer=SERVICE_SIGNER), "user did:key"),
        (hop(invoker="did:web:someone:else"), "delegates to"),
        (hop(target="did:web:other:service"), "targets"),
        (hop(parent="urn:zcap:parent"), "valid root"),
        (tampered, "signature"),
        # Where a grant says who it acts for, that is the user who signed it.
        (hop(origin={"onBehalfOf": "did:key:z6MkSomeoneElse", "issuerType": "user"}), "does not say who it acts for.*is not the first link's issuer"),
        (hop(origin={"issuerType": "user"}), "does not say who it acts for"),
        (hop(origin={"onBehalfOf": USER.did, "issuerType": "agent"}), "issued by a user, not by agent"),
        (hop(valid_for=-5), "valid root|expired"),
    ]
    for value, message in cases:
        with pytest.raises(ConsentFlowError, match=message) as refused:
            verify_consent_hop(value, AGENT, SERVICE)
        assert refused.value.reason == "consent_hop_invalid"
    # A grant from a Helix that does not name the two fields yet is still read.
    assert verify_consent_hop(hop(origin={}), AGENT, SERVICE)
    soon = hop(valid_for=2)
    assert verify_consent_hop(soon, AGENT, SERVICE, now=time.time() + 1)
    with pytest.raises(ConsentFlowError, match="expired|valid root"):
        verify_consent_hop(soon, AGENT, SERVICE, now=time.time() + 400)


def test_await_consent_hop() -> None:
    signed = hop()
    polls = [0]

    def answer(body: Any) -> Response:
        polls[0] += 1
        if polls[0] < 3:
            return Response(200, {"id": "abc", "status": "pending", "expiresAt": 1})
        return Response(200, {"id": "abc", "status": "approved", "expiresAt": 1, "consentId": "c1", "hop": signed})

    sleeps: List[float] = []
    approved = await_consent_hop(f"{HELIX}/consent/abc", AGENT, SERVICE, http=FakeHelix({f"GET {HELIX}/v1/consent/requests/abc": answer}), sleep=sleeps.append, interval_seconds=0.01)
    assert approved == {"consentId": "c1", "hop": signed, "helixUrl": HELIX}
    assert len(sleeps) == 2


def test_await_consent_hop_gives_up() -> None:
    for status in ("denied", "expired"):
        helix = FakeHelix({f"GET {HELIX}/v1/consent/requests/abc": lambda body, s=status: Response(200, {"id": "abc", "status": s, "expiresAt": 1})})
        with pytest.raises(ConsentFlowError) as error:
            await_consent_hop(f"{HELIX}/consent/abc", AGENT, SERVICE, http=helix)
        assert error.value.reason == "consent_not_approved"
    with pytest.raises(ConsentFlowError) as error:
        fetch_consent_result(f"{HELIX}/consent/none", FakeHelix({}))
    assert error.value.http_status == 404
    pending = FakeHelix({f"GET {HELIX}/v1/consent/requests/abc": lambda body: Response(200, {"id": "abc", "status": "pending", "expiresAt": 1})})
    with pytest.raises(ConsentFlowError) as error:
        await_consent_hop(f"{HELIX}/consent/abc", AGENT, SERVICE, http=pending, timeout_seconds=0)
    assert error.value.reason == "consent_timeout"


def test_find_consent_grants_reads_back_the_live_grants_in_a_request_the_agent_signs() -> None:
    mine, older = hop(), hop()
    foreign = hop(invoker="did:web:someone:else")
    helix = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(200, {"grants": [mine, foreign, {"not": "a grant"}, older]})})
    # Named by the consent page a service just answered with: Helix knows the user and what is asked from it.
    by_request = find_consent_grants(AGENT, SERVICE, AGENT_SIGNER, authorization_url=f"{HELIX}/consent/req%2F1", http=helix)
    assert [grant["id"] for grant in by_request] == [mine["id"], older["id"]]
    assert read_jws_header(helix.calls[0]["request"])["typ"] == CONSENT_LOOKUP_TYP
    claims = claims_of(helix.calls[0]["request"])
    assert claims["iss"] == AGENT and claims["aud"] == f"{HELIX}/v1/consent/grants" and claims["requestId"] == "req/1"
    assert "serviceUserId" not in claims and "serviceDid" not in claims
    # Or by the service and its own id for the user.
    find_consent_grants(AGENT, SERVICE, AGENT_SIGNER, helix_url=f"{HELIX}/", service_user_id="u1", http=helix, now=time.time())
    claims = claims_of(helix.calls[1]["request"])
    assert claims["iss"] == AGENT and claims["serviceDid"] == SERVICE and claims["serviceUserId"] == "u1" and "requestId" not in claims
    assert helix.calls[1]["url"] == f"{HELIX}/v1/consent/grants"
    odd = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(200, {"grants": "none"})})
    assert find_consent_grants(AGENT, SERVICE, AGENT_SIGNER, helix_url=HELIX, service_user_id="u1", http=odd) == []
    refused = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(403, {"error": {"code": "CONSENT_REQUEST_INVALID"}})})
    with pytest.raises(ConsentFlowError) as error:
        find_consent_grants(AGENT, SERVICE, AGENT_SIGNER, helix_url=HELIX, service_user_id="u1", http=refused)
    assert error.value.reason == "consent_lookup_refused" and error.value.helix_code == "CONSENT_REQUEST_INVALID"
    partials: List[Dict[str, Any]] = [{}, {"helix_url": HELIX}, {"service_user_id": "u1"}]
    for partial in partials:
        with pytest.raises(ConsentFlowError) as error:
            find_consent_grants(AGENT, SERVICE, AGENT_SIGNER, http=helix, **partial)
        assert error.value.reason == "consent_lookup_refused"
    assert len(helix.calls) == 2
    # The lookup is signed by the agent's own key, which Helix checks against its DID document.
    agent_key = did_key_signer()
    own = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(200, {"grants": [hop(invoker=agent_key.did)]})})
    assert len(find_consent_grants(agent_key.did, SERVICE, agent_key, helix_url=HELIX, service_user_id="u1", http=own)) == 1
    assert verify_jws_by_kid(own.calls[0]["request"], did_key_document, expected_did=agent_key.did)


# ── list_consent_grants: what an agent was given, or what a service's user gave at it ──


def test_list_consent_grants_signs_as_the_reader_and_keeps_only_grants_naming_it_as_agent_or_service() -> None:
    mine = hop()
    other_agent = hop(invoker="did:web:someone:else")
    # Also one that names the agent and the service but fails the check (it has ended): left out as well.
    grants = [mine, other_agent, {"not": "a grant"}, None, {"credentialSubject": {"invoker": AGENT}}, hop(valid_for=-5)]
    helix = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(200, {"grants": grants})})
    # An agent: everything given to it, or at one service, or one user there.
    assert [grant["id"] for grant in list_consent_grants(f"{HELIX}/", AGENT_SIGNER, http=helix)] == [mine["id"]]
    claims = claims_of(helix.calls[0]["request"])
    assert claims["iss"] == AGENT and claims["aud"] == f"{HELIX}/v1/consent/grants" and "serviceDid" not in claims
    list_consent_grants(HELIX, AGENT_SIGNER, service_did=SERVICE, service_user_id="u1", http=helix, now=time.time())
    claims = claims_of(helix.calls[1]["request"])
    assert claims["serviceDid"] == SERVICE and claims["serviceUserId"] == "u1"
    assert read_jws_header(helix.calls[1]["request"])["typ"] == CONSENT_LOOKUP_TYP
    # A service: what its user gave at it, to any agent here (both grants name it as their service).
    by_service = list_consent_grants(HELIX, SERVICE_SIGNER, service_user_id="u1", agent_did=AGENT, http=helix)
    assert [grant["id"] for grant in by_service] == [mine["id"], other_agent["id"]]
    claims = claims_of(helix.calls[2]["request"])
    assert claims["iss"] == SERVICE and claims["serviceUserId"] == "u1" and claims["agentDid"] == AGENT
    empty = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(200, {})})
    assert list_consent_grants(HELIX, AGENT_SIGNER, http=empty) == []
    refused = FakeHelix({f"POST {HELIX}/v1/consent/grants": lambda body: Response(400, {"error": {"code": "CONSENT_REQUEST_INVALID"}})})
    with pytest.raises(ConsentFlowError) as error:
        list_consent_grants(HELIX, SERVICE_SIGNER, http=refused)
    assert error.value.reason == "consent_lookup_refused" and error.value.helix_code == "CONSENT_REQUEST_INVALID"
    assert kyaos.consent.list_consent_grants is list_consent_grants


def test_the_agent_withdraws_a_grant_on_the_users_word_in_a_request_it_signs() -> None:
    helix = FakeHelix({f"POST {HELIX}/v1/consent/withdrawals": lambda body: Response(200, {"consentId": "urn:zcap:1", "userDid": USER.did, "revoked": ["urn:zcap:1"]})})
    assert withdraw_consent(HELIX, AGENT_SIGNER, "urn:zcap:1", http=helix) == {"consentId": "urn:zcap:1", "userDid": USER.did, "revoked": ["urn:zcap:1"]}
    claims = claims_of(helix.calls[0]["request"])
    assert claims["iss"] == AGENT and claims["consentId"] == "urn:zcap:1"


# ── ConsentGrants: the grants an agent holds, in memory, per user and service ──


def test_consent_grants_keeps_a_grant_per_user_and_service_until_it_ends_and_the_unanswered_link() -> None:
    now = [time.time()]
    grants = ConsentGrants(clock=lambda: now[0])
    grant = hop(valid_for=60)
    ada = ConsentGrantKey(SERVICE, "ada")
    assert grants.get(ada) is None
    prompt = ConsentPrompt(authorization_url=f"{HELIX}/consent/abc", scopes=["orders:read"], expires_at=int(now[0]) + 30, message="allow?")
    grants.set_pending(ada, prompt)
    assert grants.pending(ada) == prompt
    assert grants.pending(ConsentGrantKey(SERVICE)) is None
    grants.put(ada, grant)
    assert grants.get(ada)["id"] == grant["id"]
    # Keeping the grant closes the request it answered.
    assert grants.pending(ada) is None
    assert grants.get(ConsentGrantKey(SERVICE, "bob")) is None
    assert grants.get(ConsentGrantKey(SERVICE)) is None
    assert grants.get(ConsentGrantKey("did:web:other:service", "ada")) is None
    grants.drop(ada)
    assert grants.get(ada) is None
    grants.put(ada, grant)
    grants.set_pending(ada, prompt)
    grants.set_pending(ada, None)
    assert grants.pending(ada) is None
    grants.set_pending(ada, prompt)
    now[0] += 31
    assert grants.pending(ada) is None
    now[0] += 30
    assert grants.get(ada) is None
    assert ConsentGrants().get(ada) is None
    # A grant whose end cannot be read is kept: the service decides.
    for unread in ({**grant, "validUntil": "soon"}, {key: value for key, value in grant.items() if key != "validUntil"}):
        grants.put(ada, unread)
        assert grants.get(ada) is unread


# ── call_with_consent: the whole loop in one call ─────────────────────────────

CALL = {"name": "place_order", "arguments": {"item": "tea"}}
PAGE = f"{HELIX}/consent/req-1"
ORDERED = {"content": [{"type": "text", "text": "ordered"}], "structuredContent": {"ordered": "tea"}}
ASKS = "place_order needs the user to allow orders:read"


def chain_of(request: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    return (request["params"].get("_meta") or {}).get(DELEGATION_CHAIN_META_KEY)


def chain_ids(sent: List[Dict[str, Any]]) -> List[Optional[List[str]]]:
    return [None if chain_of(request) is None else [link["id"] for link in chain_of(request) or []] for request in sent]


_NO_CONSENT: Any = object()


def challenge(request: Dict[str, Any], by: EnvSigner = SERVICE_SIGNER, authorization_url: str = PAGE, helix_consent: Any = _NO_CONSENT) -> Dict[str, Any]:
    """The service's signed needs_authorization answer to ``request``, as the gate sends it."""
    body: Dict[str, Any] = {
        "error": NEEDS_AUTHORIZATION,
        "message": ASKS,
        "authorizationUrl": authorization_url,
        "resumeToken": "resume-token-0000000000000000000000000000",
        "expiresAt": int(time.time()) + 600,
        "scopes": ["orders:read"],
        **({} if helix_consent is _NO_CONSENT else {"helixConsent": helix_consent}),
    }
    result = {"isError": True, "content": [{"type": "text", "text": json.dumps(body, separators=(",", ":"))}], "structuredContent": body}
    meta = {
        "did": SERVICE,
        "kid": f"{SERVICE}#key-1",
        "ts": int(time.time()),
        "nonce": "b6VZmm9hXn-otOETBkvlvQ",
        "audience": SERVICE,
        "sessionId": "none",
        "requestHash": rp.hash_request(request),
        "responseHash": rp.hash_response(result, rp.RESPONSE_PROOF_ENVELOPE_PROFILE),
        "outcome": "needs_authorization",
        "clientDid": AGENT,
        "prf": rp.RESPONSE_PROOF_ENVELOPE_PROFILE,
    }
    return {**result, "_meta": {rp.RESPONSE_PROOF_META_KEY: {"jws": sign_jws(rp.proof_payload(meta), by), "meta": meta}}}


class Refused(Exception):
    """What a ``send`` raises: a message, and the status under whichever name the transport gives it."""

    def __init__(self, message: str, **status: int) -> None:
        super().__init__(message)
        for name, value in status.items():
            setattr(self, name, value)


class Shop:
    """A service that runs the tool for a call carrying one of ``accepted``, and asks for consent otherwise."""

    def __init__(self, accepted: List[str], **overrides: Any) -> None:
        self.accepted = set(accepted)
        self.overrides = overrides
        self.sent: List[Dict[str, Any]] = []

    def send(self, request: Dict[str, Any]) -> Any:
        self.sent.append(request)
        chain = chain_of(request)
        if chain is not None and not all(link["id"] in self.accepted for link in chain):
            raise Refused("PROOF_INVALID: status_revoked", status=401)
        if chain is None:
            return challenge(request, **self.overrides)
        return ORDERED


class Failing:
    """A ``send`` that always raises ``error``, counting the calls."""

    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    def __call__(self, request: Dict[str, Any]) -> Any:
        self.calls += 1
        raise self.error


BASE: Dict[str, Any] = {"signer": AGENT_SIGNER, "service_did": SERVICE, "resolve_did": resolve_did, "interval_seconds": 0.001, "sleep": lambda seconds: None}
GRANTS_ROUTE = f"POST {HELIX}/v1/consent/grants"
RESULT_ROUTE = f"GET {HELIX}/v1/consent/requests/req-1"


def result_of(status: str, grant: Optional[Dict[str, Any]] = None) -> Response:
    extra = {} if grant is None else {"consentId": grant["id"], "hop": grant}
    return Response(200, {"id": "req-1", "status": status, "expiresAt": 1, **extra})


def test_call_with_consent_asks_once_waits_sends_again_with_the_grant_and_carries_it_from_then_on() -> None:
    grant = hop()
    shop = Shop([grant["id"]])
    answered = [False]
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": []}), RESULT_ROUTE: lambda body: result_of("approved", grant) if answered[0] else result_of("pending")})
    grants = ConsentGrants()
    prompts: List[ConsentPrompt] = []

    def ask(prompt: ConsentPrompt) -> None:
        prompts.append(prompt)
        answered[0] = True

    first = call_with_consent(CALL, **BASE, send=shop.send, http=helix, grants=grants, user="ada", on_authorization_required=ask)
    assert first == CalledWithConsent(response=ORDERED, grant=grant) and first.status == "ok"
    assert prompts == [ConsentPrompt(authorization_url=PAGE, scopes=["orders:read"], expires_at=prompts[0].expires_at, message=ASKS)]
    assert isinstance(prompts[0].expires_at, int) and prompts[0].expires_at > time.time()
    # Sent twice: without a chain (the challenge), then with the grant. Each time with a fresh proof to the service.
    assert chain_ids(shop.sent) == [None, [grant["id"]]]
    assert all(request["method"] == "tools/call" and request["params"]["name"] == "place_order" and request["params"]["arguments"] == {"item": "tea"} for request in shop.sent)
    proofs = [request["params"]["_meta"][rp.REQUEST_PROOF_META_KEY] for request in shop.sent]
    assert proofs[0] != proofs[1]
    assert grants.get(ConsentGrantKey(SERVICE, "ada"))["id"] == grant["id"]
    # The next call carries the grant at once: one request to the service, none to Helix, no question.
    asked = len(helix.calls)

    def asked_again(prompt: ConsentPrompt) -> None:
        raise AssertionError("asked again")

    second = call_with_consent(CALL, **BASE, send=shop.send, http=helix, grants=grants, user="ada", on_authorization_required=asked_again)
    assert second.status == "ok" and second.grant["id"] == grant["id"]
    assert len(shop.sent) == 3 and len(helix.calls) == asked
    # Another user of the same agent has no grant: the service asks for that user.
    answered[0] = False
    other = call_with_consent(CALL, **BASE, send=shop.send, http=helix, grants=grants, user="bob", wait_for_user=False)
    assert other.status == "authorization_required"


def test_call_with_consent_after_a_restart_reads_the_grant_back_from_helix_and_does_not_ask() -> None:
    grant = hop()
    shop = Shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant]})})

    def asked(prompt: ConsentPrompt) -> None:
        raise AssertionError("asked")

    result = call_with_consent(CALL, for_user="ada", **BASE, send=shop.send, http=helix, grants=ConsentGrants(), on_authorization_required=asked)
    assert result.status == "ok" and result.grant["id"] == grant["id"]
    claims = claims_of(helix.calls[0]["request"])
    assert claims["iss"] == AGENT and claims["requestId"] == "req-1"
    assert len(helix.calls) == 1


def test_call_with_consent_without_waiting_hands_back_the_link_then_picks_the_grant_up_later() -> None:
    grant = hop()
    shop = Shop([grant["id"]])
    state = ["pending"]
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(503, {}), RESULT_ROUTE: lambda body: result_of(state[0], grant if state[0] == "approved" else None)})
    grants = ConsentGrants()
    options = {**BASE, "for_user": "ada", "send": shop.send, "http": helix, "grants": grants, "wait_for_user": False}
    first = call_with_consent(CALL, **options)
    assert isinstance(first, AuthorizationRequired)
    assert first == AuthorizationRequired(authorization_url=PAGE, scopes=["orders:read"], expires_at=first.expires_at, message=ASKS)
    assert first.status == "authorization_required" and isinstance(first.expires_at, int)
    # Still deciding: the same link, and the service is not asked for another.
    assert call_with_consent(CALL, **options) == first
    assert len(shop.sent) == 1
    state[0] = "approved"
    later = call_with_consent(CALL, **options)
    assert later.status == "ok" and later.grant["id"] == grant["id"]
    assert chain_ids(shop.sent) == [None, [grant["id"]]]
    assert grants.pending(ConsentGrantKey(SERVICE, "ada")) is None


def test_call_with_consent_asks_again_when_the_user_declined_the_earlier_link_or_helix_no_longer_knows_it() -> None:
    shop = Shop([])
    answer = [result_of("denied")]
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {}), RESULT_ROUTE: lambda body: answer[0]})
    grants = ConsentGrants()
    options = {**BASE, "for_user": "ada", "send": shop.send, "http": helix, "grants": grants, "wait_for_user": False}
    call_with_consent(CALL, **options)
    assert call_with_consent(CALL, **options).status == "authorization_required"
    assert len(shop.sent) == 2
    answer[0] = Response(404, {"error": {"code": "CONSENT_REQUEST_NOT_FOUND"}})
    call_with_consent(CALL, **options)
    assert len(shop.sent) == 3


def test_call_with_consent_raises_when_declined_or_too_slow_and_shows_nothing_it_cannot_verify() -> None:
    shop = Shop([])
    denied = FakeHelix({RESULT_ROUTE: lambda body: result_of("denied")})
    grants = ConsentGrants()
    with pytest.raises(ConsentFlowError) as error:
        call_with_consent(CALL, for_user="ada", **BASE, send=shop.send, http=denied, grants=grants)
    assert error.value.reason == "consent_not_approved"
    assert grants.pending(ConsentGrantKey(SERVICE, "ada")) is None
    slow = FakeHelix({RESULT_ROUTE: lambda body: result_of("pending")})
    with pytest.raises(ConsentFlowError) as error:
        call_with_consent(CALL, for_user="ada", **BASE, send=shop.send, http=slow, grants=grants, timeout_seconds=0)
    assert error.value.reason == "consent_timeout"
    # The user may still answer that link: a later call looks at it first.
    assert grants.pending(ConsentGrantKey(SERVICE, "ada")).authorization_url == PAGE

    def closed(body: Any) -> Response:
        raise RuntimeError("socket closed")

    fresh = ConsentGrants()
    with pytest.raises(RuntimeError, match="socket closed"):
        call_with_consent(CALL, for_user="ada", **BASE, send=shop.send, http=FakeHelix({RESULT_ROUTE: closed}), grants=fresh)
    assert fresh.pending(ConsentGrantKey(SERVICE, "ada")) is None
    # Signed by another key than the service's: the link is never shown.
    forged = Shop([], by=EnvSigner(did=SERVICE, env_var="K", env={"K": generate_key_pair().private_key}), authorization_url="https://evil.example/consent/x")
    shown: List[ConsentPrompt] = []
    unasked = FakeHelix({})
    with pytest.raises(Exception) as refused:
        call_with_consent(CALL, for_user="ada", **BASE, send=forged.send, http=unasked, grants=ConsentGrants(), on_authorization_required=shown.append)
    assert not isinstance(refused.value, ConsentFlowError)
    assert shown == [] and unasked.calls == []


def test_call_with_consent_forgets_a_grant_the_service_refuses_and_leaves_other_failures_to_the_caller() -> None:
    withdrawn, fresh = hop(), hop()
    shop = Shop([fresh["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [fresh]})})
    grants = ConsentGrants()
    here = ConsentGrantKey(SERVICE, "ada")
    grants.put(here, withdrawn)
    result = call_with_consent(CALL, for_user="ada", **BASE, send=shop.send, http=helix, grants=grants)
    assert result.status == "ok" and result.grant["id"] == fresh["id"]
    assert chain_ids(shop.sent) == [[withdrawn["id"]], None, [fresh["id"]]]
    assert grants.get(here)["id"] == fresh["id"]
    # The service is down: the grant stays, and the error is not hidden behind a second attempt.
    for error in (Refused("bad gateway", status=502), Refused("no status at all")):
        down = Failing(error)
        with pytest.raises(Refused, match=str(error)):
            call_with_consent(CALL, for_user="ada", **BASE, send=down, http=helix, grants=grants)
        assert down.calls == 1
        assert grants.get(here)["id"] == fresh["id"]
    # A refusal with no grant in hand is not a consent matter (the agent itself is refused).
    refusing = Failing(Refused("revoked agent", http_status=403))
    with pytest.raises(Refused, match="revoked agent"):
        call_with_consent(CALL, for_user="ada", **BASE, send=refusing, http=helix, grants=ConsentGrants())
    assert refusing.calls == 1
    # The grant is refused and so is the call without it, under each name a transport gives the status.
    for status in ({"http_status": 403}, {"status_code": 401}, {"status": 403}):
        grants.put(here, fresh)
        never = Failing(Refused("refused", **status))
        with pytest.raises(Refused, match="refused"):
            call_with_consent(CALL, for_user="ada", **BASE, send=never, http=helix, grants=grants)
        assert never.calls == 2
        assert grants.get(here) is None
    # The first name that is set decides: status 500 is not a refusal, whatever the others say.
    grants.put(here, fresh)
    mixed = Failing(Refused("server error", status=500, http_status=403))
    with pytest.raises(Refused, match="server error"):
        call_with_consent(CALL, for_user="ada", **BASE, send=mixed, http=helix, grants=grants)
    assert mixed.calls == 1 and grants.get(here)["id"] == fresh["id"]


def test_call_with_consent_gets_a_new_grant_when_the_service_asks_anyway_and_never_sends_one_past_its_end() -> None:
    narrow = hop()
    wider = hop(allowed=["orders:read", "orders:write"])
    sent: List[Dict[str, Any]] = []

    # This service wants more than the grant in hand allows: it asks instead of refusing.
    def send(request: Dict[str, Any]) -> Any:
        sent.append(request)
        chain = chain_of(request)
        return {"structuredContent": {"ok": True}} if chain is not None and chain[0]["id"] == wider["id"] else challenge(request)

    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [wider]})})
    grants = ConsentGrants()
    here = ConsentGrantKey(SERVICE, "ada")
    grants.put(here, narrow)
    result = call_with_consent(CALL, for_user="ada", **BASE, send=send, http=helix, grants=grants)
    assert result.status == "ok" and result.grant["id"] == wider["id"]
    assert chain_ids(sent) == [[narrow["id"]], [wider["id"]]]
    assert grants.get(here)["id"] == wider["id"]
    now = [time.time()]
    ended = ConsentGrants(clock=lambda: now[0])
    ended.put(here, hop(valid_for=1))
    now[0] += 2
    sent.clear()
    call_with_consent(CALL, for_user="ada", **BASE, send=send, http=helix, grants=ended, clock=lambda: now[0])
    assert chain_of(sent[0]) is None


def test_call_with_consent_keeps_one_store_per_signer_when_none_is_given_and_runs_an_open_call_untouched() -> None:
    grant = hop()
    shop = Shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant]})})
    signer = EnvSigner(did=AGENT, env_var="K", env={"K": generate_key_pair().private_key})
    options = {**BASE, "for_user": "ada", "send": shop.send, "http": helix}
    call_with_consent(CALL, **{**options, "signer": signer})
    call_with_consent(CALL, **{**options, "signer": signer})
    assert chain_ids(shop.sent) == [None, [grant["id"]], [grant["id"]]]
    # The store is kept while the Signer lives, and no longer.
    kept = id(signer)
    assert kept in consent_module._default_grants
    del signer
    gc.collect()
    assert kept not in consent_module._default_grants
    # A service that needs no consent answers at once: no grant, no question.
    opened: List[Dict[str, Any]] = []

    def open_service(request: Dict[str, Any]) -> Any:
        opened.append(request)
        return {"structuredContent": {"ok": True}}

    assert call_with_consent(CALL, **BASE, send=open_service, http=helix, grants=ConsentGrants()) == CalledWithConsent(response={"structuredContent": {"ok": True}})
    assert len(opened) == 1 and chain_of(opened[0]) is None


def test_call_with_consent_keeps_a_store_for_a_signer_that_cannot_be_weakly_referenced() -> None:
    class SlotSigner:
        __slots__ = ("did", "kid", "_inner")

        def __init__(self, inner: EnvSigner) -> None:
            self.did, self.kid, self._inner = inner.did, inner.kid, inner

        def sign(self, data: bytes) -> bytes:
            return self._inner.sign(data)

    grant = hop()
    shop = Shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant]})})
    signer = SlotSigner(EnvSigner(did=AGENT, env_var="K", env={"K": generate_key_pair().private_key}))
    try:
        for _ in range(2):
            assert call_with_consent(CALL, **{**BASE, "for_user": "ada", "signer": signer, "send": shop.send, "http": helix}).status == "ok"
        assert chain_ids(shop.sent) == [None, [grant["id"]], [grant["id"]]]
    finally:
        consent_module._default_grants.pop(id(signer), None)


def test_default_http_is_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    seen: Dict[str, Any] = {}

    def fake_get(url: str, timeout: float = 0) -> Response:
        seen["url"] = url
        return Response(200, {"id": "abc", "status": "pending", "expiresAt": 1})

    monkeypatch.setattr(requests, "get", fake_get)
    assert fetch_consent_result(f"{HELIX}/consent/abc")["status"] == "pending"
    assert seen["url"] == f"{HELIX}/v1/consent/requests/abc"


# ── consent that starts at the service: the agent side ────────────────────────

START = "https://shop.example/consent?start=start-0123456789abcdef"
REF = "start-0123456789abcdef"
CONSENT = {"helixUrl": HELIX, "ref": REF}
CHALLENGES_ROUTE = f"POST {HELIX}/v1/consent/challenges"
# The service's DID document names its Helix, as Helix writes it on every service's document.
NAMED_DOCUMENT = {**SERVICE_DOCUMENT, "service": [{"id": "#helix", "type": consent_module.HELIX_ID_SERVICE_TYPE, "serviceEndpoint": f"{HELIX}/"}]}


def resolve_named(did: str) -> Optional[Dict[str, Any]]:
    return NAMED_DOCUMENT if did == SERVICE else None


def at_shop(accepted: List[str], helix_consent: Any = CONSENT) -> Shop:
    """A service whose challenge points at its own login and names its Helix."""
    return Shop(accepted, authorization_url=START, helix_consent=helix_consent)


def challenge_result(status: str, grant: Optional[Dict[str, Any]] = None) -> Response:
    if status == "none":
        return Response(404, {})
    return result_of(status, grant)


NAMED: Dict[str, Any] = {**BASE, "resolve_did": resolve_named}


def test_checks_the_challenges_helix_against_the_services_did_document_never_the_agents_own() -> None:
    assert verify_service_helix(SERVICE, HELIX, resolve_named) is None
    # A did:web hosted on that Helix: its host is the Helix's (with its port; a default port is left out).
    assert verify_service_helix("did:web:127.0.0.1%3A3580:services:s1", "http://127.0.0.1:3580/", lambda did: None) is None
    assert verify_service_helix(SERVICE, "https://shop.example", lambda did: None) is None
    assert verify_service_helix(SERVICE, "https://SHOP.example:443", lambda did: None) is None
    assert verify_service_helix("did:web:%5B%3A%3A1%5D%3A8080", "http://[::1]:8080", lambda did: None) is None

    # A resolver object with resolve(did), as the SDK's DID resolvers are.
    class Resolver:
        def resolve(self, did: str) -> Dict[str, Any]:
            return {"didDocument": resolve_named(did)}

    assert verify_service_helix(SERVICE, HELIX, Resolver()) is None

    def down(did: str) -> Any:
        raise RuntimeError("down")

    for url, resolver in (
        ("https://evil.example", resolve_named),
        (HELIX, resolve_did),
        ("not a url", resolve_named),
        ("https://helix.example:99999", resolve_named),
        (HELIX, down),
    ):
        with pytest.raises(ConsentFlowError) as error:
            verify_service_helix(SERVICE, url, resolver)
        assert error.value.reason == "helix_url_mismatch"
    with pytest.raises(ConsentFlowError) as error:
        verify_service_helix("did:key:z6Mk", HELIX, lambda did: {"service": [{"type": "HelixIdService", "serviceEndpoint": 42}]})
    assert error.value.reason == "helix_url_mismatch" and error.value.http_status == 403


def test_asks_helix_about_the_request_made_for_its_challenge_not_yet_pending_approved_or_a_refusal() -> None:
    grant = hop()
    answer = [Response(404, {})]
    helix = FakeHelix({CHALLENGES_ROUTE: lambda body: answer[0]})
    consent = {"helixUrl": f"{HELIX}/", "ref": REF}
    assert find_challenge_consent(AGENT_SIGNER, SERVICE, consent, for_user="ada", http=helix) is None
    claims = claims_of(helix.calls[0]["request"])
    assert {k: claims[k] for k in ("iss", "aud", "serviceDid", "challengeRef")} == {"iss": AGENT, "aud": f"{HELIX}/v1/consent/challenges", "serviceDid": SERVICE, "challengeRef": REF}
    assert read_jws_header(helix.calls[0]["request"])["typ"] == CONSENT_LOOKUP_TYP
    answer[0] = result_of("approved", grant)
    found = find_challenge_consent(AGENT_SIGNER, SERVICE, consent, for_user="ada", http=helix)
    assert found is not None and found["status"] == "approved" and found["consentId"] == grant["id"]
    # An answer that is not JSON reads as none yet.
    answer[0] = Response(200, ValueError("not json"))
    assert find_challenge_consent(AGENT_SIGNER, SERVICE, consent, for_user="ada", http=helix) is None
    answer[0] = Response(400, {"error": {"code": "CONSENT_REQUEST_INVALID", "message": "no"}})
    with pytest.raises(ConsentFlowError) as error:
        find_challenge_consent(AGENT_SIGNER, SERVICE, consent, for_user="ada", http=helix)
    assert error.value.reason == "consent_lookup_refused"


def test_waits_for_the_decision_approved_after_login_a_decline_at_once_an_expiry_or_a_timeout() -> None:
    grant = hop()
    answers = [Response(404, {}), result_of("pending"), result_of("approved", grant)]
    helix = FakeHelix({CHALLENGES_ROUTE: lambda body: answers.pop(0) if answers else Response(500, {})})
    options: Dict[str, Any] = {"for_user": "ada", "interval_seconds": 0.001, "sleep": lambda seconds: None}
    approved = await_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, http=helix, **options)
    assert approved["consentId"] == grant["id"] and approved["helixUrl"] == HELIX and approved["hop"]["id"] == grant["id"]
    for status in ("denied", "expired"):
        refused = FakeHelix({CHALLENGES_ROUTE: lambda body, status=status: result_of(status)})  # type: ignore[misc]
        with pytest.raises(ConsentFlowError) as error:
            await_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, http=refused, **options)
        assert error.value.reason == "consent_not_approved"
    never = FakeHelix({CHALLENGES_ROUTE: lambda body: Response(404, {})})
    with pytest.raises(ConsentFlowError) as error:
        await_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, http=never, timeout_seconds=0, **options)
    assert error.value.reason == "consent_timeout"


def test_call_with_consent_runs_the_loop_for_a_challenge_that_starts_at_the_service_and_keeps_the_grant_per_person() -> None:
    grant = hop()
    shop = at_shop([grant["id"]])
    approved = [False]
    helix = FakeHelix({CHALLENGES_ROUTE: lambda body: result_of("approved", grant) if approved[0] else Response(404, {})})
    grants = ConsentGrants()
    prompts: List[ConsentPrompt] = []

    def ask(prompt: ConsentPrompt) -> None:
        prompts.append(prompt)
        approved[0] = True

    first = call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, for_user="ada", on_authorization_required=ask)
    assert first.status == "ok" and first.grant is not None and first.grant["id"] == grant["id"]
    assert [(prompt.authorization_url, prompt.helix_consent) for prompt in prompts] == [(START, CONSENT)]
    # No lookup by the service's id for the user (the agent does not know it): only its own label, and its challenge.
    assert all(call["url"].endswith(("/v1/consent/challenges", "/v1/consent/grants")) for call in helix.calls)
    assert all("serviceUserId" not in claims_of(call["request"]) for call in helix.calls)
    assert grants.get(ConsentGrantKey(SERVICE, "ada"))["id"] == grant["id"]
    # The same person's next call carries it; another person is asked.
    call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, for_user="ada")
    assert chain_ids(shop.sent)[-1] == [grant["id"]]
    approved[0] = False
    other = call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, for_user="grace", wait_for_user=False)
    assert isinstance(other, AuthorizationRequired) and other.helix_consent == CONSENT
    # ``user`` is the earlier name of ``for_user``.
    assert grants.pending(ConsentGrantKey(SERVICE, "grace")) is not None
    assert call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, user="ada").status == "ok"


def test_call_with_consent_without_waiting_returns_the_link_then_picks_the_grant_up_or_forgets_a_declined_link() -> None:
    grant = hop()
    shop = at_shop([grant["id"]])
    answer = [Response(404, {})]
    helix = FakeHelix({CHALLENGES_ROUTE: lambda body: answer[0]})
    grants = ConsentGrants()
    options = {**NAMED, "send": shop.send, "http": helix, "grants": grants, "for_user": "ada", "wait_for_user": False}
    first = call_with_consent(CALL, **options)
    assert isinstance(first, AuthorizationRequired) and first.authorization_url == START
    # Not started at the service yet: the same link, the service is not asked again.
    sent_before = len(shop.sent)
    assert call_with_consent(CALL, **options).status == "authorization_required"
    assert len(shop.sent) == sent_before
    answer[0] = result_of("approved", grant)
    later = call_with_consent(CALL, **options)
    assert later.status == "ok" and later.grant is not None and later.grant["id"] == grant["id"]

    declined = ConsentGrants()
    answer[0] = Response(404, {})
    call_with_consent(CALL, **{**options, "grants": declined})
    answer[0] = result_of("denied")
    assert call_with_consent(CALL, **{**options, "grants": declined}).status == "authorization_required"
    # The declined link was forgotten and the service asked again.
    assert declined.pending(ConsentGrantKey(SERVICE, "ada")) is not None
    assert len([request for request in shop.sent if chain_of(request) is None]) == 3


def test_call_with_consent_files_the_grant_under_the_agents_label_for_the_person_when_it_picks_it_up() -> None:
    grant = hop()
    shop = at_shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": []}), CHALLENGES_ROUTE: lambda body: result_of("approved", grant)})
    call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), for_user="traveller-ada")
    lookups = [claims_of(call["request"]) for call in helix.calls if call["url"].endswith("/v1/consent/challenges")]
    assert {k: lookups[-1][k] for k in ("serviceDid", "challengeRef", "forUser")} == {"serviceDid": SERVICE, "challengeRef": REF, "forUser": "traveller-ada"}


def test_app_user_id_is_the_name_for_the_person_and_for_user_and_user_stay_as_its_earlier_names() -> None:
    grant = hop()
    shop = at_shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": []}), CHALLENGES_ROUTE: lambda body: result_of("approved", grant)})
    grants = ConsentGrants()
    result = call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, app_user_id="traveller-ada")
    assert result.status == "ok"
    # Filed and kept under the app's id for the person; on the wire it is still forUser, which every Helix reads.
    lookups = [claims_of(call["request"]) for call in helix.calls if call["url"].endswith("/v1/consent/challenges")]
    assert lookups[-1]["forUser"] == "traveller-ada"
    assert grants.get(ConsentGrantKey(SERVICE, "traveller-ada")) is not None
    # The same value under two names is one person; two values are refused before anything is sent.
    before = len(helix.calls)
    assert call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, app_user_id="traveller-ada", for_user="traveller-ada", user="traveller-ada").status == "ok"
    for names in ({"app_user_id": "ada", "for_user": "grace"}, {"app_user_id": "ada", "user": "grace"}, {"for_user": "ada", "user": "grace"}):
        with pytest.raises(ConsentFlowError) as conflict:
            call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=grants, **names)  # type: ignore[arg-type]
        assert (conflict.value.reason, conflict.value.http_status, str(conflict.value)) == ("app_user_id_conflict", 400, "app_user_id and for_user (its earlier name) differ: give app_user_id only")
    with pytest.raises(ConsentFlowError, match="app_user_id and for_user"):
        find_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, app_user_id="ada", for_user="grace", http=helix)
    assert len(helix.calls) == before
    # The lookups take it too.
    filed = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant] if claims_of((body or {})["request"])["forUser"] == "ada" else []})})
    assert [found["id"] for found in find_filed_consent_grants(HELIX, AGENT_SIGNER, SERVICE, app_user_id="ada", http=filed)] == [grant["id"]]
    assert [found["id"] for found in find_filed_consent_grants(HELIX, AGENT_SIGNER, SERVICE, for_user="ada", http=filed)] == [grant["id"]]
    assert consent_module.app_user_label() is None


def test_call_with_consent_after_a_restart_uses_the_grant_filed_under_the_same_label_never_another_or_an_unlabelled_one() -> None:
    grant = hop()
    shop = at_shop([grant["id"]])
    filed_for = {"traveller-ada": [grant]}
    helix = FakeHelix({
        GRANTS_ROUTE: lambda body: Response(200, {"grants": filed_for.get(claims_of((body or {})["request"])["forUser"], [])}),
        CHALLENGES_ROUTE: lambda body: Response(404, {}),
    })
    prompts: List[ConsentPrompt] = []
    # A fresh cache: what a restarted agent has.
    result = call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), for_user="traveller-ada", on_authorization_required=prompts.append)
    assert result.status == "ok" and result.grant is not None and result.grant["id"] == grant["id"]
    assert prompts == []
    claims = claims_of(next(call for call in helix.calls if call["url"].endswith("/v1/consent/grants"))["request"])
    assert {k: claims[k] for k in ("iss", "serviceDid", "forUser", "aud")} == {"iss": AGENT, "serviceDid": SERVICE, "forUser": "traveller-ada", "aud": f"{HELIX}/v1/consent/grants"}

    # Another person's label: nothing filed for her, so she is asked.
    other = call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), for_user="traveller-grace", wait_for_user=False)
    assert other.status == "authorization_required"
    # No label at all: refused before Helix is asked anything.
    before = len(helix.calls)
    with pytest.raises(ConsentFlowError) as refused:
        call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), wait_for_user=False)
    assert refused.value.reason == "for_user_required"
    assert len(helix.calls) == before


def test_call_with_consent_asks_the_user_when_the_filed_grant_does_not_cover_the_request_or_helix_cannot_be_asked() -> None:
    narrow = hop(allowed=["orders:refund"])
    shop = at_shop([])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [narrow]}), CHALLENGES_ROUTE: lambda body: Response(404, {})})
    assert call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), for_user="ada", wait_for_user=False).status == "authorization_required"
    refusing = FakeHelix({GRANTS_ROUTE: lambda body: Response(500, {}), CHALLENGES_ROUTE: lambda body: Response(404, {})})
    assert call_with_consent(CALL, **NAMED, send=shop.send, http=refusing, grants=ConsentGrants(), for_user="ada", wait_for_user=False).status == "authorization_required"


def test_find_filed_consent_grants_keeps_only_grants_it_can_carry_and_passes_helixs_refusal_on() -> None:
    grant = hop()
    foreign = hop(target="did:web:other.example:services:x")
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant, foreign, "junk"]})})
    assert [g["id"] for g in find_filed_consent_grants(f"{HELIX}/", AGENT_SIGNER, SERVICE, "ada", http=helix)] == [grant["id"]]
    assert read_jws_header(helix.calls[0]["request"])["typ"] == CONSENT_LOOKUP_TYP
    refused = FakeHelix({GRANTS_ROUTE: lambda body: Response(400, {"error": {"code": "CONSENT_REQUEST_INVALID"}})})
    with pytest.raises(ConsentFlowError) as error:
        find_filed_consent_grants(HELIX, AGENT_SIGNER, SERVICE, "ada", http=refused)
    assert error.value.reason == "consent_lookup_refused"
    empty = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {})})
    assert find_filed_consent_grants(HELIX, AGENT_SIGNER, SERVICE, "ada", http=empty) == []


def test_call_with_consent_refuses_a_challenge_whose_helix_the_services_did_document_does_not_name_before_asking_any_helix() -> None:
    shop = at_shop([], {"helixUrl": "https://evil.example", "ref": REF})
    helix = FakeHelix({})
    with pytest.raises(ConsentFlowError) as error:
        call_with_consent(CALL, for_user="ada", **NAMED, send=shop.send, http=helix, grants=ConsentGrants())
    assert error.value.reason == "helix_url_mismatch"
    assert helix.calls == []


def test_call_with_consent_refuses_a_challenge_whose_helix_consent_is_not_one() -> None:
    from helix_sdk.errors import NeedsAuthorizationError

    for helix_consent in ("x", {"helixUrl": "ftp://h", "ref": REF}, {"helixUrl": "not a url", "ref": REF}, {"helixUrl": HELIX, "ref": "short"}, {"ref": REF}):
        shop = at_shop([], helix_consent)
        with pytest.raises(NeedsAuthorizationError) as error:
            call_with_consent(CALL, for_user="ada", **NAMED, send=shop.send, http=FakeHelix({}), grants=ConsentGrants())
        assert error.value.reason == "challenge_malformed"


def test_call_with_consent_needs_the_label_once_the_service_asks_for_consent_and_user_counts_as_it() -> None:
    grant = hop()
    for label in ({}, {"for_user": ""}, {"user": ""}):
        shop = at_shop([grant["id"]])
        helix = FakeHelix({})
        shown: List[Any] = []
        with pytest.raises(ConsentFlowError) as refused:
            call_with_consent(CALL, **label, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), on_authorization_required=shown.append)
        assert (refused.value.reason, refused.value.http_status, str(refused.value)) == ("for_user_required", 400, consent_module.FOR_USER_REQUIRED_MESSAGE)
        assert helix.calls == [] and shown == [] and len(shop.sent) == 1
    # The earlier name is the label too.
    shop = at_shop([grant["id"]])
    helix = FakeHelix({GRANTS_ROUTE: lambda body: Response(200, {"grants": [grant]})})
    assert call_with_consent(CALL, **NAMED, send=shop.send, http=helix, grants=ConsentGrants(), user="ada").status == "ok"
    # A service that needs no consent: no label needed.
    assert call_with_consent(CALL, **NAMED, send=lambda request: {"content": []}, http=helix, grants=ConsentGrants()).status == "ok"


def test_the_lookups_that_start_or_wait_on_consent_need_the_label_and_send_nothing_without_one() -> None:
    helix = FakeHelix({})
    for refused_call in (
        lambda: find_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, for_user=None, http=helix),  # type: ignore[arg-type]
        lambda: await_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, for_user="", http=helix),
        lambda: find_filed_consent_grants(HELIX, AGENT_SIGNER, SERVICE, "", http=helix),
        # app_user_id, the name for_user is an earlier name of, left out altogether
        lambda: await_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, http=helix),
        lambda: find_challenge_consent(AGENT_SIGNER, SERVICE, CONSENT, app_user_id="", http=helix),
    ):
        with pytest.raises(ConsentFlowError) as refused:
            refused_call()
        assert refused.value.reason == "for_user_required"
    assert helix.calls == []
