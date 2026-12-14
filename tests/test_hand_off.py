# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""A hand-off signed in the SDK (parity with helix-sdk-js's hand-off tests): the entry on the agent's own list, the
link, the agent's own list when it holds its key, and the copy Helix keeps. Against a stand-in for Helix that
records each request."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest

from helix_sdk import kyaos
from helix_sdk.credentials import build_delegation_hop, evaluate_delegation_chain, verify_data_integrity
from helix_sdk.crypto.jws import EnvSigner, read_jws_header, verify_jws_by_kid
from helix_sdk.custody import HelixCustodialSigner
from helix_sdk.document_limits import DEFAULT_MAX_DOCUMENT_BYTES
from helix_sdk.hand_off import LINK_COPY_REQUEST_TYP, STATUS_ENTRY_REQUEST_TYP, HandOffError, card_depth_limit, hand_off
from helix_sdk.keys import generate_key_pair, public_key_to_multibase
from helix_sdk.verifier.resolve import did_key_document

HELIX = "https://helix.example"
SERVICE = "did:web:shop.example:services:aa"
RECEIVER = "did:web:helix.example:agents:bb"
NOW = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def did_key_signer() -> EnvSigner:
    keys = generate_key_pair()
    return EnvSigner(did=f"did:key:{public_key_to_multibase(keys.public_key)}", env_var="K", env={"K": keys.private_key})


AGENT = did_key_signer()
LIST = f"{HELIX}/v1/status-list/list-agent"


class Response:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        if self._body is None:
            raise ValueError("no body")
        return self._body


class FakeHelix:
    """``requests``-shaped, recording each request; routes keyed by ``"<METHOD> <path>"``."""

    def __init__(self, overrides: Optional[Dict[str, Callable[[], Response]]] = None) -> None:
        self.overrides = overrides or {}
        self.seen: List[Dict[str, Any]] = []
        self.index = 0

    def _answer(self, method: str, url: str, body: Any) -> Response:
        self.seen.append({"method": method, "url": url, **({} if body is None else {"body": body})})
        key = f"{method} {url[len(HELIX):]}"
        if key in self.overrides:
            return self.overrides[key]()
        if key == "POST /v1/status-list/entries":
            index = self.index
            self.index += 1
            return Response(201, {"id": f"{LIST}#{index}", "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": str(index), "statusListCredential": LIST})
        if key == "GET /v1/status-list/list-agent/unsigned":
            return Response(200, {
                "@context": ["https://www.w3.org/ns/credentials/v2"], "id": LIST, "type": ["VerifiableCredential", "BitstringStatusListCredential"], "issuer": AGENT.did,
                "credentialSubject": {"id": f"{LIST}#list", "type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": "uH4sI"},
            })
        if key == "PUT /v1/status-list/list-agent":
            return Response(200, {})
        if key == "POST /v1/status-list/links":
            return Response(201, {"id": "x", "stored": True})
        return Response(404, {"error": {"code": "NOT_FOUND"}})

    def get(self, url: str, timeout: float = 0) -> Response:
        return self._answer("GET", url, None)

    def post(self, url: str, json: Any = None, timeout: float = 0) -> Response:
        return self._answer("POST", url, json)

    def put(self, url: str, json: Any = None, timeout: float = 0) -> Response:
        return self._answer("PUT", url, json)


def card_of(did: str, *limits: Optional[int]) -> Dict[str, Any]:
    """A card whose base visas name ``limits`` for ``did``; one capability each."""
    return {
        "id": did,
        "capabilities": [
            {"name": f"scope:{index}", "attestations": [{"vc": {"credentialSubject": {"id": did, "capability": f"scope:{index}", **({} if limit is None else {"maxDelegationDepth": limit})}}}]}
            for index, limit in enumerate(limits)
        ],
    }


def depth_ok(did: str) -> Dict[str, Any]:
    return card_of(did, 3)


def claims(jws: str) -> Dict[str, Any]:
    part = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def routes(helix: FakeHelix) -> List[str]:
    return [f"{call['method']} {call['url'][len(HELIX):]}" for call in helix.seen]


def test_kyaos_exposes_the_hand_off() -> None:
    assert kyaos.hand_off is hand_off and kyaos.HandOffError is HandOffError
    assert kyaos.STATUS_ENTRY_REQUEST_TYP == STATUS_ENTRY_REQUEST_TYP == "helix-status-entry+jwt"
    assert kyaos.LINK_COPY_REQUEST_TYP == LINK_COPY_REQUEST_TYP == "helix-link-copy+jwt"
    for name in ("hand_off", "HandOffError", "STATUS_ENTRY_REQUEST_TYP", "LINK_COPY_REQUEST_TYP"):
        assert name in kyaos.__all__, name


def test_starts_a_hand_off_of_its_own_entry_link_its_own_list_then_the_copy() -> None:
    helix = FakeHelix()
    handed = hand_off(f"{HELIX}/", AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, resolve_card=depth_ok, http=helix, now=NOW)
    link, chain = handed["link"], handed["chain"]
    assert routes(helix) == [
        "POST /v1/status-list/entries",
        "GET /v1/status-list/list-agent/unsigned",
        "PUT /v1/status-list/list-agent",
        "POST /v1/status-list/links",
    ]
    # The entry and the copy are asked for in requests the agent signs, which Helix checks against its DID.
    entry_request = helix.seen[0]["body"]["request"]
    assert read_jws_header(entry_request)["typ"] == STATUS_ENTRY_REQUEST_TYP
    assert {key: claims(entry_request)[key] for key in ("iss", "aud", "iat")} == {"iss": AGENT.did, "aud": f"{HELIX}/v1/status-list/entries", "iat": int(NOW)}
    assert verify_jws_by_kid(entry_request, did_key_document, expected_did=AGENT.did)
    copy_request = helix.seen[3]["body"]["request"]
    assert read_jws_header(copy_request)["typ"] == LINK_COPY_REQUEST_TYP
    copied = claims(copy_request)
    assert copied["iss"] == AGENT.did and copied["aud"] == f"{HELIX}/v1/status-list/links" and copied["link"] == link
    # A first link of its own: on its own behalf, on the entry Helix handed out, for an hour by default.
    assert link["issuer"] == AGENT.did and link["validUntil"] == "2026-11-30T11:00:00.000Z"
    assert link["credentialStatus"]["statusListCredential"] == LIST and link["credentialStatus"]["statusListIndex"] == "0"
    subject = link["credentialSubject"]
    assert {key: subject[key] for key in ("invoker", "parentCapability", "invocationTarget", "allowedAction", "onBehalfOf", "issuerType")} == {
        "invoker": RECEIVER, "parentCapability": SERVICE, "invocationTarget": SERVICE, "allowedAction": ["orders:read"], "onBehalfOf": AGENT.did, "issuerType": "agent",
    }
    assert chain == [link]
    assert verify_data_integrity(link, did_key_document).ok
    # The list the agent signed: by its own key, over what Helix handed it.
    signed_list = helix.seen[2]["body"]
    assert signed_list["issuer"] == AGENT.did and signed_list["proof"]["created"] == "2026-11-30T10:00:00.000Z"
    assert verify_data_integrity(signed_list, did_key_document).ok


def test_passes_on_a_chain_it_holds_under_its_last_link_on_behalf_of_whoever_started_it() -> None:
    user = did_key_signer()
    grant = build_delegation_hop(
        user, AGENT.did, SERVICE, SERVICE, ["orders:read", "orders:write"], "2026-12-01T00:00:00Z",
        {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "3", "statusListCredential": f"{HELIX}/v1/status-list/user"},
        on_behalf_of=user.did, issuer_type="user",
    )
    helix = FakeHelix()
    handed = hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], chain=[grant], sign_own_list=False, caveats=[{"type": "MaxAmount", "limit": "10", "currency": "EUR"}], resolve_card=depth_ok, http=helix)
    link, chain = handed["link"], handed["chain"]
    assert [call["method"] for call in helix.seen] == ["POST", "POST"]
    subject = link["credentialSubject"]
    assert {key: subject[key] for key in ("parentCapability", "invocationTarget", "onBehalfOf", "issuerType", "caveats")} == {
        "parentCapability": grant["id"], "invocationTarget": SERVICE, "onBehalfOf": user.did, "issuerType": "agent", "caveats": [{"type": "MaxAmount", "limit": "10", "currency": "EUR"}],
    }
    assert link["validUntil"] == grant["validUntil"]
    assert [hop["id"] for hop in chain] == [grant["id"], link["id"]]
    at = int(datetime(2026, 11, 30, tzinfo=timezone.utc).timestamp() * 1000)
    assert evaluate_delegation_chain(chain, now_ms=at, resource=SERVICE).ok


def test_an_agent_whose_key_helix_holds_does_not_sign_its_own_list() -> None:
    # Helix signs the list for a key it holds: nothing is fetched or put for it here.
    user = did_key_signer()
    custodial = HelixCustodialSigner(did=AGENT.did, kid=AGENT.kid, client=_ProxyClient(AGENT))
    grant = build_delegation_hop(
        user, AGENT.did, SERVICE, SERVICE, ["orders:read"], "2026-12-01T00:00:00Z",
        {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "3", "statusListCredential": f"{HELIX}/v1/status-list/user"},
        on_behalf_of=user.did, issuer_type="user",
    )
    helix = FakeHelix()
    handed = hand_off(HELIX, custodial, RECEIVER, ["orders:read"], chain=[grant], resolve_card=depth_ok, http=helix, now=NOW)
    assert routes(helix) == ["POST /v1/status-list/entries", "POST /v1/status-list/links"]
    assert verify_data_integrity(handed["link"], did_key_document).ok


class _ProxyClient:
    """Stands in for Helix's signing endpoint: signs with the key it was given, as Helix does with the key it keeps."""

    def __init__(self, signer: EnvSigner) -> None:
        self._signer = signer

    def sign(self, did: str, data: bytes, kid: Optional[str] = None, kind: str = "agent") -> Dict[str, Any]:
        signature = base64.urlsafe_b64encode(self._signer.sign(data)).rstrip(b"=").decode()
        return {"kid": f"{did}#{kid}", "signature": signature}


def test_refuses_what_it_cannot_sign_and_names_the_step_helix_refused() -> None:
    helix = FakeHelix()
    with pytest.raises(ValueError, match="service_did is required"):
        hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], resolve_card=depth_ok, http=helix)
    foreign = {"credentialSubject": {"invoker": "did:web:someone:else", "id": "urn:zcap:1", "invocationTarget": SERVICE}}
    with pytest.raises(ValueError, match="was given to did:web:someone:else"):
        hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], chain=[foreign], resolve_card=depth_ok, http=helix)
    assert helix.seen == []
    for route, step in [("POST /v1/status-list/entries", "entry"), ("PUT /v1/status-list/list-agent", "list"), ("POST /v1/status-list/links", "copy")]:
        refusing = FakeHelix({route: lambda: Response(403, {"error": {"code": "REVOCATION_FORBIDDEN", "message": "not an agent here"}})})
        with pytest.raises(HandOffError) as error:
            hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, resolve_card=depth_ok, http=refusing)
        assert error.value.step == step and error.value.status == 403
        assert "REVOCATION_FORBIDDEN not an agent here" in str(error.value)
    bare = FakeHelix({"POST /v1/status-list/links": lambda: Response(500, None)})
    with pytest.raises(HandOffError, match=r": 500$") as error:
        hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, resolve_card=depth_ok, http=bare)
    assert error.value.step == "copy" and str(error.value) == "Helix refused POST /v1/status-list/links: 500"

    class Down:
        def post(self, url: str, json: Any = None, timeout: float = 0) -> Response:
            raise ConnectionError("fetch failed")

    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, resolve_card=depth_ok, http=Down())
    assert error.value.step == "entry" and error.value.status is None and str(error.value) == "Helix could not be reached: fetch failed"
    # An input the link schema refuses is never sent.
    quiet = FakeHelix()
    with pytest.raises(ValueError, match="invoker must be a DID"):
        hand_off(HELIX, AGENT, "receiver", ["orders:read"], service_did=SERVICE, resolve_card=depth_ok, http=quiet)
    assert [call["url"] for call in quiet.seen] == [f"{HELIX}/v1/status-list/entries"]


def test_default_http_is_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    helix = FakeHelix()
    for method in ("get", "post", "put"):
        monkeypatch.setattr(requests, method, getattr(helix, method))
    handed = hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, resolve_card=depth_ok)
    assert len(helix.seen) == 4 and handed["chain"] == [handed["link"]]


def test_checks_the_delegation_depth_limits_before_asking_or_signing_anything() -> None:
    user = did_key_signer()
    starter = did_key_signer()
    grant = build_delegation_hop(
        user, starter.did, SERVICE, SERVICE, ["orders:read"], "2026-12-01T00:00:00Z",
        {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": f"{HELIX}/v1/status-list/user"},
        on_behalf_of=user.did, issuer_type="user",
    )
    passed = build_delegation_hop(
        starter, AGENT.did, grant["id"], SERVICE, ["orders:read"], "2026-12-01T00:00:00Z",
        {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "2", "statusListCredential": f"{HELIX}/v1/status-list/starter"},
        on_behalf_of=user.did, issuer_type="agent",
    )

    def refused(cards: Dict[str, Any], chain: Optional[List[Dict[str, Any]]] = None, helix: Optional[FakeHelix] = None) -> HandOffError:
        where: Dict[str, Any] = {"service_did": SERVICE} if chain is None else {"chain": chain}
        with pytest.raises(HandOffError) as error:
            hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], http=helix or FakeHelix(), resolve_card=cards.get, **where)
        return error.value

    # The smallest base visa wins: limits 2 and 0 make 0, and a hand-off needs one link below the agent.
    quiet = FakeHelix()
    too_deep = refused({AGENT.did: card_of(AGENT.did, 2, 0)}, helix=quiet)
    assert (too_deep.step, str(too_deep)) == ("depth", f"{AGENT.did} allows 0 link(s) below it; this link would put 1 below it")
    assert quiet.seen == []
    unnamed = refused({AGENT.did: card_of(AGENT.did, None)})
    assert unnamed.step == "depth" and "names no delegation depth limit" in str(unnamed)
    assert refused({}).step == "depth"
    # Passing on a chain: the agent that signed the earlier link must allow one more below it, as must this one.
    assert str(refused({AGENT.did: card_of(AGENT.did, 3), starter.did: card_of(starter.did, 1)}, [grant, passed])) == f"{starter.did} allows 1 link(s) below it; this link would put 2 below it"
    helix = FakeHelix()
    handed = hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], chain=[grant, passed], http=helix, resolve_card={AGENT.did: card_of(AGENT.did, 1), starter.did: card_of(starter.did, 2)}.get)
    assert [hop["id"] for hop in handed["chain"][:2]] == [grant["id"], passed["id"]] and len(handed["chain"]) == 3

    def card_host_down(did: str) -> Any:
        raise RuntimeError("card host down")

    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, http=FakeHelix(), resolve_card=card_host_down)
    assert (error.value.step, str(error.value)) == ("depth", f"the card of {AGENT.did} could not be read for its delegation depth limit: card host down")
    # Left to the service when asked: nothing is read.
    assert hand_off(HELIX, AGENT, RECEIVER, ["orders:read"], service_did=SERVICE, http=FakeHelix(), resolve_card=card_host_down, check_depth=False)["link"]


def test_reads_the_card_the_agents_did_document_points_to_by_default() -> None:
    did_web = "did:web:agents.example:planner"
    signer = EnvSigner(did=did_web, env_var="K", env={"K": generate_key_pair().private_key})
    document = {"id": did_web, "verificationMethod": [], "service": [{"id": "#kya-os-card", "type": "KyaOsEntityCard", "serviceEndpoint": "https://agents.example/planner/card.json"}]}

    class WithDocuments(FakeHelix):
        """Helix, plus the agent's DID document and card on its own host."""

        def __init__(self, served: Dict[str, Response]) -> None:
            super().__init__()
            self.served = served

        def get(self, url: str, timeout: float = 0) -> Response:
            return self.served[url] if url in self.served else super().get(url, timeout)

    did_json, card_json = "https://agents.example/planner/did.json", "https://agents.example/planner/card.json"
    helix = WithDocuments({did_json: Response(200, document), card_json: Response(200, card_of(did_web, 0))})
    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=helix)
    assert (error.value.step, str(error.value)) == ("depth", f"{did_web} allows 0 link(s) below it; this link would put 1 below it")
    assert [call["url"] for call in helix.seen] == []
    no_card = WithDocuments({did_json: Response(200, {"id": did_web, "verificationMethod": []})})
    with pytest.raises(HandOffError, match="names no delegation depth limit"):
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=no_card)
    card_gone = WithDocuments({did_json: Response(200, document), card_json: Response(404, {})})
    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=card_gone)
    assert error.value.step == "depth"
    gone = str(error.value)

    # A card whose raw body is over the document size limit reads as not served, and is never parsed.
    class Raw(Response):
        def __init__(self, content: bytes) -> None:
            super().__init__(200, None)
            self.content = content
            self.headers = {"content-type": "application/json"}

        def json(self) -> Any:
            raise AssertionError("a body over the limit is never parsed")

    huge = json.dumps(card_of(did_web, 0)).encode() + b" " * DEFAULT_MAX_DOCUMENT_BYTES
    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=WithDocuments({did_json: Response(200, document), card_json: Raw(huge)}))
    assert (error.value.step, str(error.value)) == ("depth", gone)
    # Under the limit, the raw body is parsed and read as before.
    with pytest.raises(HandOffError, match="allows 0 link"):
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=WithDocuments({did_json: Response(200, document), card_json: Raw(json.dumps(card_of(did_web, 0)).encode())}))
    with pytest.raises(HandOffError) as error:
        hand_off(HELIX, signer, RECEIVER, ["orders:read"], service_did=SERVICE, http=WithDocuments({did_json: Response(200, document), card_json: Raw(b"<html>")}))
    assert error.value.step == "depth"


def test_card_depth_limit_reads_only_the_agents_own_whole_number_limits() -> None:
    did = AGENT.did
    assert card_depth_limit(card_of(did, 4, 2, None), did) == 2
    assert card_depth_limit(card_of(did, 2.0), did) == 2
    assert card_depth_limit(card_of("did:key:someone-else", 1), did) is None
    assert card_depth_limit(card_of(did, True, "3", 1.5), did) is None  # type: ignore[arg-type]
    assert card_depth_limit(None, did) is None
    assert card_depth_limit({"capabilities": [None, {"attestations": [None, {"vc": None}, {"vc": {"credentialSubject": None}}]}]}, did) is None
