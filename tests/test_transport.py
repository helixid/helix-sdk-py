# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The signing transport against a stand-in service (parity with helix-sdk-js's tests/unit/kyaos/transport.test.ts):
discovery, event-stream answers, sessions, the consent link as a tool result, the grant picked up on the next call,
and identity from the environment. Then the same transport under the official MCP client's ClientSession."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import pytest

from helix_sdk import kyaos
from helix_sdk import response_proof as rp
from helix_sdk.consent import ConsentGrantKey, ConsentGrants, ConsentPrompt
from helix_sdk.credential_store import sign_attestation_document
from helix_sdk.crypto.jws import EnvSigner, sign_jws
from helix_sdk.custody import HelixCustodialSigner
from helix_sdk.did import build_did_document
from helix_sdk.keys import generate_key_pair, public_key_to_multibase
from helix_sdk.needs_authorization import NEEDS_AUTHORIZATION
from helix_sdk.request_proof import DELEGATION_CHAIN_META_KEY
from helix_sdk.transport import TRANSPORT_ERROR_CODE, HelixTransport, authorization_required_result, helix_transport, read_answer
from helix_sdk.verifier.resolve import did_key_document

ORIGIN = "https://orders.example"
HELIX = "https://helix.example"
SERVICE = "did:web:orders.example"
SERVICE_KEYS = generate_key_pair()
SERVICE_SIGNER = EnvSigner(SERVICE, env_var="K", env={"K": SERVICE_KEYS.private_key})
SERVICE_DOCUMENT = build_did_document(SERVICE, SERVICE_KEYS.public_key)
AGENT_KEYS = generate_key_pair()
AGENT = f"did:key:{public_key_to_multibase(AGENT_KEYS.public_key)}"
AGENT_SIGNER = EnvSigner(AGENT, env_var="K", env={"K": AGENT_KEYS.private_key})
USER_KEYS = generate_key_pair()
USER = EnvSigner(f"did:key:{public_key_to_multibase(USER_KEYS.public_key)}", env_var="K", env={"K": USER_KEYS.private_key})


def resolve_did(did: str) -> Optional[Dict[str, Any]]:
    return SERVICE_DOCUMENT if did == SERVICE else None


def iso(seconds_from_now: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds_from_now)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Response:
    def __init__(self, status: int, body: str, headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self.text = body
        self.headers = headers if headers is not None else {"content-type": "application/json"}

    def json(self) -> Any:
        return json.loads(self.text)


def signed_result(request: Dict[str, Any], result: Dict[str, Any], outcome: str = "allowed") -> Dict[str, Any]:
    meta = {
        "did": SERVICE,
        "kid": f"{SERVICE}#key-1",
        "ts": int(time.time()),
        "nonce": "b6VZmm9hXn-otOETBkvlvQ",
        "audience": SERVICE,
        "sessionId": "none",
        "requestHash": rp.hash_request(request),
        "responseHash": rp.hash_response(result, rp.RESPONSE_PROOF_ENVELOPE_PROFILE),
        "outcome": outcome,
        "clientDid": AGENT,
        "prf": rp.RESPONSE_PROOF_ENVELOPE_PROFILE,
    }
    return {**result, "_meta": {rp.RESPONSE_PROOF_META_KEY: {"jws": sign_jws(rp.proof_payload(meta), SERVICE_SIGNER), "meta": meta}}}


def grant() -> Dict[str, Any]:
    return sign_attestation_document(
        {
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/zcap/v1", "https://kya-os.org/ns/delegation/v1"],
            "id": "urn:zcap:grant-1",
            "type": ["VerifiableCredential", "DelegationCredential"],
            "issuer": USER.did,
            "validUntil": iso(3600),
            "credentialSubject": {
                "id": "urn:zcap:grant-1", "invoker": AGENT, "parentCapability": SERVICE, "invocationTarget": SERVICE,
                "allowedAction": ["orders:refund"], "onBehalfOf": USER.did, "issuerType": "user",
            },
            "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": f"{HELIX}/v1/status-list/u"},
        },
        USER,
        iso(0),
    )


class Service:
    """``requests``-shaped: a service that signs its answers (or not), runs ``lookup_order`` for anyone, and asks
    consent for ``refund_order`` until the call carries a grant. Helix answers the consent result and grant lookups."""

    def __init__(self, proofs: bool = True, stream: bool = False, unsigned: bool = False, approved: Optional[Callable[[], Any]] = None) -> None:
        self.proofs, self.stream, self.unsigned, self.approved = proofs, stream, unsigned, approved
        self.seen: List[Dict[str, Any]] = []

    def get(self, url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 0) -> Response:
        self.seen.append({"url": url, "headers": headers or {}})
        if url == f"{ORIGIN}/.well-known/mcp":
            document = {"version": "1.0", "serverDid": SERVICE, "endpoints": {"tools": f"{ORIGIN}/mcp"}, "clockSkewSeconds": 120, "capabilities": {"proofs": self.proofs}}
            return Response(200, json.dumps(document))
        if url == f"{HELIX}/v1/consent/requests/req-1":
            approved = self.approved() if self.approved is not None else None
            if approved is None:
                return Response(200, json.dumps({"id": "req-1", "status": "pending", "expiresAt": 1}))
            return Response(200, json.dumps({"id": "req-1", "status": "approved", "expiresAt": 1, "consentId": "urn:zcap:grant-1", "hop": approved}))
        return Response(404, "")

    def post(self, url: str, json: Any = None, headers: Optional[Dict[str, str]] = None, timeout: float = 0) -> Response:  # noqa: A002 - requests' name
        body = json
        self.seen.append({"url": url, "body": body, "headers": headers or {}})
        if url == f"{HELIX}/v1/consent/grants":
            return Response(200, '{"grants": []}')
        if url != f"{ORIGIN}/mcp" or body is None:
            return Response(404, "")
        return self.answer(body)

    def reply(self, body: Dict[str, Any], message: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Response:
        text = _json({"jsonrpc": "2.0", "id": body.get("id"), **message})
        if self.stream:
            return Response(200, f"event: message\ndata: {text}\n\n", {"content-type": "text/event-stream", **(headers or {})})
        return Response(200, text, {"content-type": "application/json", **(headers or {})})

    def answer(self, body: Dict[str, Any]) -> Response:
        if body.get("method") == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "orders", "version": "1"}}
            return self.reply(body, {"result": result}, {"mcp-session-id": "sess-1"})
        if "id" not in body:
            return Response(202, "")
        if body.get("method") != "tools/call":
            return self.reply(body, {"result": {"tools": [{"name": "lookup_order", "inputSchema": {"type": "object"}}]}})
        params = body["params"]
        request = {"method": "tools/call", "params": params}
        meta = params.get("_meta") or {}
        if rp.REQUEST_PROOF_META_KEY not in meta:
            return Response(401, '{"error": "unauthorized"}')
        if params["name"] == "boom":
            return self.reply(body, {"error": {"code": -32000, "message": "the tool failed"}})
        if params["name"] == "refund_order" and DELEGATION_CHAIN_META_KEY not in meta:
            challenge = {
                "error": NEEDS_AUTHORIZATION, "message": "refund_order needs the user", "authorizationUrl": f"{HELIX}/consent/req-1",
                "resumeToken": "resume-token-000000000000000000000000000000", "expiresAt": int(time.time()) + 600, "scopes": ["orders:refund"],
            }
            result = {"isError": True, "content": [{"type": "text", "text": _json(challenge)}], "structuredContent": challenge}
            return self.reply(body, {"result": signed_result(request, result, "needs_authorization")})
        result = {"content": [{"type": "text", "text": f"{params['name']} done"}]}
        return self.reply(body, {"result": result if self.unsigned else signed_result(request, result)})


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


class Answering:
    """A service whose MCP endpoint answers every POST with one fixed response; other URLs go to ``service``."""

    def __init__(self, response: Response, service: Optional[Service] = None) -> None:
        self.response = response
        self.service = service if service is not None else Service()

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.service.get(url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.response if url == f"{ORIGIN}/mcp" else self.service.post(url, **kwargs)


def call(call_id: int, name: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": call_id, "method": "tools/call", "params": {"name": name, "arguments": {}}}


def tool_calls(service: Service) -> List[Dict[str, Any]]:
    return [entry for entry in service.seen if (entry.get("body") or {}).get("method") == "tools/call"]


class TestHelixTransport:
    def test_reads_the_service_did_carries_the_session_signs_tool_calls_and_checks_the_signed_answer(self) -> None:
        service = Service()
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=service, headers={"X-Extra": "1"})
        transport.start()
        transport.start()
        assert transport.service_did == SERVICE
        assert [entry["url"] for entry in service.seen] == [f"{ORIGIN}/.well-known/mcp"]
        transport.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert transport.session_id == "sess-1"
        assert transport.send({"jsonrpc": "2.0", "method": "notifications/initialized"}, {"MCP-Protocol-Version": "2025-06-18"}) == []
        assert transport.protocol_version == "2025-06-18"
        [answer] = transport.send(call(2, "lookup_order"))
        assert answer["id"] == 2 and answer["result"]["content"][0]["text"] == "lookup_order done"
        sent = tool_calls(service)[-1]
        assert {k: sent["headers"][k] for k in ("mcp-session-id", "mcp-protocol-version", "x-extra")} == {"mcp-session-id": "sess-1", "mcp-protocol-version": "2025-06-18", "x-extra": "1"}
        assert rp.REQUEST_PROOF_META_KEY in sent["body"]["params"]["_meta"]
        # Other methods go unsigned, as they came.
        transport.send({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        assert "_meta" not in service.seen[-1]["body"]["params"]
        # A new handshake negotiates its version afresh.
        transport.send({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}})
        assert transport.protocol_version is None and "mcp-protocol-version" not in service.seen[-1]["headers"]
        transport.close()
        transport.close()
        with pytest.raises(RuntimeError, match="closed"):
            transport.send(call(5, "x"))

    def test_reads_event_stream_answers_too(self) -> None:
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(stream=True))
        [answer] = transport.send(call(1, "lookup_order"))
        assert answer["result"]["content"][0]["text"] == "lookup_order done"
        events = 'data: {"jsonrpc":"2.0","id":1}\n\n: ping\n\ndata: [{"jsonrpc":"2.0","id":2},{"jsonrpc":"2.0","id":3}]\n\ndata:{"jsonrpc":"2.0",\ndata: "id":4}\n\n'
        assert [message["id"] for message in read_answer("text/event-stream", events)] == [1, 2, 3, 4]
        assert read_answer("application/json", " ") == []
        assert read_answer(None, '[{"jsonrpc":"2.0","id":1}, 7]') == [{"jsonrpc": "2.0", "id": 1}]

    def test_refuses_an_unsigned_answer_from_a_service_that_says_it_signs_and_takes_one_from_a_service_that_does_not(self) -> None:
        errors: List[BaseException] = []
        strict = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(unsigned=True), on_error=errors.append)
        [refused] = strict.send(call(1, "lookup_order"))
        assert refused["id"] == 1 and refused["error"]["code"] == TRANSPORT_ERROR_CODE == -32603 and "_meta" in refused["error"]["message"]
        assert len(errors) == 1
        lax = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(unsigned=True, proofs=False))
        assert lax.send(call(1, "lookup_order"))[0]["result"]["content"][0]["text"] == "lookup_order done"
        # Told explicitly, the transport needs no discovery document for that.
        service = Service(unsigned=True)
        told = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, service_did=SERVICE, require_signed_answers=False, http=service)
        assert "result" in told.send(call(1, "lookup_order"))[0]
        assert all(entry["url"] != f"{ORIGIN}/.well-known/mcp" for entry in service.seen)

    def test_turns_a_consent_request_into_a_tool_result_with_the_link_and_carries_the_grant_once_the_user_approved(self) -> None:
        state: Dict[str, Any] = {}
        service = Service(approved=lambda: state.get("approved"))
        prompts: List[ConsentPrompt] = []
        transport = helix_transport(
            f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=service, grants=ConsentGrants(), user="ada", on_authorization_required=prompts.append
        )
        [first] = transport.send(call(1, "refund_order"))
        assert len(prompts) == 1
        assert first == {"jsonrpc": "2.0", "id": 1, "result": authorization_required_result(prompts[0])}
        assert first["result"]["content"][0]["text"] == f"The user must allow orders:refund first. Ask them to open {HELIX}/consent/req-1, approve, and then ask again."
        assert first["result"]["structuredContent"] == {"authorizationRequired": True, "authorizationUrl": f"{HELIX}/consent/req-1", "scopes": ["orders:refund"], "expiresAt": prompts[0].expires_at}
        assert first["result"]["isError"] is False
        state["approved"] = grant()
        [second] = transport.send(call(2, "refund_order"))
        assert second["id"] == 2 and second["result"]["content"][0]["text"] == "refund_order done"
        carried = tool_calls(service)[-1]["body"]["params"]["_meta"][DELEGATION_CHAIN_META_KEY]
        assert carried[0]["id"] == "urn:zcap:grant-1"

    def test_takes_app_user_id_with_user_as_its_earlier_name(self) -> None:
        grants = ConsentGrants()
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(), grants=grants, app_user_id="ada")
        [first] = transport.send(call(1, "refund_order"))
        assert first["result"]["structuredContent"]["authorizationRequired"] is True
        assert grants.pending(ConsentGrantKey(SERVICE, "ada")) is not None
        assert helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(), app_user_id="ada", user="ada") is not None
        with pytest.raises(kyaos.ConsentFlowError, match="app_user_id and for_user .its earlier name. differ"):
            helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service(), app_user_id="ada", user="grace")

    def test_hands_the_services_own_errors_on_as_they_came_and_http_refusals_as_transport_errors(self) -> None:
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Service())
        assert transport.send(call(1, "boom")) == [{"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "the tool failed"}}]

        def failing(response: Response) -> HelixTransport:
            return helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Answering(response))

        broken = failing(Response(500, "not json"))
        assert broken.send(call(1, "lookup_order"))[0]["error"]["message"] == "the service answered 500 with a body that is not JSON-RPC"
        gone = failing(Response(502, ""))
        assert gone.send({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}) == [{"jsonrpc": "2.0", "id": 9, "error": {"code": -32603, "message": "the service answered 502"}}]
        assert gone.send(call(1, "lookup_order"))[0]["error"]["message"] == "the service answered 502 without an answer to the call"
        # A notification has nothing to answer: a failure is reported and nothing handed on.
        errors: List[BaseException] = []
        gone.on_error = errors.append
        assert gone.send({"jsonrpc": "2.0", "method": "notifications/initialized"}) == []
        assert gone.send({"jsonrpc": "2.0", "method": "notifications/cancelled"}) == []
        refusing = failing(Response(403, '{"error": "forbidden"}'))
        assert refusing.send(call(1, "lookup_order"))[0]["error"]["message"] == "the service answered 403"
        # A refusal of another method whose body is no JSON-RPC answer is an error for that request, never left unanswered.
        assert refusing.send({"jsonrpc": "2.0", "id": 2, "method": "server/discover"})[0]["error"]["message"] == "the service answered 403"
        assert len(errors) == 0
        down = failing(Response(500, "x"))
        down.on_error = errors.append
        assert down.send({"jsonrpc": "2.0", "method": "notifications/initialized"}) == [] and len(errors) == 1

    def test_takes_its_identity_from_the_environment_and_refuses_a_service_that_names_another_did(self) -> None:
        service = Service()
        custodial = helix_transport(f"{ORIGIN}/mcp", resolve_did=resolve_did, http=service, env={"HELIX_AGENT_DID": AGENT, "HELIX_API_KEY": "k"})
        custodial.start()
        assert isinstance(custodial._signer, HelixCustodialSigner) and custodial._signer.did == AGENT

        def with_did_key(did: str) -> Optional[Dict[str, Any]]:
            return did_key_document(did) if did == AGENT else resolve_did(did)

        own = helix_transport(f"{ORIGIN}/mcp", resolve_did=with_did_key, http=service, env={"HELIX_AGENT_DID": AGENT, "HELIX_SIGNING_KEY": AGENT_KEYS.private_key})
        own.start()
        assert isinstance(own._signer, EnvSigner) and own._signer.did == AGENT
        with pytest.raises(ValueError, match="set HELIX_AGENT_DID"):
            helix_transport(f"{ORIGIN}/mcp", resolve_did=resolve_did, http=service, env={}).start()
        with pytest.raises(ValueError, match=f"{ORIGIN}/.well-known/mcp names did:web:orders.example, not did:web:other.example"):
            helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=service, service_did="did:web:other.example").start()
        # The identity problem reaches the client as the call's error.
        assert "set HELIX_AGENT_DID" in helix_transport(f"{ORIGIN}/mcp", resolve_did=resolve_did, http=service, env={}).send(call(1, "x"))[0]["error"]["message"]
        assert isinstance(HelixTransport(f"{ORIGIN}/mcp"), HelixTransport)
        empty = authorization_required_result(ConsentPrompt(authorization_url="u", scopes=[], expires_at=1, message=""))
        assert empty["content"][0]["text"] == "The user must allow this first. Ask them to open u, approve, and then ask again."

    def test_is_in_both_namespaces(self) -> None:
        import helix_sdk

        assert kyaos.helix_transport is helix_sdk.helix_transport is helix_transport
        assert kyaos.authorization_required_result is helix_sdk.authorization_required_result


class TestUnderTheMcpClient:
    """The same transport as the official MCP client's read and write streams."""

    @pytest.fixture(autouse=True)
    def _needs_mcp(self) -> None:
        pytest.importorskip("mcp")

    def test_a_client_session_initializes_lists_and_calls_a_tool_signed(self) -> None:
        from mcp import ClientSession

        service = Service(stream=True)
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=service)

        async def run() -> Any:
            async with transport as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                result = await session.call_tool("lookup_order", {"orderId": "o-1"})
                return tools, result

        tools, result = asyncio.run(run())
        assert [tool.name for tool in tools.tools] == ["lookup_order"]
        assert result.content[0].text == "lookup_order done" and result.is_error is False
        assert transport.session_id == "sess-1" and transport.service_did == SERVICE
        assert rp.REQUEST_PROOF_META_KEY in tool_calls(service)[-1]["body"]["params"]["_meta"]
        with pytest.raises(RuntimeError, match="closed"):
            transport.send(call(9, "x"))

    def test_an_answer_the_client_cannot_read_fails_its_request_and_one_connection_at_a_time(self) -> None:
        from mcp import ClientSession
        from mcp.shared.exceptions import MCPError

        # tools/list answered with neither a result nor an error: not a JSON-RPC message.
        class Malformed(Service):
            def answer(self, body: Dict[str, Any]) -> Response:
                if body.get("method") == "tools/list":
                    return Response(200, _json({"jsonrpc": "2.0", "id": body["id"]}))
                if body.get("method") == "notifications/initialized":
                    return Response(200, _json({"jsonrpc": "2.0", "id": 99}))
                return super().answer(body)

        errors: List[BaseException] = []
        transport = helix_transport(f"{ORIGIN}/mcp", signer=AGENT_SIGNER, resolve_did=resolve_did, http=Malformed(), on_error=errors.append)

        async def run() -> str:
            async with transport as (read, write), ClientSession(read, write) as session:
                with pytest.raises(RuntimeError, match="already connected"):
                    await transport.__aenter__()
                await session.initialize()
                try:
                    await session.list_tools()
                except MCPError as error:
                    return str(error)
                return "answered"

        assert asyncio.run(run()) == "the service answered with a message that is not JSON-RPC"
        assert len(errors) == 2
