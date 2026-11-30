# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The SDK's signing transport with the official MCP client, against examples/mcp_order_management behind the gate
(the twin of the JS sample's tests/transport.test.ts): every tool call signed by the agent, the service's DID read
from its /.well-known/mcp, and its signed answers checked. Needs the `mcp` extra, so Python 3.10+."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

pytest.importorskip("mcp")
pytest.importorskip("starlette")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from mcp import Client  # noqa: E402
from mcp.shared.exceptions import MCPError  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from helix_sdk import kyaos  # noqa: E402
from helix_sdk.credential_store import sign_attestation_document  # noqa: E402
from helix_sdk.did import build_did_document  # noqa: E402
from helix_sdk.entity_card import build_entity_card  # noqa: E402
from helix_sdk.keys import generate_key_pair, public_key_to_multibase  # noqa: E402
from helix_sdk.transport import HelixTransport, helix_transport  # noqa: E402
from helix_sdk.verifier.resolve import did_key_document  # noqa: E402
from helix_sdk.verifier.revocation import RevocationVerdict  # noqa: E402
from helix_mcp_middleware import (  # noqa: E402
    KyaOsOptions,
    KyaOsSessionOptions,
    LocalVerifierOptions,
    MCPMiddlewareOptions,
    MemoryNonceStore,
    create_kyaos,
    create_well_known_mcp,
)
from mcp_order_management.app import create_order_app  # noqa: E402

BASE = "http://127.0.0.1:3700"
SERVICE = "did:web:orders.example"
KEYS = generate_key_pair()
DOCUMENT = build_did_document(SERVICE, KEYS.public_key)
SIGNER = kyaos.EnvSigner(SERVICE, env_var="SAMPLE_SERVICE_KEY", env={"SAMPLE_SERVICE_KEY": KEYS.private_key})


def did_key_signer(env_var: str) -> kyaos.EnvSigner:
    keys = generate_key_pair()
    multibase = public_key_to_multibase(keys.public_key)
    return kyaos.EnvSigner(f"did:key:{multibase}", kid=multibase, env_var=env_var, env={env_var: keys.private_key})


AGENT_SIGNER = did_key_signer("AGENT_KEY")
AGENT = AGENT_SIGNER.did
# The agent's account (a did:key here) signs it one base visa, for orders:read: what the service grants it.
ACCOUNT_SIGNER = did_key_signer("ACCOUNT_KEY")


def resolve_did(did: str) -> Optional[Dict[str, Any]]:
    return DOCUMENT if did == SERVICE else did_key_document(did) if did.startswith("did:key:") else None


def agent_card() -> Dict[str, Any]:
    visa = sign_attestation_document(
        {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:00000000-0000-4000-8000-00000000a001",
            "type": ["VerifiableCredential", "CapabilityAttestationCredential"],
            "issuer": ACCOUNT_SIGNER.did,
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2030-01-01T00:00:00Z",
            "credentialSubject": {"id": AGENT, "capability": "orders:read", "maxDelegationDepth": 1},
            "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "0", "statusListCredential": "https://helix.example/status/account"},
        },
        ACCOUNT_SIGNER,
        "2026-01-01T00:00:00Z",
    )
    return build_entity_card({"id": AGENT, "entityType": "agent", "name": "Transport test agent", "capabilities": [{"name": "orders:read", "attestations": [{"vc": visa}]}]})


def validate(token: str) -> Dict[str, Any]:
    if token != "reader":
        raise ValueError("unknown token")
    return {"sub": "user-reader", "scopes": ["orders:read"]}


class Http:
    """The sample over Starlette's TestClient, ``requests``-shaped as the transport takes it (TestClient takes no
    ``timeout``); ``tamper`` rewrites the text of each tool call's answer."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.tamper: Optional[Any] = None

    def get(self, url: str, headers: Any = None, timeout: float = 0) -> Any:
        return self.client.get(url, headers=headers)

    def post(self, url: str, json: Any = None, headers: Any = None, timeout: float = 0) -> Any:  # noqa: A002 - requests' name
        response = self.client.post(url, json=json, headers=headers)
        if self.tamper is None or not isinstance(json, dict) or json.get("method") != "tools/call":
            return response
        return _Tampered(response, self.tamper(response.text))


class _Tampered:
    def __init__(self, response: Any, text: str) -> None:
        self.status_code, self.headers, self.text = response.status_code, response.headers, text


@pytest.fixture
def sample() -> Iterator[Dict[str, Any]]:
    runtime = create_kyaos(KyaOsOptions(signer=SIGNER, public_origin=BASE, nonce_store=MemoryNonceStore(), session=KyaOsSessionOptions(ttl_minutes=1)))
    callers: List[Dict[str, Any]] = []
    verifier = LocalVerifierOptions(
        nonce_store=runtime.nonce_store,
        report_verification=callers.append,
        cards={AGENT: agent_card()},
        check_revocation=lambda credential, context: RevocationVerdict(False, True),
    )
    options = MCPMiddlewareOptions(verifier=verifier, service_did=SERVICE, validate_oauth_token=validate)
    # The discovery document the transport reads the service DID from, saying the service signs its answers.
    well_known = create_well_known_mcp(public_origin=BASE, server_did=SERVICE, kyaos=runtime.describe())
    with TestClient(create_order_app(f"{BASE}/mcp", options, kyaos=runtime, well_known=well_known), base_url=BASE) as client:
        yield {"http": Http(client), "callers": callers}


def transport(sample: Dict[str, Any], **options: Any) -> HelixTransport:
    settings: Dict[str, Any] = {"signer": AGENT_SIGNER, "resolve_did": resolve_did, "http": sample["http"], "headers": {"authorization": "Bearer reader"}, **options}
    return helix_transport(f"{BASE}/mcp", **settings)


def test_reads_the_service_did_from_well_known_mcp_signs_each_tool_call_and_hands_back_the_checked_answer(sample: Dict[str, Any]) -> None:
    connection = transport(sample)

    async def run() -> Any:
        async with Client(connection) as client:
            tools = await client.list_tools()
            return tools, await client.call_tool("lookup_order", {"orderId": "ORD-1001"})

    tools, result = asyncio.run(run())
    assert connection.service_did == SERVICE
    assert "lookup_order" in [tool.name for tool in tools.tools]
    assert result.is_error is False and "ORD-1001" in result.content[0].text
    # The answer the client got carries the service's proof; the transport checked it before handing it on.
    assert "org.kya-os/response-proof" in (result.meta or {})
    # The gate saw a call proved by the agent's own key.
    assert any(entry["ok"] and entry["agentDid"] == AGENT and entry["toolName"] == "lookup_order" for entry in sample["callers"])


def test_refuses_an_answer_whose_signature_does_not_hold_and_says_so_to_the_client(sample: Dict[str, Any]) -> None:
    sample["http"].tamper = lambda text: text.replace("ORD-1001", "ORD-6666")
    errors: List[BaseException] = []
    connection = transport(sample, on_error=errors.append)

    async def run() -> str:
        async with Client(connection) as client:
            with pytest.raises(MCPError) as refused:
                await client.call_tool("lookup_order", {"orderId": "ORD-1001"})
            return str(refused.value)

    assert "response" in asyncio.run(run())
    assert "response" in str(errors[-1])


def test_passes_the_services_own_refusal_to_the_client(sample: Dict[str, Any]) -> None:
    connection = transport(sample, headers={})

    async def run() -> str:
        async with Client(connection) as client:
            with pytest.raises(MCPError) as refused:
                await client.call_tool("refund_order", {"orderId": "ORD-1001", "reason": "x"})
            return str(refused.value)

    # The agent's base visa covers orders:read only: the gate refuses refund_order (orders:admin).
    assert asyncio.run(run()) == "the service answered 403"
