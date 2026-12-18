# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""HelixMcpGate with HelixID OAuth, the provider's own keys and "credentials required" (parity with helix-sdk-js's
credentials-required gate tests): HelixID advertised as the authorization server, and the 401 upgrade challenge over
HTTP."""

from __future__ import annotations

from typing import Any, Dict

import pytest

pytest.importorskip("starlette")

from starlette.testclient import TestClient  # noqa: E402

from helix_mcp_middleware import (  # noqa: E402
    DEFAULT_UPGRADE_MESSAGE,
    HelixMcpGate,
    LegacyAuthOptions,
    LegacyPrincipal,
    OAuthIssuerOptions,
    helix_oauth,
)

HELIX = "https://helix.example"
RESOURCE = "http://testserver/mcp"
TOOL_SCOPES = {"lookup_order": ["orders:read"], "refund_order": ["orders:refund"]}
LEGACY = LegacyAuthOptions(validate=lambda c: LegacyPrincipal(principal_id="acme", scopes=["orders:read", "orders:refund"]) if c.value == "key" else None, headers=["x-api-key"])


async def behind(scope: Any, receive: Any, send: Any) -> None:
    if scope["type"] != "http":
        return
    await receive()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b'{"ok":true}'})


def serve(**options: Any) -> Any:
    settings: Dict[str, Any] = {"resource": RESOURCE, "audit": False, "tool_scopes": TOOL_SCOPES, "legacy": LEGACY}
    settings.update(options)
    gate = HelixMcpGate(behind, **settings)
    return TestClient(gate), gate


def call(http: Any, name: str, headers: Dict[str, str]) -> Any:
    return http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}}, headers=headers)


def test_advertises_helixid_and_names_it_in_the_refusal() -> None:
    http, gate = serve(oauth=helix_oauth(f"{HELIX}/", RESOURCE), tools={"refund_order": {"credentials_required": True}})
    assert gate.metadata["authorization_servers"] == [HELIX]
    assert http.get("/.well-known/oauth-protected-resource/mcp").json()["authorization_servers"] == [HELIX]
    refused = call(http, "refund_order", {"x-api-key": "key"})
    assert refused.status_code == 401
    challenge = refused.headers["www-authenticate"]
    assert 'Bearer error="insufficient_user_authentication"' in challenge
    assert 'resource_metadata="http://testserver/.well-known/oauth-protected-resource/mcp"' in challenge
    assert refused.json() == {
        "error": "insufficient_user_authentication",
        "error_description": DEFAULT_UPGRADE_MESSAGE,
        "upgrade": {"message": DEFAULT_UPGRADE_MESSAGE, "authorization_servers": [HELIX]},
    }
    assert call(http, "lookup_order", {"x-api-key": "key"}).status_code == 200
    assert call(http, "lookup_order", {"x-api-key": "wrong"}).status_code == 401


def test_keeps_the_hosts_own_servers_and_advertises_none_for_a_third_party_issuer_alone() -> None:
    _, own = serve(oauth=helix_oauth(HELIX, RESOURCE), authorization_servers=["https://login.example"])
    assert own.metadata["authorization_servers"] == ["https://login.example"]
    _, third = serve(oauth=OAuthIssuerOptions(issuer="https://as.example.com", audience=RESOURCE, jwks_uri="https://as.example.com/jwks"))
    assert "authorization_servers" not in third.metadata
