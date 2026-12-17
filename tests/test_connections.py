# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""Connections, the agent's side (parity with helix-sdk-js's kyaos.connections tests): connect, status, list,
wait, the token exchange, revoke and disconnect, each a request the agent signs; Helix's refusals with their fix
links; git_env; and the two chat tools. Against a stand-in for Helix that records each call and answers from a
queue, and checks every signed request as Helix does."""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl

import pytest

from helix_sdk import kyaos
from helix_sdk.connections import (
    ACCESS_TOKEN_TYPE,
    CONNECTION_READ_TYP,
    CONNECTION_REQUEST_TYP,
    CONNECTION_REVOCATION_TYP,
    CONNECTOR_RESOURCES,
    SIGNED_REQUEST_HEADER,
    SIGNED_REQUEST_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT_TYPE,
    TOKEN_EXCHANGE_TYP,
    ConnectOutcomes,
    ConnectionReasons,
    ConnectionsClient,
    UpstreamToken,
    app_user_of,
    create_connections_client,
    disconnect_only_connection,
    GITHUB_SCOPE_LEVELS,
    git_env,
    github_scope,
    repo_scope,
    tools,
)
from helix_sdk.crypto.jws import EnvSigner, Signer, read_jws_header, verify_jws_by_kid
from helix_sdk.custody import CustodyApiError
from helix_sdk.errors import ConnectionFlowError
from helix_sdk.keys import generate_key_pair, public_key_to_multibase
from helix_sdk.verifier.resolve import did_key_document

KEYS = generate_key_pair()
SIGNER = EnvSigner(did=f"did:key:{public_key_to_multibase(KEYS.public_key)}", env_var="K", env={"K": KEYS.private_key})
HELIX = "https://api.helix.test"
NOW = 1_764_324_000  # 2025-11-28T10:00:00Z


def connection(**overrides: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "id": "conn_1",
        "agentDid": "did:web:helix.test:agents:a",
        "connector": "github-app",
        "label": "default",
        "appUserId": "user-42",
        "userRef": "user-42",
        "status": "active",
        "scopes": ["repo:read:o/r"],
        "account": {"id": "583231", "login": "octocat"},
        "grant": {"id": "urn:uuid:grant-1", "userDid": "did:key:z1", "validUntil": "2027-11-28T10:01:00.000Z"},
        "createdAt": "2026-11-28T10:00:00.000Z",
        "activatedAt": "2026-11-28T10:01:00.000Z",
        "revokedAt": None,
        "lastUsedAt": None,
    }
    value.update(overrides)
    return value


class Reply:
    def __init__(self, status: int = 200, body: Any = None, throws: Optional[BaseException] = None, bad_json: bool = False) -> None:
        self.status = status
        self.body = body
        self.throws = throws
        self.bad_json = bad_json


class Response:
    def __init__(self, reply: Reply) -> None:
        self.status_code = reply.status
        self._reply = reply

    def json(self) -> Any:
        if self._reply.bad_json:
            raise ValueError("not json")
        return self._reply.body


class FakeHelix:
    """A Helix stand-in: records each call and answers from the queue."""

    def __init__(self, replies: List[Reply]) -> None:
        self.replies = list(replies)
        self.calls: List[Dict[str, Any]] = []

    def request(self, method: str, url: str, headers: Dict[str, str], data: Optional[str] = None, timeout: float = 0) -> Response:
        self.calls.append({"method": method, "url": url, "headers": headers, "data": data, "timeout": timeout})
        reply = self.replies.pop(0) if self.replies else Reply(500, {})
        if reply.throws is not None:
            raise reply.throws
        return Response(reply)


def signed(jws: Optional[str]) -> Dict[str, Any]:
    """Verifies a request the client signed, as Helix does, and returns its header typ and claims."""
    assert jws is not None
    verify_jws_by_kid(jws, did_key_document, expected_did=SIGNER.did)
    part = jws.split(".")[1]
    return {"typ": read_jws_header(jws)["typ"], "claims": json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))}


def client(replies: List[Reply], **extra: Any) -> "tuple[FakeHelix, ConnectionsClient]":
    helix = FakeHelix(replies)
    options: Dict[str, Any] = {"http": helix, "clock": lambda: NOW}
    options.update(extra)
    return helix, create_connections_client(f"{HELIX}/", SIGNER, **options)


def form_of(call: Dict[str, Any]) -> Dict[str, str]:
    return dict(parse_qsl(call["data"]))


def test_kyaos_exposes_connections() -> None:
    assert kyaos.connections.ConnectionsClient is ConnectionsClient
    assert kyaos.ConnectionFlowError is ConnectionFlowError


def test_connect_signs_a_connection_request_and_returns_the_link_with_its_outcome() -> None:
    answer = {"outcome": "link_created", "connection": connection(status="pending", account=None), "authorizationUrl": f"{HELIX}/v1/connections/conn_1/consent?t=x", "expiresAt": "later"}
    helix, c = client([Reply(201, answer)])
    assert c.connect("github-app", ["repo:read:o/r", "repo:write:o/r"], app_user_id="user-42", label="work", return_url="https://app.example/back") == answer
    call = helix.calls[0]
    assert (call["url"], call["method"], call["headers"]) == (f"{HELIX}/v1/connections", "POST", {"content-type": "application/json"})
    request = signed(json.loads(call["data"])["request"])
    assert request["typ"] == CONNECTION_REQUEST_TYP
    claims = request["claims"]
    assert {k: claims[k] for k in ("iss", "aud", "iat", "connector", "scopes", "appUserId", "label", "returnUrl")} == {
        "iss": SIGNER.did,
        "aud": f"{HELIX}/v1/connections",
        "iat": NOW,
        "connector": "github-app",
        "scopes": ["repo:read:o/r", "repo:write:o/r"],
        "appUserId": "user-42",
        "label": "work",
        "returnUrl": "https://app.example/back",
    }
    assert claims["jti"].startswith("urn:uuid:")
    # userRef goes too, with the same value, for a Helix from before appUserId.
    assert claims["userRef"] == "user-42"

    # No label or return URL: neither is sent. user_ref (the earlier name) is sent as appUserId.
    second, c2 = client([Reply(201, answer)])
    c2.connect("github-app", ["repo:read:o/r"], user_ref="u")
    claims = signed(json.loads(second.calls[0]["data"])["request"])["claims"]
    assert claims["appUserId"] == "u" and "label" not in claims and "returnUrl" not in claims


def test_connect_answers_already_connected_with_no_link_and_the_same_link_again_when_reused() -> None:
    reused = {"outcome": "link_reused", "connection": connection(status="pending"), "authorizationUrl": "https://same", "expiresAt": "later"}
    already = {"outcome": "already_connected", "connection": connection()}
    _, c = client([Reply(200, reused), Reply(200, already), Reply(201, {"connection": connection(), "authorizationUrl": "https://old"}), Reply(200, {"connection": connection()})])
    assert c.connect("github-app", ["repo:read:o/r"], "u")["outcome"] == ConnectOutcomes.LINK_REUSED == "link_reused"
    result = c.connect("github-app", ["repo:read:o/r"], "u")
    assert result["outcome"] == "already_connected" and "authorizationUrl" not in result
    # A Helix from before outcomes: an answer with no outcome reads as link_created, as in helix-sdk-js.
    assert c.connect("github-app", ["repo:read:o/r"], "u")["outcome"] == "link_created"
    assert c.connect("github-app", ["repo:read:o/r"], "u")["outcome"] == "link_created"


def test_app_user_id_takes_user_ref_as_its_earlier_name_and_refuses_two_different_ones_before_anything_is_sent() -> None:
    assert app_user_of("a", None) == "a"
    assert app_user_of(None, "a") == "a"
    assert app_user_of("a", "a") == "a"
    conflict = ("connection_refused", "invalid_request", 400, "app_user_id and user_ref (its earlier name) differ: give app_user_id only")
    missing = ("connection_refused", "invalid_request", 400, "Name the user with app_user_id: your app's own id for the person")
    helix, c = client([])
    for call, expected in (
        (lambda: app_user_of("a", "b"), conflict),
        (lambda: app_user_of(None, None), missing),
        (lambda: app_user_of(None, ""), missing),
        (lambda: c.connect("github-app", ["repo:read:o/r"], app_user_id="a", user_ref="b"), conflict),
        (lambda: c.connect("github-app", []), missing),
        (lambda: c.list(""), missing),
        (lambda: c.get_token(connector="github-app", scope=["repo:read:o/r"]), missing),
        (lambda: c.disconnect(connector="github-app", app_user_id="a", user_ref="b"), conflict),
        (lambda: tools(c, "a", user_ref="b"), conflict),
    ):
        with pytest.raises(ConnectionFlowError) as refused:
            call()
        assert (refused.value.reason, refused.value.helix_code, refused.value.http_status, refused.value.message) == expected
    assert helix.calls == []


def test_status_and_revoke_sign_for_the_connection_url_in_the_x_helix_request_header() -> None:
    helix, c = client([Reply(200, connection()), Reply(200, {"connection": connection(status="revoked"), "upstreamRevoked": True})])
    assert c.status("conn/1") == connection()
    assert (helix.calls[0]["url"], helix.calls[0]["method"]) == (f"{HELIX}/v1/connections/conn%2F1", "GET")
    read = signed(helix.calls[0]["headers"][SIGNED_REQUEST_HEADER])
    assert read["typ"] == CONNECTION_READ_TYP and read["claims"]["aud"] == f"{HELIX}/v1/connections/conn%2F1"

    revoked = c.revoke("conn_1")
    assert revoked["upstreamRevoked"] is True and revoked["connection"]["status"] == "revoked"
    assert helix.calls[1]["method"] == "DELETE"
    assert signed(helix.calls[1]["headers"][SIGNED_REQUEST_HEADER])["typ"] == CONNECTION_REVOCATION_TYP


def test_get_token_runs_an_rfc_8693_exchange_with_the_resource_signed_in() -> None:
    helix, c = client([
        Reply(200, {"access_token": "gho_1", "issued_token_type": ACCESS_TOKEN_TYPE, "token_type": "Bearer", "scope": "repo:read:o/r repo:write:o/r", "expires_in": 3600}),
        Reply(200, {"access_token": "gho_2", "token_type": "Bearer"}),
    ])
    token = c.get_token(connection="conn_1", resource="https://api.github.com", scope=["repo:read:o/r"], grant="urn:uuid:grant-1")
    assert token == UpstreamToken(access_token="gho_1", token_type="Bearer", expires_in=3600, scopes=["repo:read:o/r", "repo:write:o/r"])
    # The token never shows in the object's repr.
    assert "gho_1" not in repr(token)
    call = helix.calls[0]
    assert (call["url"], call["method"], call["headers"]["content-type"]) == (f"{HELIX}/v1/token", "POST", "application/x-www-form-urlencoded")
    form = form_of(call)
    assert {k: form[k] for k in ("grant_type", "subject_token_type", "requested_token_type", "resource", "scope")} == {
        "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
        "subject_token_type": SIGNED_REQUEST_TOKEN_TYPE,
        "requested_token_type": ACCESS_TOKEN_TYPE,
        "resource": "https://api.github.com",
        "scope": "repo:read:o/r",
    }
    exchange = signed(form["subject_token"])
    assert exchange["typ"] == TOKEN_EXCHANGE_TYP
    assert {k: exchange["claims"][k] for k in ("aud", "connection", "resource", "grant")} == {
        "aud": f"{HELIX}/v1/token",
        "connection": "conn_1",
        "resource": "https://api.github.com",
        "grant": "urn:uuid:grant-1",
    }

    # By user and connector: GitHub's resource is the default; several scopes go space-separated.
    assert c.get_token(connector="github-app", app_user_id="user-42", label="work", scope=["repo:read:o/r", "repo:read:o/s"]) == UpstreamToken(
        access_token="gho_2", expires_in=None, scopes=[]
    )
    second = form_of(helix.calls[1])
    assert second["scope"] == "repo:read:o/r repo:read:o/s"
    claims = signed(second["subject_token"])["claims"]
    assert {k: claims[k] for k in ("connector", "appUserId", "label", "resource")} == {
        "connector": "github-app",
        "appUserId": "user-42",
        "label": "work",
        "resource": "https://api.github.com",
    }
    assert "grant" not in claims


def test_get_token_by_connection_id_with_no_resource_sends_none_so_helix_uses_the_connectors() -> None:
    helix, c = client([Reply(200, {"access_token": "ghs_1", "scope": "repo:read:o/r", "expires_in": True})])
    assert c.get_token(connection="conn_1", scope=["repo:read:o/r"]) == UpstreamToken(access_token="ghs_1", expires_in=None, scopes=["repo:read:o/r"])
    form = form_of(helix.calls[0])
    assert "resource" not in form
    assert form["grant_type"] == TOKEN_EXCHANGE_GRANT_TYPE and form["requested_token_type"] == ACCESS_TOKEN_TYPE
    claims = signed(form["subject_token"])["claims"]
    assert claims["connection"] == "conn_1" and claims["aud"] == f"{HELIX}/v1/token"
    assert "resource" not in claims


def test_get_token_needs_a_resource_for_a_connector_it_does_not_know_and_one_target() -> None:
    helix, c = client([])
    with pytest.raises(ConnectionFlowError) as refused:
        c.get_token(connector="slack", app_user_id="u", scope=["repo:read:o/r"])
    assert refused.value.reason == "connection_resource_required"
    with pytest.raises(ValueError, match="name the connection, or the connector"):
        c.get_token()
    with pytest.raises(ValueError, match="name the connection, or the connector"):
        c.get_token(connection="c", connector="github-app", app_user_id="u")
    assert helix.calls == []
    by_user, c2 = client([Reply(200, {"access_token": "t"})])
    c2.get_token(connector="github-app", user_ref="u", scope=["repo:read:o/r"])
    claims = signed(form_of(by_user.calls[0])["subject_token"])["claims"]
    assert "label" not in claims and claims["appUserId"] == "u"
    # A resource named for an unknown connector is used as given.
    named, c3 = client([Reply(200, {"access_token": "t"})])
    c3.get_token(connector="slack", app_user_id="u", resource="https://slack.com/api", scope=["repo:read:o/r"])
    assert form_of(named.calls[0])["resource"] == "https://slack.com/api"
    # An answer with no token is refused, never an empty token.
    _, c4 = client([Reply(200, None), Reply(200, {}), Reply(200, {"access_token": ""}), Reply(200, {"access_token": 7}), Reply(200, bad_json=True)])
    for _ in range(5):
        with pytest.raises(ConnectionFlowError) as missing:
            c4.get_token(connection="c", scope=["repo:read:o/r"])
        assert (missing.value.reason, missing.value.helix_code, missing.value.http_status) == ("connection_refused", None, 502)
        assert missing.value.message == "Helix answered the token request without an access token"


def test_carries_helixs_refusal_with_its_fix_link_from_either_shape() -> None:
    _, c = client([
        Reply(403, {"error": "connection_inactive", "error_description": "The connection is revoked", "error_uri": "https://app.helixid.dev/connections?tab=linked-accounts"}),
        Reply(403, {"error": {"code": "capability_missing", "message": "The agent has no github:repo:write", "fixUrl": "https://app.helixid.dev/agents/x/connectors?connector=github-app"}}),
        Reply(400, {"error": {"code": "invalid_scope", "message": "GitHub does not allow: admin:org"}}),
        Reply(502, bad_json=True),
        Reply(throws=OSError("ECONNREFUSED")),
    ])
    with pytest.raises(ConnectionFlowError) as first:
        c.get_token(connection="conn_1", resource="https://api.github.com", scope=["repo:read:o/r"])
    assert (first.value.reason, first.value.helix_code, first.value.message, first.value.http_status, first.value.fix_url) == (
        "connection_refused",
        "connection_inactive",
        "The connection is revoked",
        403,
        "https://app.helixid.dev/connections?tab=linked-accounts",
    )
    assert first.value.details == {"reason": "connection_refused", "helixCode": "connection_inactive", "fixUrl": "https://app.helixid.dev/connections?tab=linked-accounts"}
    assert first.value.code == "CONNECTION_FLOW_FAILED"
    with pytest.raises(ConnectionFlowError) as second:
        c.connect("github-app", ["repo:write:o/r"], "u")
    assert (second.value.helix_code, second.value.fix_url) == ("capability_missing", "https://app.helixid.dev/agents/x/connectors?connector=github-app")
    with pytest.raises(ConnectionFlowError) as third:
        c.connect("github-app", ["admin:org"], "u")
    assert (third.value.helix_code, third.value.message, third.value.fix_url) == ("invalid_scope", "GitHub does not allow: admin:org", None)
    with pytest.raises(ConnectionFlowError) as fourth:
        c.status("conn_1")
    assert (fourth.value.reason, fourth.value.helix_code, fourth.value.message) == ("connection_refused", None, "Helix answered HTTP 502")
    with pytest.raises(ConnectionFlowError) as fifth:
        c.status("conn_1")
    assert (fifth.value.reason, fifth.value.http_status, fifth.value.message) == ("connection_unreachable", 503, "Helix could not be reached: ECONNREFUSED")


def test_wait_until_active_polls_until_the_user_finishes() -> None:
    slept: List[float] = []
    helix, c = client([Reply(200, connection(status="pending")), Reply(200, connection(status="authorizing")), Reply(200, connection())], sleep=slept.append)
    assert c.wait_until_active("conn_1", interval_seconds=0.5)["status"] == "active"
    assert slept == [0.5, 0.5]
    assert len(helix.calls) == 3


def test_wait_until_active_takes_the_connect_result_already_connected_returns_at_once_a_link_is_polled() -> None:
    active = connection()
    helix, c = client([Reply(200, connection(status="pending")), Reply(200, active)], sleep=lambda seconds: None)
    assert c.wait_until_active({"outcome": "already_connected", "connection": active}) == active
    assert helix.calls == []
    link = {"outcome": "link_created", "connection": connection(id="conn/9", status="pending"), "authorizationUrl": "u", "expiresAt": "e"}
    assert c.wait_until_active(link)["status"] == "active"
    assert [call["url"] for call in helix.calls] == [f"{HELIX}/v1/connections/conn%2F9"] * 2


def test_wait_until_active_stops_on_a_decline_and_on_the_timeout() -> None:
    _, declined = client([Reply(200, connection(status="denied"))])
    with pytest.raises(ConnectionFlowError) as refused:
        declined.wait_until_active("conn_1")
    assert (refused.value.reason, refused.value.helix_code, refused.value.message) == ("connection_not_active", "denied", "The connection is denied")
    _, odd = client([Reply(200, {"id": "conn_1"})])
    with pytest.raises(ConnectionFlowError) as unknown:
        odd.wait_until_active("conn_1")
    assert unknown.value.helix_code is None

    now = [float(NOW)]

    def advance(seconds: float) -> None:
        now[0] += seconds

    _, slow = client([Reply(200, connection(status="pending")), Reply(200, connection(status="pending"))], clock=lambda: now[0], sleep=advance)
    with pytest.raises(ConnectionFlowError) as late:
        slow.wait_until_active("conn_1", timeout_seconds=1, interval_seconds=1)
    assert (late.value.reason, late.value.http_status) == ("connection_timeout", 408)


def test_uses_requests_and_a_real_timer_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    seen: List[str] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> Response:
        seen.append(url)
        return Response(Reply(200, connection(status="pending" if len(seen) == 1 else "active")))

    monkeypatch.setattr(requests, "request", fake_request)
    c = ConnectionsClient(HELIX, SIGNER)
    assert c.wait_until_active("conn_1", interval_seconds=0.001)["status"] == "active"
    assert seen == [f"{HELIX}/v1/connections/conn_1", f"{HELIX}/v1/connections/conn_1"]
    with pytest.raises(ValueError, match="helix_url"):
        ConnectionsClient("", SIGNER)


def test_list_signs_a_read_with_the_user_and_connector_in_the_claims() -> None:
    helix, c = client([Reply(200, {"connections": [connection()]}), Reply(200, {"connections": []}), Reply(200, {})])
    assert c.list("user-42") == [connection()]
    assert c.list("user-42", connector="github-app") == []
    assert c.list(user_ref="user-42") == []
    assert (helix.calls[0]["method"], helix.calls[0]["url"]) == ("GET", f"{HELIX}/v1/connections")
    first = signed(helix.calls[0]["headers"][SIGNED_REQUEST_HEADER])
    assert first["typ"] == CONNECTION_READ_TYP
    assert first["claims"]["appUserId"] == "user-42" and first["claims"]["aud"] == f"{HELIX}/v1/connections"
    assert "connector" not in first["claims"]
    assert signed(helix.calls[1]["headers"][SIGNED_REQUEST_HEADER])["claims"]["connector"] == "github-app"


def test_disconnect_revokes_by_id_or_signs_a_revocation_of_connector_and_user() -> None:
    revoked = {"connection": connection(status="revoked"), "upstreamRevoked": True}
    helix, c = client([Reply(200, revoked), Reply(200, revoked), Reply(200, revoked)])
    assert c.disconnect(connection="conn_1") == revoked
    assert (helix.calls[0]["method"], helix.calls[0]["url"]) == ("DELETE", f"{HELIX}/v1/connections/conn_1")
    c.disconnect(connector="github-app", app_user_id="user-42")
    c.disconnect(connector="github-app", app_user_id="user-42", label="work")
    assert (helix.calls[1]["method"], helix.calls[1]["url"]) == ("DELETE", f"{HELIX}/v1/connections")
    plain = signed(helix.calls[1]["headers"][SIGNED_REQUEST_HEADER])
    assert plain["typ"] == CONNECTION_REVOCATION_TYP
    assert {k: plain["claims"][k] for k in ("connector", "appUserId", "aud")} == {"connector": "github-app", "appUserId": "user-42", "aud": f"{HELIX}/v1/connections"}
    assert "label" not in plain["claims"]
    assert signed(helix.calls[2]["headers"][SIGNED_REQUEST_HEADER])["claims"]["label"] == "work"
    with pytest.raises(ValueError, match="name the connection, or the connector"):
        c.disconnect()


def test_repo_scope_builds_github_app_scopes_and_github_means_github_app() -> None:
    assert repo_scope("read", "harish/helix-demo") == "repo:read:harish/helix-demo"
    assert repo_scope("write", "o/r.x") == "repo:write:o/r.x"
    with pytest.raises(ConnectionFlowError, match="Not an owner/repo name: not-a-repo"):
        repo_scope("read", "not-a-repo")
    with pytest.raises(ConnectionFlowError, match="Access is read or write, not admin"):
        repo_scope("admin", "o/r")  # type: ignore[arg-type]
    # GitHub is Helix's GitHub App: no OAuth app entry.
    assert dict(CONNECTOR_RESOURCES) == {"github-app": "https://api.github.com"}
    with pytest.raises(TypeError):
        CONNECTOR_RESOURCES["github"] = "x"  # type: ignore[index]


def test_git_env_puts_the_token_in_a_per_command_header_for_git_and_gh_token_for_gh() -> None:
    env = git_env(UpstreamToken(access_token="ghs_abc"))
    assert env == {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + base64.b64encode(b"x-access-token:ghs_abc").decode("ascii"),
        "GIT_TERMINAL_PROMPT": "0",
        "GH_TOKEN": "ghs_abc",
    }
    assert git_env("ghs_abc") == env
    # Never in a URL.
    assert all("https://" not in value or key == "GIT_CONFIG_KEY_0" for key, value in env.items())
    for bad in ("", "  ", "a b", "a\nb", None):
        with pytest.raises(ValueError, match="git_env"):
            git_env(bad)  # type: ignore[arg-type]


def test_tools_list_connections_and_disconnect_connection_for_one_user_with_refusals_returned_to_the_model() -> None:
    helix, c = client([
        Reply(200, {"connections": [connection(), connection(account=None, status="pending", label="work", scopes=["repo:write:o/r"])]}),
        Reply(200, {"connections": []}),
        Reply(503, {"error": {"code": "unavailable", "message": "down"}}),
        Reply(200, {"connection": connection(status="revoked", account={"id": "7", "login": None}), "upstreamRevoked": True}),
        Reply(200, {
            "connection": connection(status="revoked"),
            "connections": [connection(status="revoked"), connection(status="revoked", scopes=["repo:write:o/r"])],
            "upstreamRevoked": False,
        }),
        Reply(404, {"error": {"code": "connection_not_found", "message": "No active connection matches"}}),
        Reply(throws=OSError("offline")),
        Reply(403, {"error": {"code": "agent_inactive", "message": "The agent is revoked", "fixUrl": "https://app.helixid.dev/agents/x"}}),
    ])
    list_tool, disconnect_tool, _ = tools(c, "user-42")
    assert (list_tool.name, disconnect_tool.name) == ("list_connections", "disconnect_connection")
    for tool in (list_tool, disconnect_tool):
        assert tool.input_schema["type"] == "object" and tool.input_schema["required"] == [] and tool.input_schema["additionalProperties"] is False
        assert tool.to_dict() == {"name": tool.name, "description": tool.description, "input_schema": tool.input_schema}
    assert "execute" not in repr(list_tool)

    assert list_tool.execute({}) == {
        "ok": True,
        "connections": [
            {"connector": "github-app", "label": "default", "account": "octocat", "status": "active", "scopes": ["repo:read:o/r"]},
            {"connector": "github-app", "label": "work", "account": None, "status": "pending", "scopes": ["repo:write:o/r"]},
        ],
    }
    assert list_tool(connector=" github-app ") == {"ok": True, "connections": []}
    claims = signed(helix.calls[1]["headers"][SIGNED_REQUEST_HEADER])["claims"]
    assert claims["appUserId"] == "user-42" and claims["connector"] == "github-app"
    assert list_tool.execute({}) == {"ok": False, "error": "unavailable", "message": "down"}

    assert disconnect_tool.execute({"connector": "github-app", "label": ""}) == {
        "ok": True,
        "disconnected": [{"connector": "github-app", "label": "default", "account": "7", "status": "revoked", "scopes": ["repo:read:o/r"]}],
        "upstreamRevoked": True,
    }
    assert "label" not in signed(helix.calls[3]["headers"][SIGNED_REQUEST_HEADER])["claims"]
    # Several grants at that service: every one revoked, all reported.
    several = disconnect_tool.execute({"connector": "github-app"})
    assert several["ok"] is True and [entry["scopes"] for entry in several["disconnected"]] == [["repo:read:o/r"], ["repo:write:o/r"]]
    assert several["upstreamRevoked"] is False
    assert disconnect_tool.execute({"connector": "github-app", "label": "work"}) == {"ok": False, "error": "connection_not_found", "message": "No active connection matches"}
    # Helix unreachable: no Helix code, the SDK's reason.
    assert disconnect_tool.execute({"connector": "github-app"})["error"] == "connection_unreachable"
    # A refusal with a fix link hands it on.
    assert disconnect_tool.execute({"connector": "github-app"}) == {"ok": False, "error": "agent_inactive", "message": "The agent is revoked", "fixUrl": "https://app.helixid.dev/agents/x"}


def test_disconnect_connection_with_no_service_named_disconnects_the_only_account_and_lists_several() -> None:
    read = connection(id="conn_r", scopes=["repo:read:o/r"])
    write = connection(id="conn_w", scopes=["repo:write:o/r"])
    helix, c = client([
        # One account (a read and a later write grant there, plus one still being linked): disconnected straight away.
        Reply(200, {"connections": [write, read, connection(connector="slack", status="pending")]}),
        Reply(200, {"connection": {**write, "status": "revoked"}, "connections": [{**write, "status": "revoked"}, {**read, "status": "revoked"}], "upstreamRevoked": True}),
        # Two accounts: nothing revoked, the model gets the list to ask from.
        Reply(200, {"connections": [read, connection(label="work", scopes=["repo:read:a/b"])]}),
        # Nothing connected.
        Reply(200, {"connections": [connection(status="pending")]}),
        # Helix unreachable while listing.
        Reply(503, {"error": {"code": "unavailable", "message": "down"}}),
    ])
    _, disconnect_tool, _ = tools(c, user_ref="user-42")

    gone = disconnect_tool.execute({})
    assert gone["ok"] is True and [entry["scopes"] for entry in gone["disconnected"]] == [["repo:write:o/r"], ["repo:read:o/r"]] and gone["upstreamRevoked"] is True
    claims = signed(helix.calls[1]["headers"][SIGNED_REQUEST_HEADER])["claims"]
    assert {k: claims[k] for k in ("appUserId", "connector", "label")} == {"appUserId": "user-42", "connector": "github-app", "label": "default"}

    assert disconnect_tool.execute({"connector": "  "}) == {
        "ok": False,
        "error": "connector_required",
        "message": "The user has several connected accounts: ask which one to disconnect",
        "connections": [
            {"connector": "github-app", "label": "default", "account": "octocat", "status": "active", "scopes": ["repo:read:o/r"]},
            {"connector": "github-app", "label": "work", "account": "octocat", "status": "active", "scopes": ["repo:read:a/b"]},
        ],
    }
    assert disconnect_tool.execute({}) == {"ok": False, "error": "connection_not_found", "message": "The user has nothing connected to disconnect"}
    assert disconnect_tool.execute({}) == {"ok": False, "error": "unavailable", "message": "down"}
    # Only lists and the one disconnect went out.
    assert [call["method"] for call in helix.calls] == ["GET", "DELETE", "GET", "GET", "GET"]


def test_disconnect_only_connection_is_the_same_rule_outside_the_tools() -> None:
    _, c = client([Reply(200, {"connections": [connection()]}), Reply(200, {"connection": connection(status="revoked"), "upstreamRevoked": True})])
    assert disconnect_only_connection(c, "user-42")["disconnected"][0]["status"] == "revoked"


def test_tools_rethrow_what_is_not_a_helix_refusal() -> None:
    class Broken(ConnectionsClient):
        def list(self, *args: Any, **kwargs: Any) -> Any:
            raise TypeError("bug")

        def disconnect(self, *args: Any, **kwargs: Any) -> Any:
            raise TypeError("bug")

    list_tool, disconnect_tool, _ = tools(Broken(HELIX, SIGNER, http=FakeHelix([])), "u")
    with pytest.raises(TypeError, match="bug"):
        list_tool.execute({})
    with pytest.raises(TypeError, match="bug"):
        disconnect_tool.execute({"connector": "github-app"})

    class BrokenConnect(ConnectionsClient):
        def connect(self, *args: Any, **kwargs: Any) -> Any:
            raise TypeError("bug")

    with pytest.raises(TypeError, match="bug"):
        tools(BrokenConnect(HELIX, SIGNER, http=FakeHelix([])), "u")[2].execute({"repository": "acme/api", "access": "read"})


class FailingSigner(Signer):
    """A signer whose signing call fails, as a Helix-held key does when Helix refuses or cannot be reached."""

    def __init__(self, error: BaseException) -> None:
        self.did = SIGNER.did
        self.kid = SIGNER.kid
        self.error = error

    def sign(self, data: bytes) -> bytes:
        raise self.error


def test_a_signing_failure_is_a_connection_error_and_nothing_is_sent() -> None:
    refused = CustodyApiError(401, "ACCESS_TOKEN_INVALID", "Invalid API key")
    helix = FakeHelix([])
    c = create_connections_client(HELIX, FailingSigner(refused), http=helix)
    with pytest.raises(ConnectionFlowError) as caught:
        c.get_token(connector="github-app", app_user_id="u", scope=["repo:read:o/r"])
    assert (caught.value.reason, caught.value.helix_code, caught.value.http_status) == (ConnectionReasons.REFUSED, "ACCESS_TOKEN_INVALID", 401)
    assert "Helix would not sign for the agent" in caught.value.message

    down = create_connections_client(HELIX, FailingSigner(ConnectionError("Connection refused")), http=helix)
    with pytest.raises(ConnectionFlowError) as caught:
        down.list("u")
    assert (caught.value.reason, caught.value.http_status) == (ConnectionReasons.SIGNING_FAILED, 503)
    assert "could not be signed: Connection refused" in caught.value.message
    assert helix.calls == []


def test_tools_return_a_signing_failure_to_the_model() -> None:
    refused = CustodyApiError(401, "ACCESS_TOKEN_INVALID", "Invalid API key")
    every = tools(create_connections_client(HELIX, FailingSigner(refused), http=FakeHelix([])), "u")
    answers = [every[0].execute({}), every[1].execute({"connector": "github-app"}), every[2].execute({"repository": "acme/api", "access": "read"})]
    assert [(a["ok"], a["error"]) for a in answers] == [(False, "ACCESS_TOKEN_INVALID")] * 3

    broken = tools(create_connections_client(HELIX, FailingSigner(OSError("network down")), http=FakeHelix([])), "u")
    assert broken[0].execute({}) == {"ok": False, "error": ConnectionReasons.SIGNING_FAILED, "message": "The agent's request could not be signed: network down"}


def test_every_connection_route_signs_user_ref_equal_to_app_user_id_for_an_older_helix() -> None:
    revoked = {"connection": connection(status="revoked"), "upstreamRevoked": True}
    link = {"outcome": "link_created", "connection": connection(status="pending"), "authorizationUrl": "x", "expiresAt": "y"}
    helix, c = client([Reply(201, link), Reply(200, {"access_token": "t"}), Reply(200, {"connections": []}), Reply(200, revoked)])
    c.connect("github-app", ["repo:read:o/r"], app_user_id="u_42")
    c.get_token(connector="github-app", app_user_id="u_42", scope=["repo:read:o/r"])
    c.list("u_42")
    c.disconnect(connector="github-app", app_user_id="u_42")
    both = {"appUserId": "u_42", "userRef": "u_42"}
    every = [
        signed(json.loads(helix.calls[0]["data"])["request"])["claims"],
        signed(form_of(helix.calls[1])["subject_token"])["claims"],
        signed(helix.calls[2]["headers"][SIGNED_REQUEST_HEADER])["claims"],
        signed(helix.calls[3]["headers"][SIGNED_REQUEST_HEADER])["claims"],
    ]
    assert [{k: claims[k] for k in both} for claims in every] == [both] * 4


def test_connect_reads_an_answer_with_no_outcome_as_link_created() -> None:
    old = {"connection": connection(status="pending"), "authorizationUrl": "https://helix/consent?t=x", "expiresAt": "y"}
    _, c = client([Reply(201, old), Reply(201, {"outcome": None, "connection": connection()}), Reply(201, bad_json=True)])
    assert c.connect("github-app", ["repo:read:o/r"], "u") == {**old, "outcome": "link_created"}
    assert c.connect("github-app", ["repo:read:o/r"], "u")["outcome"] == "link_created"
    assert c.connect("github-app", ["repo:read:o/r"], "u") == {"outcome": "link_created"}


def test_request_connection_gives_the_link_to_show_or_already_connected_and_never_a_token() -> None:
    link = f"{HELIX}/v1/connections/conn_1/consent?t=page-token"
    helix, c = client([
        Reply(201, {"outcome": "link_created", "connection": connection(status="pending", account=None), "authorizationUrl": link, "expiresAt": "2026-11-28T10:10:00.000Z"}),
        Reply(200, {"outcome": "link_reused", "connection": connection(id="conn_2", status="pending"), "authorizationUrl": link, "expiresAt": "2026-11-28T10:10:00.000Z"}),
        Reply(200, {"outcome": "already_connected", "connection": connection(id="conn_3")}),
        Reply(403, {"error": {"code": "capability_missing", "message": "The agent needs github:repo:write", "fixUrl": "https://app.helixid.dev/fix"}}),
    ])
    every = tools(c, "user-42")
    assert [tool.name for tool in every] == ["list_connections", "disconnect_connection", "request_connection"]
    request = every[2]
    assert request.input_schema == {
        "type": "object",
        "properties": {
            "repository": {"type": "string", "description": 'The GitHub repository, as owner/repo (e.g. "acme/api").'},
            "access": {"type": "string", "enum": ["read", "write"], "description": '"read" to clone and fetch, "write" to also push.'},
            "extras": {
                "type": "array",
                "items": {"type": "string", "enum": ["pulls", "issues:read", "issues:write", "checks", "workflows"]},
                "description": (
                    'More permissions in the same repository: "pulls" (open and update pull requests), "issues:read" or '
                    '"issues:write" (read, or open, edit and comment on issues), "checks" (see CI results), "workflows" '
                    '(change GitHub Actions workflow files; needs access "write"). Leave out for code only.'
                ),
            },
        },
        "required": ["repository", "access"],
        "additionalProperties": False,
    }
    assert request.description == (
        "Connect the user's GitHub to this agent through Helix for one repository: read (clone, fetch) or write (also push). "
        "Ask for write only when you need to push. "
        'Add extras only for what you need: "pulls" to open or update a pull request (with write to push its branch), '
        '"issues:read" to read issues or "issues:write" to open, edit or comment on them, "checks" to see CI results (checks '
        'and commit statuses), "workflows" to change .github/workflows files (needs write). '
        'When the answer has status "link", show authorizationUrl to the user, ask them to open it, approve on Helix and sign in '
        "at GitHub, and wait for them to say they are done before you use the repository; the link stops working at expiresAt. "
        "When the answer also has missingScopes, the user's current connection does not cover them: show the link the same way; "
        "approving it replaces the old connection. "
        'When the answer has status "already_connected", the user already connected it: carry on, there is nothing for them to do.'
    )

    assert request.execute({"repository": "acme/api", "access": "read"}) == {
        "ok": True,
        "status": "link",
        "authorizationUrl": link,
        "expiresAt": "2026-11-28T10:10:00.000Z",
        "connectionId": "conn_1",
    }
    sent = signed(json.loads(helix.calls[0]["data"])["request"])["claims"]
    assert {k: sent[k] for k in ("connector", "scopes", "appUserId", "userRef")} == {
        "connector": "github-app",
        "scopes": ["repo:read:acme/api"],
        "appUserId": "user-42",
        "userRef": "user-42",
    }
    assert "returnUrl" not in sent
    assert request(repository=" acme/api ", access="write") == {
        "ok": True,
        "status": "link",
        "authorizationUrl": link,
        "expiresAt": "2026-11-28T10:10:00.000Z",
        "connectionId": "conn_2",
    }
    assert signed(json.loads(helix.calls[1]["data"])["request"])["claims"]["scopes"] == ["repo:write:acme/api"]
    assert request.execute({"repository": "acme/api", "access": "read"}) == {"ok": True, "status": "already_connected", "connectionId": "conn_3"}
    assert request.execute({"repository": "acme/api", "access": "write"}) == {
        "ok": False,
        "error": "capability_missing",
        "message": "The agent needs github:repo:write",
        "fixUrl": "https://app.helixid.dev/fix",
    }
    assert len(helix.calls) == 4

    # Refused before anything is sent: no access, another access, no repository, not owner/repo.
    assert request.execute({"repository": "acme/api"}) == {"ok": False, "error": "invalid_request", "message": 'access is "read" or "write"'}
    assert request.execute({"repository": "acme/api", "access": "admin"}) == {"ok": False, "error": "invalid_request", "message": 'access is "read" or "write"'}
    assert request.execute({"access": "read"}) == {"ok": False, "error": "invalid_scope", "message": "Not an owner/repo name: "}
    assert request.execute({"repository": "nope", "access": "read"}) == {"ok": False, "error": "invalid_scope", "message": "Not an owner/repo name: nope"}
    assert len(helix.calls) == 4


def test_get_token_needs_a_scope_and_without_one_raises_scope_required_and_sends_nothing() -> None:
    helix, c = client([Reply(200, {"access_token": "t"})])
    targets: List[Dict[str, Any]] = [{"connection": "conn_1"}, {"connector": "github-app", "app_user_id": "u_42"}]
    for target in targets:
        for scope in (None, [], [""], ["  "], [7], "repo:read:o/r"):
            with pytest.raises(ConnectionFlowError) as refused:
                c.get_token(**target, scope=scope)  # type: ignore[arg-type]
            assert (refused.value.reason, refused.value.helix_code, refused.value.http_status, refused.value.message) == (
                "scope_required",
                None,
                400,
                "Name the scope, e.g. repo:read:owner/repo",
            )
        with pytest.raises(ConnectionFlowError, match="Name the scope"):
            c.get_token(**target)
    # Checked before an unknown connector's resource and a user conflict.
    with pytest.raises(ConnectionFlowError) as first:
        c.get_token(connector="slack", app_user_id="a", user_ref="b")
    assert first.value.reason == ConnectionReasons.SCOPE_REQUIRED == "scope_required"
    assert helix.calls == []
    c.get_token(connection="conn_1", scope=("repo:read:o/r",))
    assert form_of(helix.calls[0])["scope"] == "repo:read:o/r"



def test_github_scope_builds_every_kind_at_the_levels_it_takes_and_refuses_the_rest_before_anything_is_sent() -> None:
    assert github_scope("repo", "read", "acme/api") == "repo:read:acme/api" == repo_scope("read", "acme/api")
    assert github_scope("repo", "write", "acme/api") == "repo:write:acme/api"
    assert github_scope("pulls", "write", "acme/api") == "pulls:write:acme/api"
    assert github_scope("pulls", "read", "acme/api") == "pulls:read:acme/api"
    assert github_scope("issues", "read", "Acme/api.js") == "issues:read:Acme/api.js"
    assert github_scope("issues", "write", "acme/api") == "issues:write:acme/api"
    assert github_scope("checks", "read", "acme/api") == "checks:read:acme/api"
    assert github_scope("workflows", "write", "acme/api") == "workflows:write:acme/api"
    assert {kind: tuple(levels) for kind, levels in GITHUB_SCOPE_LEVELS.items()} == {
        "repo": ("read", "write"),
        "pulls": ("read", "write"),
        "issues": ("read", "write"),
        "checks": ("read",),
        "workflows": ("write",),
    }
    refused = [
        (("admin", "write", "acme/api"), "Not a GitHub permission: admin (repo, pulls, issues, checks or workflows)"),
        ((None, "read", "acme/api"), "Not a GitHub permission: None (repo, pulls, issues, checks or workflows)"),
        (("checks", "write", "acme/api"), "checks is read only, not write"),
        (("workflows", "read", "acme/api"), "workflows is write only, not read"),
        (("pulls", "admin", "acme/api"), "pulls is read or write, not admin"),
        (("issues", "write", "not-a-repo"), "Not an owner/repo name: not-a-repo"),
        (("pulls", "write", 7), "Not an owner/repo name: 7"),
    ]
    for arguments, message in refused:
        with pytest.raises(ConnectionFlowError) as error:
            github_scope(*arguments)  # type: ignore[arg-type]
        assert (error.value.reason, error.value.helix_code, error.value.http_status, error.value.message) == ("connection_refused", "invalid_scope", 400, message)
    assert kyaos.connections.github_scope is github_scope


def test_get_token_sends_scopes_of_any_kind_as_asked() -> None:
    helix, c = client([Reply(200, {"access_token": "ghs_x", "scope": "repo:write:acme/api pulls:write:acme/api", "expires_in": 3600})])
    token = c.get_token(connection="conn_1", scope=[repo_scope("write", "acme/api"), github_scope("pulls", "write", "acme/api")])
    assert form_of(helix.calls[0])["scope"] == "repo:write:acme/api pulls:write:acme/api"
    assert token.scopes == ["repo:write:acme/api", "pulls:write:acme/api"]


def test_an_app_installation_missing_a_permission_is_a_refusal_with_the_installation_settings_as_its_fix_link() -> None:
    fix = "https://github.com/organizations/acme/settings/installations/42"
    message = "The HelixID GitHub App on acme has not been given pull requests yet: the account owner accepts the new permission on GitHub"
    _, c = client([
        Reply(403, {"error": "upstream_permission_missing", "error_description": message, "error_uri": fix}),
        Reply(403, {"error": "upstream_permission_missing", "error_description": message, "error_uri": fix}),
    ])
    with pytest.raises(ConnectionFlowError) as refused:
        c.get_token(connection="conn_1", scope=["pulls:write:acme/api"])
    assert (refused.value.reason, refused.value.helix_code, refused.value.http_status, refused.value.message, refused.value.fix_url) == (
        "connection_refused",
        "upstream_permission_missing",
        403,
        message,
        fix,
    )
    assert refused.value.details == {"reason": "connection_refused", "helixCode": "upstream_permission_missing", "fixUrl": fix}

    # Through the tools it reaches the model with its fix link, as every refusal does.
    from helix_sdk.connections import _refused

    with pytest.raises(ConnectionFlowError) as again:
        c.get_token(connector="github-app", app_user_id="u_42", scope=["pulls:write:acme/api"])
    assert _refused(again.value) == {"ok": False, "error": "upstream_permission_missing", "message": message, "fixUrl": fix}


def test_connect_names_the_connection_a_link_replaces_and_the_scopes_it_does_not_cover() -> None:
    link = f"{HELIX}/v1/connections/conn_2/consent?t=page-token"
    asked = ["repo:write:acme/api", "pulls:write:acme/api"]
    replacing = {
        "outcome": "link_created",
        "connection": connection(id="conn_2", status="pending", account=None),
        "authorizationUrl": link,
        "expiresAt": "2026-12-17T10:10:00.000Z",
        "missingScopes": ["pulls:write:acme/api"],
        "replaces": "conn_1",
    }
    helix, c = client([
        Reply(201, replacing),
        Reply(200, {**replacing, "outcome": "link_reused"}),
        Reply(201, {"outcome": "link_created", "connection": connection(status="pending"), "authorizationUrl": link, "expiresAt": "e"}),
        Reply(200, {"outcome": "already_connected", "connection": connection(), "missingScopes": ["x"], "replaces": "conn_0"}),
        Reply(201, {"outcome": "link_created", "connection": connection(status="pending"), "missingScopes": ["pulls:write:acme/api", 7], "replaces": None}),
    ])
    first = c.connect("github-app", asked, "u_42")
    assert (first["outcome"], first["missing_scopes"], first["replaces"], first["missingScopes"]) == ("link_created", ["pulls:write:acme/api"], "conn_1", ["pulls:write:acme/api"])
    assert signed(json.loads(helix.calls[0]["data"])["request"])["claims"]["scopes"] == asked
    reused = c.connect("github-app", asked, "u_42")
    assert (reused["outcome"], reused["missing_scopes"], reused["replaces"]) == ("link_reused", ["pulls:write:acme/api"], "conn_1")
    # A plain link, an older Helix's included, has neither.
    plain = c.connect("github-app", asked, "u_42")
    assert "missing_scopes" not in plain and "replaces" not in plain
    # Only a link replaces; already connected never does.
    assert "missing_scopes" not in c.connect("github-app", asked, "u_42")
    odd = c.connect("github-app", asked, "u_42")
    assert odd["missing_scopes"] == ["pulls:write:acme/api"] and "replaces" not in odd


def test_request_connection_asks_for_extras_in_the_same_repository_and_says_when_the_link_replaces_a_connection() -> None:
    link = f"{HELIX}/v1/connections/conn_2/consent?t=page-token"
    plain = {"outcome": "link_created", "connection": connection(id="conn_2", status="pending"), "authorizationUrl": link, "expiresAt": "soon"}
    replacing = {**plain, "missingScopes": ["pulls:write:acme/api", "checks:read:acme/api"], "replaces": "conn_1"}
    helix, c = client([Reply(201, replacing), Reply(201, plain), Reply(201, plain), Reply(201, plain)])
    request = tools(c, "user-42")[2]

    assert request.execute({"repository": "acme/api", "access": "write", "extras": ["pulls", "checks"]}) == {
        "ok": True,
        "status": "link",
        "authorizationUrl": link,
        "expiresAt": "soon",
        "connectionId": "conn_2",
        "missingScopes": ["pulls:write:acme/api", "checks:read:acme/api"],
        "message": (
            "The current connection does not cover: open and update pull requests in acme/api; see CI results (checks and "
            "commit statuses) in acme/api. Show the user this link to approve; the old connection is replaced when they do."
        ),
    }
    assert signed(json.loads(helix.calls[0]["data"])["request"])["claims"]["scopes"] == ["repo:write:acme/api", "pulls:write:acme/api", "checks:read:acme/api"]

    # Every extra maps to its scope, repeats once, in the order asked; with no replacement, no message.
    answer = request(repository="acme/api", access="write", extras=["workflows", " issues:write ", "workflows", "pulls"])
    assert "message" not in answer and "missingScopes" not in answer
    assert signed(json.loads(helix.calls[1]["data"])["request"])["claims"]["scopes"] == [
        "repo:write:acme/api",
        "workflows:write:acme/api",
        "issues:write:acme/api",
        "pulls:write:acme/api",
    ]
    request.execute({"repository": "acme/api", "access": "read", "extras": ["issues:read"]})
    assert signed(json.loads(helix.calls[2]["data"])["request"])["claims"]["scopes"] == ["repo:read:acme/api", "issues:read:acme/api"]
    request.execute({"repository": "acme/api", "access": "read", "extras": []})
    assert signed(json.loads(helix.calls[3]["data"])["request"])["claims"]["scopes"] == ["repo:read:acme/api"]
    assert len(helix.calls) == 4

    # Refused before anything is sent.
    listed = '"pulls", "issues:read", "issues:write", "checks", "workflows"'
    refusals = [
        ({"extras": ["admin"]}, f'extras is a list of {listed}, not "admin"'),
        ({"extras": ["pulls", 7]}, f"extras is a list of {listed}, not 7"),
        ({"extras": [None]}, f"extras is a list of {listed}, not null"),
        ({"extras": "pulls"}, f'extras is a list of {listed}, not "pulls"'),
        ({"extras": ["issues:read", "issues:write"]}, 'Ask for "issues:read" or "issues:write", not both'),
        ({"extras": ["workflows"], "access": "read"}, '"workflows" needs access "write": workflow files are pushed as code'),
    ]
    for extra, message in refusals:
        arguments = {"repository": "acme/api", "access": "write", **extra}
        assert request.execute(arguments) == {"ok": False, "error": "invalid_request", "message": message}
    assert request.execute({"repository": "nope", "access": "write", "extras": ["pulls"]}) == {"ok": False, "error": "invalid_scope", "message": "Not an owner/repo name: nope"}
    assert len(helix.calls) == 4


def test_scopes_in_words_reads_as_the_consent_page_and_leaves_one_it_does_not_know_as_it_is() -> None:
    from helix_sdk.connections import _scope_words, _scopes_in_words

    assert [_scope_words(f"{pair}:o/r") for pair in ("repo:read", "repo:write", "pulls:read", "pulls:write", "issues:read", "issues:write", "checks:read", "workflows:write")] == [
        "Read code in o/r (clone and fetch, no push)",
        "Read and push code in o/r",
        "Read pull requests in o/r",
        "Open and update pull requests in o/r",
        "Read issues in o/r",
        "Open, edit and comment on issues in o/r",
        "See CI results (checks and commit statuses) in o/r",
        "Change GitHub Actions workflow files in o/r",
    ]
    assert _scopes_in_words(["issues:read:o/r", "admin:org", "pulls:write"]) == "read issues in o/r; admin:org; pulls:write"
