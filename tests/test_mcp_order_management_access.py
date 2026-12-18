# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The three ways in beside KYA-OS in the Python sample (parity with the JS sample's access tests): HelixID OAuth (and
this service's /oauth/login), this service's own API keys, and the tools only verified agents may call, from the
environment and over HTTP."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("mcp")
pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from helix_sdk.crypto.jws import EnvSigner  # noqa: E402
from helix_sdk.keys import derive_public_key, generate_key_pair  # noqa: E402
from helix_mcp_middleware import (  # noqa: E402
    HELIX_AUTHORIZATION_PARAM,
    AuthResult,
    LegacyCredential,
    LegacyPrincipal,
    MCPMiddlewareOptions,
    create_helix_oauth_login,
)
from mcp_order_management import __main__ as entry  # noqa: E402
from mcp_order_management.access_env import (  # noqa: E402
    ACCESS_VARIABLES,
    OAUTH_LOGIN_PATH,
    AccessSettings,
    CredentialsRequiredSettings,
    HelixOAuthSettings,
    credentials_required_options,
    describe_access,
    legacy_from_settings,
    read_access_settings,
)
from mcp_order_management.app import create_order_app  # noqa: E402
from mcp_order_management.consent_login import ConsentLogin  # noqa: E402
from mcp_order_management.orders import TOOL_SCOPES, create_order_store  # noqa: E402

TOOLS = list(TOOL_SCOPES)
KEY = "demo-legacy-key-0123456789"
KEYS = json.dumps({KEY: {"principal": "acme", "scopes": ["orders:read", "orders:admin"], "label": "Acme prod"}})
JSON_HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}


# ── read_access_settings ─────────────────────────────────────────────────────


def test_reads_nothing_when_nothing_is_set() -> None:
    assert read_access_settings({}, TOOLS) == AccessSettings()
    assert "HELIX_OAUTH_URL" in ACCESS_VARIABLES


def test_reads_helix_oauth_its_sign_in_users_and_branding() -> None:
    env = {"HELIX_OAUTH_URL": "http://127.0.0.1:3680/", "HELIX_OAUTH_LOGIN_USERS": "ada:pw-a, bob:pw:b", "HELIX_OAUTH_SERVICE_NAME": "Orders"}
    assert read_access_settings(env, TOOLS) == AccessSettings(
        helix_oauth=HelixOAuthSettings(helix_url="http://127.0.0.1:3680", users={"ada": "pw-a", "bob": "pw:b"}, service_name="Orders")
    )
    assert read_access_settings({"HELIX_OAUTH_URL": "https://helix.example"}, TOOLS) == AccessSettings(helix_oauth=HelixOAuthSettings(helix_url="https://helix.example"))


def test_reads_the_keys_as_digests_and_the_tools_only_verified_agents_may_call() -> None:
    settings = read_access_settings(
        {
            "LEGACY_API_KEYS": KEYS,
            "LEGACY_API_KEY_HEADER": "Authorization",
            "CREDENTIALS_REQUIRED_TOOLS": "refund_order",
            "UPGRADE_MESSAGE": "Use HelixID",
            "UPGRADE_URL": "https://orders.example/agents",
        },
        TOOLS,
    )
    assert settings.legacy is not None and settings.legacy.header == "authorization"
    digest = next(iter(settings.legacy.keys))
    assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
    assert KEY not in repr(settings)
    assert settings.credentials_required == CredentialsRequiredSettings(all=False, tools=("refund_order",))
    assert settings.upgrade == {"message": "Use HelixID", "url": "https://orders.example/agents"}
    assert read_access_settings({"CREDENTIALS_REQUIRED_TOOLS": "*"}, TOOLS).credentials_required == CredentialsRequiredSettings(all=True)
    legacy = read_access_settings({"LEGACY_API_KEYS": KEYS}, TOOLS).legacy
    assert legacy is not None and legacy.header == "x-api-key"


@pytest.mark.parametrize(
    "env, message",
    [
        ({"HELIX_OAUTH_URL": "not a url"}, "HELIX_OAUTH_URL: not a url is not a URL"),
        ({"HELIX_OAUTH_URL": "ftp://helix.example"}, "must be http"),
        ({"HELIX_OAUTH_LOGIN_USERS": "ada:pw"}, "HELIX_OAUTH_LOGIN_USERS needs HELIX_OAUTH_URL"),
        ({"HELIX_OAUTH_SERVICE_NAME": "Orders"}, "needs HELIX_OAUTH_URL"),
        ({"HELIX_OAUTH_URL": "https://helix.example", "HELIX_OAUTH_LOGIN_USERS": "ada"}, "ada is not name:password"),
        ({"HELIX_OAUTH_URL": "https://helix.example", "HELIX_OAUTH_LOGIN_USERS": " , "}, "names no user"),
        ({"LEGACY_API_KEYS": "{"}, "not valid JSON"),
        ({"LEGACY_API_KEYS": "[]"}, "must be a JSON object"),
        ({"LEGACY_API_KEYS": "{}"}, "names no key"),
        ({"LEGACY_API_KEYS": json.dumps({"short": {"principal": "a"}})}, "at least 16 characters"),
        ({"LEGACY_API_KEYS": json.dumps({KEY: "acme"})}, r"expected \{ principal"),
        ({"LEGACY_API_KEYS": json.dumps({KEY: {"principal": ""}})}, "principal must be"),
        ({"LEGACY_API_KEYS": json.dumps({KEY: {"principal": "a", "scopes": "orders:read"}})}, "scopes must be a list"),
        ({"LEGACY_API_KEYS": json.dumps({KEY: {"principal": "a", "label": 1}})}, "label must be text"),
        ({"LEGACY_API_KEYS": json.dumps({KEY: {"principal": "a", "role": "x"}})}, r"unknown key\(s\) role"),
        ({"LEGACY_API_KEYS": KEYS, "LEGACY_API_KEY_HEADER": "x api key"}, "not a header name"),
        ({"LEGACY_API_KEY_HEADER": "x-api-key"}, "needs LEGACY_API_KEYS"),
        ({"CREDENTIALS_REQUIRED_TOOLS": "refund_order,delete_everything"}, "no such tool delete_everything"),
        ({"UPGRADE_MESSAGE": "x"}, "UPGRADE_MESSAGE needs CREDENTIALS_REQUIRED_TOOLS"),
        ({"CREDENTIALS_REQUIRED_TOOLS": "*", "UPGRADE_URL": "mailto:x@example.com"}, "UPGRADE_URL"),
    ],
)
def test_refuses_malformed_settings(env: Dict[str, str], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        read_access_settings(env, TOOLS)


def test_builds_the_gate_options_keys_by_digest_and_marked_tools_merged() -> None:
    settings = read_access_settings({"LEGACY_API_KEYS": KEYS, "CREDENTIALS_REQUIRED_TOOLS": "refund_order", "UPGRADE_MESSAGE": "Use HelixID"}, TOOLS)
    assert settings.legacy is not None
    legacy = legacy_from_settings(settings.legacy)
    assert legacy.headers == ["x-api-key"]
    assert legacy.validate(LegacyCredential(header="x-api-key", value=KEY)) == LegacyPrincipal(
        principal_id="acme", scopes=["orders:read", "orders:admin"], label="Acme prod"
    )
    assert legacy.validate(LegacyCredential(header="x-api-key", value=f"{KEY}x")) is None
    assert credentials_required_options({"lookup_order": {"minimum_level": "L2"}}, settings) == {
        "tools": {"lookup_order": {"minimum_level": "L2"}, "refund_order": {"credentials_required": True}},
        "upgrade": {"message": "Use HelixID"},
    }
    assert credentials_required_options(None, AccessSettings(credentials_required=CredentialsRequiredSettings(all=True))) == {"credentials_required": True}
    assert credentials_required_options({"a": {}}, AccessSettings()) == {}
    assert credentials_required_options(None, AccessSettings()) == {}


def test_describes_what_is_on() -> None:
    assert describe_access(AccessSettings()) == {
        "helix_oauth": "off (set HELIX_OAUTH_URL)",
        "legacy": "off (set LEGACY_API_KEYS)",
        "credentials_required": "off (set CREDENTIALS_REQUIRED_TOOLS)",
    }
    on = read_access_settings(
        {"HELIX_OAUTH_URL": "https://helix.example", "HELIX_OAUTH_LOGIN_USERS": "ada:pw", "LEGACY_API_KEYS": KEYS, "CREDENTIALS_REQUIRED_TOOLS": "refund_order"}, TOOLS
    )
    assert describe_access(on) == {
        "helix_oauth": f"tokens from https://helix.example, sign-in at {OAUTH_LOGIN_PATH} for 1 demo user",
        "legacy": "1 key in x-api-key",
        "credentials_required": "refund_order: verified agents only",
    }
    two = read_access_settings({"HELIX_OAUTH_URL": "https://h", "HELIX_OAUTH_LOGIN_USERS": "a:1,b:2", "LEGACY_API_KEYS": json.dumps({KEY: {"principal": "a"}, KEY + "2": {"principal": "b"}})}, TOOLS)
    assert describe_access(two)["helix_oauth"].endswith("for 2 demo users") and describe_access(two)["legacy"] == "2 keys in x-api-key"
    bare = describe_access(AccessSettings(helix_oauth=HelixOAuthSettings(helix_url="https://h"), credentials_required=CredentialsRequiredSettings(all=True)))
    assert bare["helix_oauth"] == "tokens from https://h, no sign-in page (set HELIX_OAUTH_LOGIN_USERS)"
    assert bare["credentials_required"] == "every tool: verified agents only"


# ── /oauth/login ─────────────────────────────────────────────────────────────

HELIX = "http://127.0.0.1:3680"
SERVICE = "did:web:orders.example"
SERVICE_KEY = generate_key_pair().private_key


def _decode(segment: str) -> Dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def oauth_login_client() -> TestClient:
    helix_login = create_helix_oauth_login(HELIX, SERVICE, EnvSigner(did=SERVICE, env_var="K", env={"K": SERVICE_KEY}))
    login = ConsentLogin(
        {"ada": "pw-a"},
        lambda authorization_id, username: helix_login.complete(authorization_id, username).url,
        path=OAUTH_LOGIN_PATH,
        post_path=OAUTH_LOGIN_PATH,
        param=HELIX_AUTHORIZATION_PARAM,
        cookie="order_oauth_session",
        intro="Sign in to connect your app to your orders.",
    )
    assert login.paths == (OAUTH_LOGIN_PATH,)
    app = create_order_app("http://testserver/mcp", MCPMiddlewareOptions(validate_oauth_token=lambda token: {"sub": "x", "scopes": []}), oauth_login=login)
    return TestClient(app, follow_redirects=False)


def test_oauth_login_signs_the_user_in_and_sends_the_browser_back_to_helix_with_a_signed_assertion() -> None:
    with oauth_login_client() as http:
        form = http.get(f"{OAUTH_LOGIN_PATH}?{HELIX_AUTHORIZATION_PARAM}=az-1")
        assert form.status_code == 200
        assert "Sign in to connect your app to your orders." in form.text
        assert f'action="{OAUTH_LOGIN_PATH}"' in form.text
        assert 'name="start" value="az-1"' in form.text

        signed_in = http.post(OAUTH_LOGIN_PATH, data={"start": "az-1", "username": "ada", "password": "pw-a"})
        assert signed_in.status_code == 303
        assert signed_in.headers["set-cookie"].startswith("order_oauth_session=")
        target = urlsplit(signed_in.headers["location"])
        assert f"{target.scheme}://{target.netloc}{target.path}" == f"{HELIX}/oauth/authorize/login"
        assertion = parse_qs(target.query)["assertion"][0]
        head, body, signature = assertion.split(".")
        public = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(derive_public_key(SERVICE_KEY)))
        public.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)), f"{head}.{body}".encode())
        claims = _decode(body)
        assert (claims["iss"], claims["aud"], claims["authorizationId"], claims["serviceUserId"]) == (SERVICE, f"{HELIX}/oauth/authorize/login", "az-1", "ada")

        # Signed in already (the client keeps the cookie): the next authorization goes straight back to Helix.
        again = http.get(f"{OAUTH_LOGIN_PATH}?{HELIX_AUTHORIZATION_PARAM}=az-2")
        assert again.status_code == 303
        assert again.headers["location"].startswith(f"{HELIX}/oauth/authorize/login?assertion=")
        # The consent page is not mounted here.
        assert http.get("/consent?start=s1").status_code == 404


def test_oauth_login_refuses_a_wrong_password_and_a_link_naming_no_authorization() -> None:
    with oauth_login_client() as http:
        assert http.post(OAUTH_LOGIN_PATH, data={"start": "az-1", "username": "ada", "password": "nope"}).status_code == 401
        assert http.post(OAUTH_LOGIN_PATH, data={"start": "", "username": "ada", "password": "pw-a"}).status_code == 410


def test_the_sample_builds_its_oauth_login_from_the_environment() -> None:
    access = read_access_settings({"HELIX_OAUTH_URL": HELIX, "HELIX_OAUTH_LOGIN_USERS": "ada:pw-a", "HELIX_OAUTH_SERVICE_NAME": "Orders"}, TOOLS)
    page = entry.oauth_login_from_env(access, SERVICE, {"SERVICE_SIGNING_KEY": SERVICE_KEY})
    assert isinstance(page, ConsentLogin) and page.paths == (OAUTH_LOGIN_PATH,)
    app = create_order_app("http://testserver/mcp", MCPMiddlewareOptions(validate_oauth_token=lambda token: {"sub": "x", "scopes": []}), oauth_login=page)
    with TestClient(app, follow_redirects=False) as http:
        assert "Orders" in http.get(f"{OAUTH_LOGIN_PATH}?{HELIX_AUTHORIZATION_PARAM}=az-1").text
        refused = http.post(OAUTH_LOGIN_PATH, data={"start": "", "username": "ada", "password": "pw-a"})
        assert refused.status_code == 410 and "names no authorization" in refused.text
        assert http.post(OAUTH_LOGIN_PATH, data={"start": "az-1", "username": "ada", "password": "pw-a"}).status_code == 303
    # Off without the users; the assertion needs the service's DID and key.
    assert entry.oauth_login_from_env(read_access_settings({"HELIX_OAUTH_URL": HELIX}, TOOLS), SERVICE, {}) is None
    assert entry.oauth_login_from_env(AccessSettings(), SERVICE, {}) is None
    with pytest.raises(SystemExit):
        entry.oauth_login_from_env(access, None, {"SERVICE_SIGNING_KEY": SERVICE_KEY})
    with pytest.raises(SystemExit):
        entry.oauth_login_from_env(access, SERVICE, {})


# ── the order server with every way in ───────────────────────────────────────

AS = "https://helix.example"
AGENT_DID = "did:web:helix.example:agents:a1"


def every_way_in() -> TestClient:
    def validate(token: str) -> AuthResult:
        # Stands in for both authorization servers: `helix` acts for a Helix-held agent, `third` does not.
        if token == "helix":
            return AuthResult(sub="sha256:u", scopes=["orders:read", "orders:admin"], auth_method="helix-oauth", actor=AGENT_DID, issuer=AS)
        return AuthResult(sub="user-3", scopes=["orders:read", "orders:admin"])

    settings = read_access_settings({"LEGACY_API_KEYS": KEYS, "CREDENTIALS_REQUIRED_TOOLS": "refund_order", "UPGRADE_MESSAGE": "Refunds need a HelixID agent"}, TOOLS)
    assert settings.legacy is not None
    auth = MCPMiddlewareOptions(validate_oauth_token=validate, legacy=legacy_from_settings(settings.legacy), **credentials_required_options(None, settings))
    return TestClient(create_order_app("http://localhost/mcp", auth, authorization_servers=[AS], store=create_order_store()), base_url="http://localhost")


def call(http: TestClient, name: str, headers: Dict[str, str]) -> Any:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {"orderId": "ORD-1001", "reason": "damaged"}}}
    return http.post("/mcp", json=body, headers={**JSON_HEADERS, **headers})


def test_the_legacy_key_looks_an_order_up_and_is_sent_to_helixid_for_a_refund() -> None:
    with every_way_in() as http:
        assert call(http, "lookup_order", {"x-api-key": KEY}).status_code == 200
        refused = call(http, "refund_order", {"x-api-key": KEY})
        assert refused.status_code == 401
        assert 'error="insufficient_user_authentication"' in refused.headers["www-authenticate"]
        body = refused.json()
        assert body["error"] == "insufficient_user_authentication"
        assert body["upgrade"] == {"message": "Refunds need a HelixID agent", "authorization_servers": [AS]}
        assert call(http, "lookup_order", {"x-api-key": "not-a-key-at-all-0000"}).status_code == 401


def test_refunds_for_a_helixid_oauth_agent_not_for_a_third_party_token() -> None:
    with every_way_in() as http:
        assert call(http, "refund_order", {"authorization": "Bearer helix"}).status_code == 200
        assert call(http, "refund_order", {"authorization": "Bearer third"}).status_code == 401


# ── main() ───────────────────────────────────────────────────────────────────


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(entry.os.environ):
        if name.startswith(("KYAOS_", "OAUTH_", "HELIX_", "SERVICE_", "AUDIT_", "LEGACY_", "UPGRADE_")) or name in (
            "DEMO_MODE", "PORT", "HOST", "MCP_RESOURCE", "CREDENTIALS_REQUIRED_TOOLS", "PUBLIC_ORIGIN", "WELL_KNOWN_MCP",
        ):
            monkeypatch.delenv(name, raising=False)


def _run_main(monkeypatch: pytest.MonkeyPatch, env: Dict[str, str], captured: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {} if captured is None else captured
    monkeypatch.setattr(entry.uvicorn, "run", lambda app, **kw: result.update(app=app))
    monkeypatch.setattr(entry, "create_order_app", lambda resource, auth, **kw: result.update(auth=auth, **kw) or object())
    _clean_env(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    entry.main()
    return result


def test_main_wires_helix_oauth_legacy_keys_and_credentials_required(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    captured = _run_main(
        monkeypatch,
        {
            "SERVICE_DID": SERVICE,
            "SERVICE_SIGNING_KEY": SERVICE_KEY,
            "HELIX_OAUTH_URL": f"{HELIX}/",
            "HELIX_OAUTH_LOGIN_USERS": "ada:pw-a",
            "LEGACY_API_KEYS": KEYS,
            "CREDENTIALS_REQUIRED_TOOLS": "refund_order",
            "UPGRADE_MESSAGE": "Refunds need a HelixID agent",
            "WELL_KNOWN_MCP": "0",
        },
    )
    auth = captured["auth"]
    assert [issuer.issuer for issuer in auth.oauth] == [HELIX] and auth.oauth[0].auth_method == "helix-oauth"
    assert captured["authorization_servers"] == [HELIX]
    assert auth.legacy is not None and auth.legacy.headers == ["x-api-key"]
    assert auth.tools["refund_order"]["credentials_required"] is True and auth.upgrade == {"message": "Refunds need a HelixID agent"}
    assert isinstance(captured["oauth_login"], ConsentLogin)
    out = capsys.readouterr().out
    assert f"HelixID OAuth: tokens from {HELIX}, sign-in at /oauth/login for 1 demo user" in out
    assert "Legacy keys: 1 key in x-api-key" in out and "Credentials required: refund_order: verified agents only" in out


def test_main_runs_on_legacy_keys_alone_and_says_what_is_off(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    captured = _run_main(monkeypatch, {"LEGACY_API_KEYS": KEYS})
    assert captured["auth"].legacy is not None and captured["auth"].oauth is None and captured["oauth_login"] is None
    out = capsys.readouterr().out
    assert "HelixID OAuth: off (set HELIX_OAUTH_URL)" in out and "Credentials required: off" in out


@pytest.mark.parametrize(
    "env, message",
    [
        ({"LEGACY_API_KEY_HEADER": "x-api-key", "LEGACY_API_KEYS": ""}, "needs LEGACY_API_KEYS"),
        ({"DEMO_MODE": "1", "HELIX_OAUTH_URL": HELIX}, "HELIX_OAUTH_URL, not both"),
        ({}, "LEGACY_API_KEYS, or DEMO_MODE=1"),
        ({"LEGACY_API_KEYS": KEYS, "CREDENTIALS_REQUIRED_TOOLS": "refund_order"}, "set SERVICE_DID (KYA-OS) or HELIX_OAUTH_URL"),
        ({"HELIX_OAUTH_URL": HELIX, "HELIX_OAUTH_LOGIN_USERS": "ada:pw"}, "needs SERVICE_DID and SERVICE_SIGNING_KEY"),
    ],
)
def test_main_refuses_settings_that_cannot_work(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, env: Dict[str, str], message: str) -> None:
    with pytest.raises(SystemExit):
        _run_main(monkeypatch, env)
    assert message in capsys.readouterr().err
