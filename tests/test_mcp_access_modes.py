# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""Three ways in, one principal (parity with helix-sdk-js's access-modes, credentials-required and helix-oauth-login
tests): HelixID OAuth (helix_oauth), a third-party authorization server and the provider's own keys (legacy), beside
KYA-OS, each normalized to a HelixPrincipal and audited with ``auth:<method>``; "credentials required" with its 401
upgrade challenge; and the login assertion a provider signs for HelixID's OAuth sign-in."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from helix_sdk import consent as consent_api
from helix_sdk.audit import MemoryAuditSink
from helix_sdk.crypto.jws import EnvSigner
from helix_sdk.keys import derive_public_key, generate_key_pair
from helix_mcp_middleware import (
    CREDENTIALS_REQUIRED_REASON,
    DEFAULT_UPGRADE_MESSAGE,
    HELIX_AUTHORIZATION_PARAM,
    AuthResult,
    CredentialsRequiredError,
    HelixPrincipal,
    LegacyAuthOptions,
    LegacyCredential,
    LegacyIdentity,
    LegacyPrincipal,
    MCPMiddlewareOptions,
    OAuthIssuerOptions,
    async_helixid_mcp_middleware,
    auth_verification_code,
    create_helix_oauth_login,
    create_mcp_audit_trail,
    create_oauth_validator,
    credentials_required_for,
    helix_oauth,
    helixid_mcp_middleware,
    principal_dict,
    principal_of,
    to_http_error_response,
)
from mcp_proof_helpers import fixture_verifier_options, make_agent, proof_meta

HELIX = "https://helix.example"
RESOURCE = "https://orders.example/mcp"
AGENT_DID = "did:web:helix.example:agents:a1"
SERVICE = "did:web:svc.helix.test"
THIRD_PARTY = "https://as.example.com"
TOOL_SCOPES = {"lookup_order": ["orders:read"], "refund_order": ["orders:refund"]}


def b64(value: Any) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class AsKey:
    """An Ed25519 key that signs RFC 9068 access tokens, as HelixID's authorization server does."""

    def __init__(self, kid: str) -> None:
        self.kid = kid
        self.private = ed25519.Ed25519PrivateKey.generate()
        raw = self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(raw), "kid": kid, "alg": "EdDSA", "use": "sig"}

    def token(self, claims: Dict[str, Any], typ: str = "at+jwt") -> str:
        head = b64({"alg": "EdDSA", "kid": self.kid, "typ": typ})
        body = b64({k: v for k, v in claims.items() if v is not None})
        return f"{head}.{body}.{b64(self.private.sign(f'{head}.{body}'.encode()))}"


class Response:
    def __init__(self, body: Any, status: int = 200) -> None:
        self._body, self.status_code = body, status

    def json(self) -> Any:
        return self._body


class Jwks:
    def __init__(self, *keys: AsKey) -> None:
        self.keys = keys

    def get(self, url: str, **kwargs: Any) -> Response:
        return Response({"keys": [key.jwk for key in self.keys]})

    def post(self, url: str, **kwargs: Any) -> Response:  # pragma: no cover - no introspection here
        return Response({}, 404)


HELIX_KEY = AsKey("did:key:z6Mkhelix#oauth-1")
THIRD_KEY = AsKey("k3")


def helix_claims(**extra: Any) -> Dict[str, Any]:
    now = int(time.time())
    base: Dict[str, Any] = {
        "iss": HELIX, "aud": RESOURCE, "sub": "sha256:user-ref", "act": {"sub": AGENT_DID}, "client_id": "client-1",
        "scope": "orders:read orders:refund", "helix_grant": "urn:uuid:grant-1", "helix_service": SERVICE,
        "sid": "family-1", "iat": now, "exp": now + 600, "jti": "j1",
    }
    base.update(extra)
    return base


def helix_issuer() -> OAuthIssuerOptions:
    entry = helix_oauth(f"{HELIX}/", RESOURCE)
    entry.http = Jwks(HELIX_KEY)
    return entry


def third_issuer() -> OAuthIssuerOptions:
    return OAuthIssuerOptions(issuer=THIRD_PARTY, audience=RESOURCE, jwks_uri=f"{THIRD_PARTY}/jwks", http=Jwks(THIRD_KEY))


def third_token() -> str:
    return THIRD_KEY.token({"iss": THIRD_PARTY, "aud": RESOURCE, "sub": "user-3", "scope": "orders:read", "client_id": "c3", "exp": int(time.time()) + 300})


def bearer(token: str) -> Dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def decode(jws: str, part: int) -> Dict[str, Any]:
    segment = jws.split(".")[part]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


# -- the login assertion and the provider's login page -------------------------------------------------------------

SERVICE_KEY = generate_key_pair().private_key
SERVICE_SIGNER = EnvSigner(did="did:web:orders.example", env_var="K", env={"K": SERVICE_KEY})


def test_signs_an_oauth_login_assertion_for_one_authorization_and_user() -> None:
    now = 1_797_000_000.0
    assertion = consent_api.sign_oauth_login_assertion(f"{HELIX}/", SERVICE_SIGNER, "az-1", "ada", now=now)
    assert decode(assertion, 0)["typ"] == consent_api.OAUTH_LOGIN_TYP == "helix-oauth-login+jwt"
    claims = decode(assertion, 1)
    assert {k: claims[k] for k in ("iss", "aud", "authorizationId", "serviceUserId", "iat", "exp")} == {
        "iss": "did:web:orders.example", "aud": f"{HELIX}/oauth/authorize/login", "authorizationId": "az-1",
        "serviceUserId": "ada", "iat": int(now), "exp": int(now) + 120,
    }
    assert isinstance(claims["jti"], str)
    assert decode(consent_api.sign_oauth_login_assertion(HELIX, SERVICE_SIGNER, "az-1", "ada", ttl_seconds=30, now=now), 1)["exp"] == int(now) + 30
    assert consent_api.oauth_login_url(f"{HELIX}//", "a.b+c") == f"{HELIX}/oauth/authorize/login?assertion=a.b%2Bc"
    assert consent_api.OAUTH_AUTHORIZATION_PARAM == HELIX_AUTHORIZATION_PARAM == "helix_authorization"


@pytest.mark.parametrize("ttl", [0, 121, 1.5, True])
def test_refuses_an_assertion_lifetime_helix_would_refuse(ttl: Any) -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        consent_api.sign_oauth_login_assertion(HELIX, SERVICE_SIGNER, "a", "ada", ttl_seconds=ttl)


def test_refuses_an_assertion_without_an_authorization_or_a_user() -> None:
    with pytest.raises(ValueError, match="helix_authorization"):
        consent_api.sign_oauth_login_assertion(HELIX, SERVICE_SIGNER, "", "ada")
    for user in ("", "x" * 257):
        with pytest.raises(ValueError, match="logged-in user"):
            consent_api.sign_oauth_login_assertion(HELIX, SERVICE_SIGNER, "a", user)


def test_the_login_helper_reads_the_authorization_and_signs_with_the_service_did() -> None:
    now = 1_797_000_000.0
    login = create_helix_oauth_login(f"{HELIX}/", "did:web:orders.example", SERVICE_SIGNER, ttl_seconds=60, now=lambda: now)
    assert login.authorization_id_of("/login?helix_authorization=az-1&x=1") == "az-1"
    assert login.authorization_id_of({"helix_authorization": ["az-2"]}) == "az-2"
    assert login.authorization_id_of("/login") is None
    assert login.authorization_id_of("/login?helix_authorization=") is None

    target = urlsplit(login.complete("az-1", "user-42").url)
    assert f"{target.scheme}://{target.netloc}{target.path}" == f"{HELIX}/oauth/authorize/login"
    assertion = parse_qs(target.query)["assertion"][0]
    assert decode(assertion, 1)["exp"] == int(now) + 60
    # Helix checks it against the service's DID document: the signature verifies with the service's key.
    public = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(derive_public_key(SERVICE_KEY)))
    head, body, signature = assertion.split(".")
    public.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)), f"{head}.{body}".encode())


def test_the_login_helper_refuses_bad_settings_and_passes_on_the_signers_refusals() -> None:
    with pytest.raises(ValueError, match="helix_url is required"):
        create_helix_oauth_login("", "did:web:orders.example", SERVICE_SIGNER)
    with pytest.raises(ValueError, match="http"):
        create_helix_oauth_login("ftp://helix.example", "did:web:orders.example", SERVICE_SIGNER)
    with pytest.raises(ValueError, match="signer must be the service DID"):
        create_helix_oauth_login(HELIX, "did:web:other.example", SERVICE_SIGNER)
    login = create_helix_oauth_login(HELIX, "did:web:orders.example", SERVICE_SIGNER)
    with pytest.raises(ValueError, match="logged-in user"):
        login.complete("az-1", "")


# -- helix_oauth ---------------------------------------------------------------------------------------------------


def test_helix_oauth_preset_takes_only_eddsa_access_tokens_and_has_no_default() -> None:
    entry = helix_oauth(f"{HELIX}//", RESOURCE)
    assert (entry.issuer, entry.audience, entry.jwks_uri, list(entry.algorithms or []), entry.require_access_token_type, list(entry.scope_claims or []), entry.auth_method) == (
        HELIX, RESOURCE, f"{HELIX}/oauth/jwks.json", ["EdDSA"], True, ["scope"], "helix-oauth",
    )
    assert entry.introspection is None
    from helix_mcp_middleware import OAuthIntrospectionOptions

    with_introspection = helix_oauth(HELIX, RESOURCE, introspection=OAuthIntrospectionOptions(client_id=SERVICE, client_secret="hak_x"), introspect_jwts=True)
    assert with_introspection.introspection is not None and with_introspection.introspection.endpoint == f"{HELIX}/oauth/introspect"
    assert with_introspection.introspect_jwts is True
    for helix_url, resource, message in (("", RESOURCE, "helix_url is required"), ("ftp://helix.example", RESOURCE, "http"), (HELIX, "", "resource is required"), (HELIX, [], "resource is required")):
        with pytest.raises(ValueError, match=message):
            helix_oauth(helix_url, resource)


def test_validates_a_helix_token_into_issuer_actor_and_grant() -> None:
    validate = create_oauth_validator(helix_issuer())
    result = validate(HELIX_KEY.token(helix_claims()))
    assert (result.sub, list(result.scopes), result.client_id, result.issuer, result.auth_method, result.actor, result.credential_id) == (
        "sha256:user-ref", ["orders:read", "orders:refund"], "client-1", HELIX, "helix-oauth", AGENT_DID, "urn:uuid:grant-1",
    )
    with pytest.raises(Exception, match="access token"):
        validate(HELIX_KEY.token(helix_claims(), typ="JWT"))


def test_a_helix_token_makes_a_verified_agent_caller() -> None:
    events: List[Dict[str, Any]] = []
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(oauth=helix_issuer(), tool_scopes=TOOL_SCOPES, service_did=SERVICE, audit_sink=events.append))
    caller = gate.authorize({"name": "refund_order", "headers": bearer(HELIX_KEY.token(helix_claims()))})  # type: ignore[attr-defined]
    assert (caller.auth_method, caller.agent_did, caller.oauth_subject, caller.oauth_issuer, caller.client_id, caller.credential_id) == (
        "helix-oauth", AGENT_DID, "sha256:user-ref", HELIX, "client-1", "urn:uuid:grant-1",
    )
    assert caller.principal == HelixPrincipal(
        auth_method="helix-oauth", id=AGENT_DID, verified_agent=True, scopes=["orders:read", "orders:refund"], agent_did=AGENT_DID,
        subject="sha256:user-ref", issuer=HELIX, client_id="client-1", credential_id="urn:uuid:grant-1",
    )
    assert principal_dict(caller.principal)["verifiedAgent"] is True
    assert {k: events[0][k] for k in ("event", "authMethod", "agentDid", "clientId", "credentialId")} == {
        "event": "AUTHZ_GRANTED", "authMethod": "helix-oauth", "agentDid": AGENT_DID, "clientId": "client-1", "credentialId": "urn:uuid:grant-1",
    }


def test_refuses_a_helix_token_without_an_agent_and_a_plain_entry_gives_an_oauth_caller() -> None:
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(oauth=helix_issuer(), tool_scopes=TOOL_SCOPES))
    for act in (None, {"sub": "not-a-did"}):
        with pytest.raises(Exception) as refused:
            gate.authorize({"name": "lookup_order", "headers": bearer(HELIX_KEY.token(helix_claims(act=act)))})  # type: ignore[attr-defined]
        assert getattr(refused.value, "code", None) == "OAUTH_TOKEN_INVALID"
    plain = helix_issuer()
    plain.auth_method = None
    caller = helixid_mcp_middleware(MCPMiddlewareOptions(oauth=plain, tool_scopes=TOOL_SCOPES)).authorize(  # type: ignore[attr-defined]
        {"name": "lookup_order", "headers": bearer(HELIX_KEY.token(helix_claims()))}
    )
    assert (caller.auth_method, caller.agent_did) == ("oauth", None)
    assert caller.principal is not None and (caller.principal.id, caller.principal.verified_agent) == (f"oauth:{HELIX}#sha256:user-ref", False)


def test_a_helix_caller_missing_a_scope_gets_the_plain_step_up_not_the_kyaos_challenge() -> None:
    class Layer:
        challenged = 0

        def read_retry(self, tool_call: Any) -> None:
            return None

        def challenge(self, **kwargs: Any) -> Any:  # pragma: no cover - must not be reached
            Layer.challenged += 1
            raise AssertionError("challenged")

    gate = helixid_mcp_middleware(MCPMiddlewareOptions(oauth=helix_issuer(), tool_scopes=TOOL_SCOPES, needs_authorization=Layer()))  # type: ignore[arg-type]
    with pytest.raises(Exception) as refused:
        gate.authorize({"name": "refund_order", "headers": bearer(HELIX_KEY.token(helix_claims(scope="orders:read")))})  # type: ignore[attr-defined]
    assert getattr(refused.value, "code", None) == "INSUFFICIENT_SCOPE"
    assert Layer.challenged == 0


# -- legacy ----------------------------------------------------------------------------------------------------------

KEYS = {"key-read": {"principal_id": "acct-1", "scopes": ["orders:read"], "label": "acme read key"}, "key-default": {"principal_id": "acct-2"}}


def lookup(credential: LegacyCredential) -> Optional[Dict[str, Any]]:
    return KEYS.get(credential.value)


def legacy(**overrides: Any) -> LegacyAuthOptions:
    settings: Dict[str, Any] = {"validate": lookup, "default_scopes": ["orders:read"]}
    settings.update(overrides)
    return LegacyAuthOptions(**settings)


def code_of(call: Any) -> Optional[str]:
    try:
        call()
    except Exception as error:  # noqa: BLE001
        return getattr(error, "code", type(error).__name__)
    return None


def test_accepts_a_key_in_its_own_header_with_its_scopes_or_the_default_ones() -> None:
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=legacy(headers=["X-API-Key"]), tool_scopes=TOOL_SCOPES))
    caller = gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "key-read"}})  # type: ignore[attr-defined]
    assert (caller.auth_method, caller.scopes, caller.legacy_principal, caller.legacy_label) == ("legacy", ["orders:read"], "acct-1", "acme read key")
    assert caller.principal == HelixPrincipal(
        auth_method="legacy", id="legacy:acct-1", verified_agent=False, scopes=["orders:read"], legacy=LegacyIdentity(principal_id="acct-1", label="acme read key")
    )
    assert gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "key-default"}}).scopes == ["orders:read"]  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "refund_order", "headers": {"x-api-key": "key-read"}})) == "INSUFFICIENT_SCOPE"  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "delete_all", "headers": {"x-api-key": "key-read"}})) == "TOOL_NOT_PERMITTED"  # type: ignore[attr-defined]


def test_refuses_an_unknown_key_audited_as_an_unidentified_caller() -> None:
    events: List[Dict[str, Any]] = []
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=legacy(headers=["x-api-key"]), tool_scopes=TOOL_SCOPES, audit_sink=events.append))
    with pytest.raises(Exception) as refused:
        gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "stolen"}})  # type: ignore[attr-defined]
    assert (getattr(refused.value, "code", None), getattr(refused.value, "http_status", None)) == ("LEGACY_KEY_INVALID", 401)
    assert [(e["authMethod"], e["reasonCode"]) for e in events] == [("none", "legacy_key_invalid")]
    assert "stolen" not in json.dumps(events)
    response = to_http_error_response(refused.value, "https://x/m")
    assert response is not None and response.status == 401 and response.body["error"] == "invalid_token"


def test_offers_authorization_values_to_the_validator_by_default() -> None:
    seen: List[LegacyCredential] = []

    def validate(credential: LegacyCredential) -> Optional[Dict[str, Any]]:
        seen.append(credential)
        return KEYS.get(credential.value)

    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=validate), tool_scopes=TOOL_SCOPES))
    for value in ("Bearer key-read", "ApiKey key-read", "key-read"):
        assert gate.authorize({"name": "lookup_order", "headers": {"authorization": value}}).auth_method == "legacy"  # type: ignore[attr-defined]
    assert seen == [
        LegacyCredential(header="authorization", scheme="Bearer", value="key-read"),
        LegacyCredential(header="authorization", scheme="ApiKey", value="key-read"),
        LegacyCredential(header="authorization", value="key-read"),
    ]
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": {"authorization": "Bearer nope"}})) == "LEGACY_KEY_INVALID"  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": {"authorization": "Bearer"}})) == "CREDENTIAL_CONFLICT"  # type: ignore[attr-defined]


def test_routes_a_bearer_between_the_providers_keys_and_oauth() -> None:
    calls: List[str] = []

    def validate(credential: LegacyCredential) -> Optional[Dict[str, Any]]:
        calls.append(credential.value)
        return KEYS.get(credential.value)

    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=validate), oauth=[helix_issuer(), third_issuer()], tool_scopes=TOOL_SCOPES))
    third = gate.authorize({"name": "lookup_order", "headers": bearer(third_token())})  # type: ignore[attr-defined]
    assert (third.auth_method, third.oauth_subject, third.oauth_issuer, third.client_id) == ("oauth", "user-3", THIRD_PARTY, "c3")
    assert gate.authorize({"name": "lookup_order", "headers": bearer(HELIX_KEY.token(helix_claims()))}).auth_method == "helix-oauth"  # type: ignore[attr-defined]
    assert calls == []
    assert gate.authorize({"name": "lookup_order", "headers": bearer("key-read")}).auth_method == "legacy"  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": bearer("opaque")})) == "OAUTH_TOKEN_INVALID"  # type: ignore[attr-defined]
    assert len(calls) == 2


def test_refuses_ambiguity() -> None:
    agent = make_agent()
    gate = helixid_mcp_middleware(
        MCPMiddlewareOptions(
            legacy=legacy(headers=["x-api-key", "x-other-key", "authorization"]),
            verifier=fixture_verifier_options(SERVICE, documents={agent["did"]: agent["document"]}),
            minimum_level="L1",
            tool_scopes={"t": []},
        )
    )
    meta = proof_meta(agent["signer"], SERVICE, "t")
    for call in (
        {"name": "t", "headers": {"x-api-key": "key-read", "authorization": "Bearer x"}},
        {"name": "t", "headers": {"x-api-key": "key-read"}, "_meta": meta},
        {"name": "t", "headers": {"authorization": "ApiKey key-read"}, "_meta": meta},
        {"name": "t", "headers": {"x-api-key": ["key-read", "key-default"]}},
        {"name": "t", "headers": {"x-api-key": "key-read", "x-other-key": "key-default"}},
    ):
        assert code_of(lambda call=call: gate.authorize(call)) == "CREDENTIAL_CONFLICT", call  # type: ignore[attr-defined]


def test_changes_nothing_without_the_option() -> None:
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(tool_scopes=TOOL_SCOPES, validate_oauth_token=lambda token: {"sub": "u", "scopes": ["orders:read"]}))
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "key-read"}})) == "PROOF_MISSING"  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": {"authorization": "ApiKey key-read"}})) == "PROOF_MISSING"  # type: ignore[attr-defined]
    assert code_of(lambda: gate.authorize({"name": "lookup_order", "headers": {"authorization": "key-read"}})) == "CREDENTIAL_CONFLICT"  # type: ignore[attr-defined]
    assert gate.authorize({"name": "lookup_order", "headers": bearer("opaque")}).auth_method == "oauth"  # type: ignore[attr-defined]


def test_a_failing_validator_is_a_server_fault_and_its_answer_and_the_settings_are_checked() -> None:
    events: List[Dict[str, Any]] = []

    def broken(credential: LegacyCredential) -> None:
        raise RuntimeError("db down")

    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=broken, headers=["x-api-key"]), tool_scopes=TOOL_SCOPES, audit_sink=events.append))
    with pytest.raises(RuntimeError, match="db down"):
        gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "k"}})  # type: ignore[attr-defined]
    assert events == []
    sloppy = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=lambda c: LegacyPrincipal(principal_id=""), headers=["x-api-key"]), tool_scopes=TOOL_SCOPES))
    with pytest.raises(ValueError, match="principal_id"):
        sloppy.authorize({"name": "lookup_order", "headers": {"x-api-key": "k"}})  # type: ignore[attr-defined]
    odd = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=lambda c: "acct", headers=["x-api-key"]), tool_scopes=TOOL_SCOPES))
    with pytest.raises(TypeError, match="LegacyPrincipal"):
        odd.authorize({"name": "lookup_order", "headers": {"x-api-key": "k"}})  # type: ignore[attr-defined]
    for headers in ([], ["bad header"]):
        with pytest.raises(ValueError, match="legacy.headers"):
            helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=lookup, headers=headers)))

    async def async_validate(credential: LegacyCredential) -> None:  # pragma: no cover - never called by the sync gate
        return None

    with pytest.raises(ValueError, match="async"):
        helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=async_validate)))
    with pytest.raises(ValueError, match="legacy.validate is required"):
        helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=None)))  # type: ignore[arg-type]


def test_the_async_gate_awaits_an_async_validator() -> None:
    async def validate(credential: LegacyCredential) -> Optional[LegacyPrincipal]:
        await asyncio.sleep(0)
        return LegacyPrincipal(principal_id="acct-9", scopes=["orders:read"]) if credential.value == "key-async" else None

    gate = async_helixid_mcp_middleware(MCPMiddlewareOptions(legacy=LegacyAuthOptions(validate=validate, headers=["x-api-key"]), tool_scopes=TOOL_SCOPES))
    caller = asyncio.run(gate.authorize({"name": "lookup_order", "headers": {"x-api-key": "key-async"}}))  # type: ignore[attr-defined]
    assert (caller.auth_method, caller.legacy_principal) == ("legacy", "acct-9")


def test_the_missing_credential_refusal_says_an_api_key_is_accepted() -> None:
    gate = helixid_mcp_middleware(MCPMiddlewareOptions(legacy=legacy(headers=["x-api-key"]), tool_scopes=TOOL_SCOPES))
    with pytest.raises(Exception, match=r"an API key \(x-api-key\)"):
        gate.authorize({"name": "lookup_order"})  # type: ignore[attr-defined]


# -- credentials required --------------------------------------------------------------------------------------------

ALL = ["orders:read", "orders:refund"]


def validate_both(token: str) -> AuthResult:
    """Stands in for both authorization servers: `helix` tokens act for an agent, `third` ones do not."""
    if token == "helix":
        return AuthResult(sub="sha256:u", scopes=ALL, auth_method="helix-oauth", actor=AGENT_DID, issuer=HELIX)
    return AuthResult(sub="user-3", scopes=ALL, issuer=THIRD_PARTY)


KEY_ALL = LegacyAuthOptions(validate=lambda c: LegacyPrincipal(principal_id="acct-1", scopes=ALL) if c.value == "key" else None, headers=["x-api-key"])


def required_gate(**options: Any) -> Any:
    settings: Dict[str, Any] = {"tool_scopes": TOOL_SCOPES, "validate_oauth_token": validate_both, "legacy": KEY_ALL, "service_did": SERVICE}
    settings.update(options)
    return helixid_mcp_middleware(MCPMiddlewareOptions(**settings))


def with_key(name: str) -> Dict[str, Any]:
    return {"name": name, "headers": {"x-api-key": "key"}}


def test_credentials_required_refuses_keys_and_third_party_tokens_and_lets_verified_agents_through() -> None:
    events: List[Dict[str, Any]] = []
    gate = required_gate(tools={"refund_order": {"credentials_required": True}}, audit_sink=events.append)
    assert gate.authorize(with_key("lookup_order")).auth_method == "legacy"
    assert gate.authorize({"name": "lookup_order", "headers": bearer("third")}).auth_method == "oauth"
    with pytest.raises(CredentialsRequiredError) as refused:
        gate.authorize(with_key("refund_order"))
    assert (refused.value.code, refused.value.auth_method, str(refused.value), refused.value.upgrade) == (
        "CREDENTIALS_REQUIRED", "legacy", DEFAULT_UPGRADE_MESSAGE, {"message": DEFAULT_UPGRADE_MESSAGE},
    )
    with pytest.raises(CredentialsRequiredError):
        gate.authorize({"name": "refund_order", "headers": bearer("third")})
    caller = gate.authorize({"name": "refund_order", "headers": bearer("helix")})
    assert caller.auth_method == "helix-oauth" and caller.principal.verified_agent is True
    assert [(e["authMethod"], e["toolName"]) for e in events if e.get("reasonCode") == CREDENTIALS_REQUIRED_REASON] == [("legacy", "refund_order"), ("oauth", "refund_order")]


def test_credentials_required_lets_a_kyaos_agent_with_the_scope_through() -> None:
    agent = make_agent()
    gate = helixid_mcp_middleware(
        MCPMiddlewareOptions(
            verifier=fixture_verifier_options(SERVICE, documents={agent["did"]: agent["document"]}),
            minimum_level="L1",
            tool_scopes={"refund_order": []},
            credentials_required=True,
        )
    )
    assert gate.authorize({"name": "refund_order", "_meta": proof_meta(agent["signer"], SERVICE, "refund_order")}).auth_method == "kyaos"


def test_credentials_required_globally_with_per_tool_exemptions() -> None:
    gate = required_gate(credentials_required=True, tools={"lookup_order": {"credentials_required": False}})
    assert gate.authorize(with_key("lookup_order")).auth_method == "legacy"
    assert code_of(lambda: gate.authorize(with_key("refund_order"))) == "CREDENTIALS_REQUIRED"
    assert code_of(lambda: gate.authorize({"method": "resources/list", "headers": {"x-api-key": "key"}})) == "CREDENTIALS_REQUIRED"
    assert credentials_required_for(True, {"a": {"credentials_required": False}}, "a") is False
    assert credentials_required_for(None, {"a": {"credentials_required": True}}, "b") is False
    assert credentials_required_for(None, None, None) is False


def test_credentials_required_checks_the_scopes_first_and_changes_nothing_when_off() -> None:
    no_scopes = LegacyAuthOptions(validate=lambda c: LegacyPrincipal(principal_id="acct-1", scopes=[]), headers=["x-api-key"])
    gate = required_gate(credentials_required=True, legacy=no_scopes)
    assert code_of(lambda: gate.authorize(with_key("refund_order"))) == "INSUFFICIENT_SCOPE"
    assert code_of(lambda: gate.authorize(with_key("unlisted"))) == "TOOL_NOT_PERMITTED"
    assert required_gate().authorize(with_key("refund_order")).auth_method == "legacy"


def test_credentials_required_takes_the_operators_message_and_refuses_bad_settings() -> None:
    gate = required_gate(credentials_required=True, upgrade={"message": "Refunds need a HelixID agent.", "url": "https://orders.example/agents"})
    with pytest.raises(CredentialsRequiredError) as refused:
        gate.authorize(with_key("refund_order"))
    assert refused.value.upgrade == {"message": "Refunds need a HelixID agent.", "url": "https://orders.example/agents"}
    for options, message in (
        ({"credentials_required": "yes"}, "credentials_required must be True or False"),
        ({"tools": {"refund_order": {"credentials_required": 1}}}, "tools.refund_order.credentials_required"),
        ({"upgrade": {"message": ""}}, "upgrade message"),
        ({"upgrade": {"message": "x" * 301}}, "upgrade message"),
        ({"upgrade": {"url": "not a url"}}, "is not a URL"),
        ({"upgrade": {"url": "javascript:alert(1)"}}, "is not a URL|must be http"),
        ({"upgrade": {"url": "ftp://orders.example/agents"}}, "must be http"),
    ):
        with pytest.raises(ValueError, match=message):
            required_gate(**options)
    from helix_mcp_middleware.credentials_required import assert_credentials_policy

    assert assert_credentials_policy(None, {"lookup_order": None}, None) == {"message": DEFAULT_UPGRADE_MESSAGE}


def test_the_refusal_over_http_is_a_401_challenge_with_the_upgrade() -> None:
    error = CredentialsRequiredError({"message": "Connect through HelixID", "url": "https://orders.example/agents"}, "legacy")
    metadata_url = "https://orders.example/.well-known/oauth-protected-resource/mcp"
    response = to_http_error_response(error, metadata_url, authorization_servers=[HELIX])
    assert response is not None and response.status == 401
    params = f'error="insufficient_user_authentication", error_description="Connect through HelixID", resource_metadata="{metadata_url}"'
    assert response.headers == {"WWW-Authenticate": f"Bearer {params}, KyaOS {params}"}
    assert response.body == {
        "error": "insufficient_user_authentication",
        "error_description": "Connect through HelixID",
        "upgrade": {"message": "Connect through HelixID", "url": "https://orders.example/agents", "authorization_servers": [HELIX]},
    }
    bare = to_http_error_response(CredentialsRequiredError({"message": "m"}, "oauth"), "https://x/m")
    assert bare is not None and bare.body["upgrade"] == {"message": "m"}


# -- audit -----------------------------------------------------------------------------------------------------------

BASE = {"timestamp": "2026-12-18T00:00:00.000Z", "effectiveScopes": []}


def recording() -> Any:
    reporter = MemoryAuditSink()
    return create_mcp_audit_trail(reporter=reporter, service_did=SERVICE).tool_audit_sink(), reporter


def test_audit_records_a_helix_caller_as_its_agent_under_the_grant() -> None:
    sink, reporter = recording()
    sink({**BASE, "event": "AUTHZ_GRANTED", "result": "allowed", "authMethod": "helix-oauth", "agentDid": AGENT_DID, "oauthSubject": "sha256:u", "clientId": "client-1", "credentialId": "urn:uuid:grant-1"})
    assert reporter.event_types == ["authorization.approved"]
    event = reporter.events[0]
    assert event["actor"] == {"kind": "pairwise_did", "did": AGENT_DID}
    assert event["authorization"] == {"source": "grant", "decision": "allowed", "grantRef": "urn:uuid:grant-1", "verificationCode": "auth:helix-oauth"}
    assert "sha256:u" not in reporter.entries[0].canonical and "client-1" not in reporter.entries[0].canonical


def test_audit_records_a_legacy_caller_as_a_keyed_commitment() -> None:
    sink, reporter = recording()
    sink({**BASE, "event": "AUTHZ_DENIED", "result": "denied", "authMethod": "legacy", "legacyPrincipal": "acct-1", "toolName": "refund_order", "requiredScope": "orders:refund"})
    event = reporter.events[0]
    assert (event["eventType"], event["reason"], event["actor"]["kind"], event["actor"]["keyId"]) == ("authorization.denied", {"code": "insufficient_scope"}, "keyed_commitment", "legacy-principal-v1")
    assert event["authorization"] == {"source": "policy", "decision": "denied", "scopeId": "orders:refund", "verificationCode": "auth:legacy"}
    assert "acct-1" not in reporter.entries[0].canonical


def test_audit_records_oauth_kyaos_unidentified_and_credentials_required() -> None:
    sink, reporter = recording()
    sink({**BASE, "event": "AUTHZ_GRANTED", "result": "allowed", "authMethod": "oauth", "oauthSubject": "user-3"})
    sink({**BASE, "event": "AUTHZ_GRANTED", "result": "allowed", "authMethod": "kyaos", "agentDid": AGENT_DID, "level": "L3", "fresh": True})
    sink({**BASE, "event": "AUTHZ_DENIED", "result": "denied", "authMethod": "none", "reasonCode": "legacy_key_invalid"})
    sink({**BASE, "event": "AUTHZ_DENIED", "result": "denied", "authMethod": "legacy", "legacyPrincipal": "acct-1", "reason": "credentials required", "reasonCode": CREDENTIALS_REQUIRED_REASON})
    events = reporter.events
    assert reporter.event_types == ["authorization.approved", "proof.verified", "authorization.approved", "authorization.denied", "authorization.denied"]
    assert events[0]["actor"]["keyId"] == "oauth-subject-v1" and events[0]["authorization"]["verificationCode"] == "auth:oauth"
    assert events[2]["authorization"] == {"source": "delegation", "decision": "allowed", "verificationCode": "auth:kyaos"}
    assert events[3]["reason"] == {"code": "legacy_key_invalid"} and "authorization" not in events[3] and "actor" not in events[3]
    assert events[4]["reason"] == {"code": "credentials_required"} and events[4]["authorization"]["verificationCode"] == "auth:legacy"
    assert auth_verification_code("legacy") == "auth:legacy"


def test_a_legacy_owner_commits_to_the_same_value_and_apart_from_an_oauth_subject() -> None:
    trail = create_mcp_audit_trail(reporter=MemoryAuditSink(), service_did=SERVICE)
    assert trail.legacy_actor("acct-1") == trail.legacy_actor("acct-1")
    assert trail.legacy_actor("acct-1")["value"] != trail.oauth_actor("acct-1")["value"]


def test_principal_of_names_a_kyaos_caller_by_its_did_with_its_chains_root() -> None:
    assert principal_of({"authMethod": "kyaos", "scopes": ["a"], "agentDid": AGENT_DID, "level": "L2", "chain": [{"id": "urn:uuid:root"}, {}]}) == HelixPrincipal(
        auth_method="kyaos", id=AGENT_DID, verified_agent=True, scopes=["a"], agent_did=AGENT_DID, credential_id="urn:uuid:root", level="L2"
    )
    assert principal_of({"authMethod": "kyaos", "scopes": [], "chain": [{}]}) == HelixPrincipal(auth_method="kyaos", id="kyaos:unknown", verified_agent=True)
    legacy_principal = principal_of({"authMethod": "legacy", "scopes": []})
    assert legacy_principal is not None and legacy_principal.id == "legacy:" and principal_dict(legacy_principal)["legacy"] == {"principalId": ""}
    assert principal_of({"authMethod": "none", "scopes": []}) is None
