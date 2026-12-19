# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
helix_mcp_middleware -- MCP (Model Context Protocol) integration for
HelixID, mirroring helix-sdk-js's mcp-middleware package.

- helixid_mcp_middleware() / async_helixid_mcp_middleware(): server-side
  gate for every incoming tool call. Accepts a KYA-OS request proof (MCP
  `_meta["org.kya-os/request-proof"]`, with the delegation chain at
  `_meta["org.kya-os/delegation-chain"]`), verified in-process by the local
  verifier, or an OAuth 2.1 bearer token; enforces per-tool scopes (deny by
  default), then the tool's minimum Card level (story C-C: ``minimum_level``,
  ``tools[name]["minimum_level"]``, ``l3_minus_satisfies_l3``; a call below it
  raises LevelError), and records each decision. A bearer token sent with a
  proof is the proof's sender constraint (``cnf`` fusion, L3).
- create_local_verifier() (story F-2): the local verifier the gate runs, from
  the presented proof and chain, public DID documents, status lists and
  cards, a local replay store and local config. The Helix API is never asked.
  Status lists are read proof first through a fail-closed revocation checker
  and a StatusCache (story L3-C); RevocationSignalClient invalidates it on a
  revocation SET (SSE, or RFC 8935 push), RedisStatusCacheStore shares it
  between instances, create_resolution_fetch is the default fetch.
- OAuth: OAuthIssuerOptions (one trusted issuer or a list), validated by
  JWKS, by RFC 7662 introspection, or with endpoints read from the issuer's
  metadata; presets entra(), auth0(), okta(), keycloak().
- to_http_error_response(), build_protected_resource_metadata(): 401 / 403
  challenges and the RFC 9728 document.
- Audit (KYA-OS AAP-1): HelixMcpGate sends it by itself with HELIX_API_KEY
  (create_gate_audit(), helix_audit_urls(): https://api.helixid.dev, and
  HELIX_API_URL when it differs), prints "HelixID: audit OK" at startup, and
  turns a failed write into a warning. McpAuditTrail records the typed events
  through a helix_sdk.audit.AuditTrail; create_mcp_audit_trail() over
  create_helix_audit_delivery() (`POST /v1/audit/submissions`) builds one for
  a destination of your own.
- TrustedIssuers / DEFAULT_TRUSTED_ISSUERS ("*"), is_trusted_issuer(),
  attestation_trust(): which issuers' capability attestations count (KYA-OS
  story C-B).
- serve_identity() / resolve_server_card() (KYA-OS story C-A): the service's
  own did.json and card.json from its origin, the server.json projection
  under _meta["org.kya-os/card"], and its reverse.
- create_kyaos() (KYA-OS story L2-A): the `_kyaos_handshake` tool, sessions,
  a replay store (MemoryNonceStore, RedisNonceStore, DynamoNonceStore) and a
  server-signed detached proof on every tool call outcome at
  `_meta["org.kya-os/response-proof"]`; describe_kyaos() for /.well-known/mcp.
- create_needs_authorization() (KYA-OS story L3-E): a caller whose delegation
  does not cover a tool gets a signed `needs_authorization` challenge with a
  single-use resume token (MemoryResumeTokenStore, RedisResumeTokenStore); the
  retry's DelegationCredential goes to an injected RetryAuthorizer.
- create_well_known_mcp() (KYA-OS story L1-D): the /.well-known/mcp discovery
  document, built from config and the KYA-OS description, validated against
  the vendored well-known-mcpi.json schema at startup, served over ASGI.
"""

from __future__ import annotations

from .audit import (
    AUTH_VERIFICATION_PREFIX,
    LEGACY_PRINCIPAL_KEY_ID,
    OAUTH_SUBJECT_KEY_ID,
    auth_verification_code,
    AuditContext,
    AuditSink,
    McpAuditContext,
    McpAuditTrail,
    ToolAuditEvent,
    ToolCallAudit,
    create_mcp_audit_trail,
    current_tool_call,
)
from .audit_delivery import (
    AUDIT_META_KEY,
    async_run_audited_tool,
    audit_tool_handlers,
    audit_unavailable_response,
    create_helix_audit_delivery,
    mark_audit_degraded,
    run_audited_tool,
)
# The audit the gate sends by itself: api.helixid.dev, and HELIX_API_URL when it differs.
from .gate_audit import (
    AUDIT_OK_LINE,
    HELIX_AUDIT_API_URL,
    GateAudit,
    GateAuditCheck,
    GateAuditLog,
    GateAuditSettings,
    create_gate_audit,
    helix_audit_urls,
)
from .credentials import DEFAULT_TRUSTED_ISSUERS, ExtractedCredential, TrustedIssuers, extract_credential
from .errors import (
    PROOF_INVALID,
    PROOF_LEVEL_INSUFFICIENT,
    PROOF_MISSING,
    AuthorizationServerUnavailableError,
    CREDENTIALS_REQUIRED,
    CredentialsRequiredError,
    LEGACY_KEY_INVALID,
    LevelError,
    MCPAuthError,
    ProofError,
    ToolScopeError,
)
from .level import (
    DEFAULT_MINIMUM_LEVEL,
    DERIVED_LEVELS,
    MINIMUM_LEVELS,
    LevelPolicy,
    assert_level_policy,
    derive_conformance_level,
    derived_level_of,
    meets_minimum_level,
    minimum_level_for,
)
from .identity import ServedIdentity, ServeIdentityOptions, resolve_server_card, serve_identity
from .metadata import (
    HttpErrorResponse,
    build_protected_resource_metadata,
    protected_resource_metadata_url,
    to_http_error_response,
)
from .middleware import AuthorizedCaller, async_helixid_mcp_middleware, helixid_mcp_middleware
from .gate import DEFAULT_OPEN_METHODS, PROMPT_METHODS, RESOURCE_METHODS
from .http_gate import AUTHENTICATED_AGENT_STATE_KEY, HelixMcpGate, HelixMcpGateOptions
from .oauth import (
    OAUTH_AUTH_METHODS,
    AuthResult,
    OAuthIntrospectionOptions,
    OAuthIssuerOptions,
    cnf_jkt_of,
    create_introspection_validator,
    create_jwt_validator,
    create_oauth_validator,
)
from .providers import auth0, entra, helix_oauth, keycloak, okta
from .types import LegacyAuthOptions, LegacyCredential, LegacyPrincipal, MCPMiddlewareOptions, MCPToolCall
# One principal for every way in: KYA-OS, HelixID OAuth, third-party OAuth, the provider's own keys.
from .principal import VERIFIED_AUTH_METHODS, HelixPrincipal, LegacyIdentity, principal_dict, principal_of
# Per-tool "credentials required": a verified agent (KYA-OS or HelixID OAuth), not a provider key or third-party token.
from .credentials_required import CREDENTIALS_REQUIRED_REASON, DEFAULT_UPGRADE_MESSAGE, credentials_required_for
from .trusted_issuers import attestation_trust, is_trusted_issuer
from .resolution_fetch import (
    RESOLUTION_MAX_BYTES,
    RESOLUTION_TIMEOUT_MS,
    ResolutionRefusedError,
    create_resolution_fetch,
    is_public_unicast_address,
    resolution_target,
)
from .revocation_signals import (
    PushResponse,
    RevocationSignalClient,
    SignalOutcome,
    SignalReport,
    SseParser,
    create_revocation_signal_client,
)
from .verify_locally import (
    KYA_OS_CARD_SERVICE_TYPE,
    LocalVerifier,
    LocalVerifierOptions,
    MiddlewareVerifierOptions,
    ReportVerification,
    ResolverFetch,
    VerificationReport,
    card_endpoint_of,
    create_local_verifier,
    recorded_by_audit_trail,
    request_of,
    resolution_url,
    unrecorded_reporter,
)
from .verify_request_proof import verify_request_proof

__all__ = [
    "AUDIT_META_KEY",
    "async_run_audited_tool",
    "audit_tool_handlers",
    "audit_unavailable_response",
    "create_helix_audit_delivery",
    "mark_audit_degraded",
    "run_audited_tool",
    "helixid_mcp_middleware",
    "DEFAULT_OPEN_METHODS",
    "RESOURCE_METHODS",
    "PROMPT_METHODS",
    "HelixMcpGate",
    "HelixMcpGateOptions",
    "AUTHENTICATED_AGENT_STATE_KEY",
    "async_helixid_mcp_middleware",
    "MCPMiddlewareOptions",
    "LegacyAuthOptions",
    "LegacyCredential",
    "LegacyPrincipal",
    "VERIFIED_AUTH_METHODS",
    "HelixPrincipal",
    "LegacyIdentity",
    "principal_dict",
    "principal_of",
    "CREDENTIALS_REQUIRED",
    "CREDENTIALS_REQUIRED_REASON",
    "CredentialsRequiredError",
    "DEFAULT_UPGRADE_MESSAGE",
    "LEGACY_KEY_INVALID",
    "credentials_required_for",
    "OAUTH_AUTH_METHODS",
    "helix_oauth",
    "AUTH_VERIFICATION_PREFIX",
    "LEGACY_PRINCIPAL_KEY_ID",
    "auth_verification_code",
    "MiddlewareVerifierOptions",
    "MCPToolCall",
    "AuthResult",
    "OAuthIssuerOptions",
    "OAuthIntrospectionOptions",
    "create_oauth_validator",
    "create_jwt_validator",
    "create_introspection_validator",
    "entra",
    "auth0",
    "okta",
    "keycloak",
    "extract_credential",
    "ExtractedCredential",
    "TrustedIssuers",
    "DEFAULT_TRUSTED_ISSUERS",
    "is_trusted_issuer",
    "attestation_trust",
    "MCPAuthError",
    "ProofError",
    "PROOF_MISSING",
    "PROOF_INVALID",
    "PROOF_LEVEL_INSUFFICIENT",
    "LevelError",
    "LevelPolicy",
    "MINIMUM_LEVELS",
    "DERIVED_LEVELS",
    "DEFAULT_MINIMUM_LEVEL",
    "assert_level_policy",
    "derive_conformance_level",
    "derived_level_of",
    "meets_minimum_level",
    "minimum_level_for",
    "cnf_jkt_of",
    "request_of",
    "verify_request_proof",
    "ToolScopeError",
    "AuthorizationServerUnavailableError",
    "to_http_error_response",
    "build_protected_resource_metadata",
    "protected_resource_metadata_url",
    "HttpErrorResponse",
    "create_mcp_audit_trail",
    "AUDIT_OK_LINE",
    "HELIX_AUDIT_API_URL",
    "GateAudit",
    "GateAuditCheck",
    "GateAuditLog",
    "GateAuditSettings",
    "create_gate_audit",
    "helix_audit_urls",
    "current_tool_call",
    "AuditSink",
    "AuditContext",
    "McpAuditContext",
    "McpAuditTrail",
    "ToolAuditEvent",
    "ToolCallAudit",
    "OAUTH_SUBJECT_KEY_ID",
    "serve_identity",
    "resolve_server_card",
    "ServeIdentityOptions",
    "ServedIdentity",
    "create_local_verifier",
    "LocalVerifier",
    "LocalVerifierOptions",
    "VerificationReport",
    "ReportVerification",
    "ResolverFetch",
    "unrecorded_reporter",
    "recorded_by_audit_trail",
    "card_endpoint_of",
    "resolution_url",
    "KYA_OS_CARD_SERVICE_TYPE",
    "AuthorizedCaller",
    "create_resolution_fetch",
    "resolution_target",
    "is_public_unicast_address",
    "ResolutionRefusedError",
    "RESOLUTION_MAX_BYTES",
    "RESOLUTION_TIMEOUT_MS",
    "RevocationSignalClient",
    "SseParser",
    "SignalReport",
    "SignalOutcome",
    "PushResponse",
    "create_revocation_signal_client",
]

# KYA-OS signed needs_authorization and resume (story L3-E).
from .needs_authorization import *  # noqa: E402,F401,F403
from .needs_authorization import __all__ as _needs_authorization_all  # noqa: E402
from .resume_token_store import *  # noqa: E402,F401,F403
from .resume_token_store import __all__ as _resume_token_store_all  # noqa: E402
from .resume_token_store_env import *  # noqa: E402,F401,F403
from .resume_token_store_env import __all__ as _resume_token_store_env_all  # noqa: E402

__all__ += _needs_authorization_all + _resume_token_store_all + _resume_token_store_env_all

# KYA-OS consent at Helix: the user's did:key signs the root hop (story L3-H).
from .helix_consent import *  # noqa: E402,F401,F403
from .helix_consent import __all__ as _helix_consent_all  # noqa: E402

__all__ += _helix_consent_all

# Consent that starts at the service: its own login, then Helix's page with a pass the service signed.
from .service_login_consent import *  # noqa: E402,F401,F403
from .service_login_consent import __all__ as _service_login_consent_all  # noqa: E402

__all__ += _service_login_consent_all

# Sign-in for MCP clients using HelixID as their OAuth authorization server: the provider's login page.
from .helix_oauth_login import *  # noqa: E402,F401,F403
from .helix_oauth_login import __all__ as _helix_oauth_login_all  # noqa: E402

__all__ += _helix_oauth_login_all

# KYA-OS session, replay store and server response proof (story L2-A).
from .kyaos import *  # noqa: E402,F401,F403
from .kyaos import __all__ as _kyaos_all  # noqa: E402

__all__ += _kyaos_all

# Forwarding delegation context on downstream calls (story L3-D).
from .delegation import *  # noqa: E402,F401,F403
from .delegation import __all__ as _delegation_all  # noqa: E402
from .types import InboundDelegationSettings  # noqa: E402

__all__ += _delegation_all + ["InboundDelegationSettings"]

# The /.well-known/mcp discovery document (story L1-D).
from .well_known import (  # noqa: E402
    DEFAULT_PROOF_ALGORITHMS,
    DEFAULT_SUPPORTED_DID_METHODS,
    DEFAULT_WELL_KNOWN_VERSION,
    WELL_KNOWN_MCP_INVALID,
    WELL_KNOWN_MCP_PATH,
    WellKnownMcp,
    WellKnownMcpConfig,
    WellKnownMcpError,
    WellKnownMcpResponse,
    WellKnownMcpValidation,
    assert_well_known_mcp,
    build_well_known_mcp,
    create_well_known_mcp,
    validate_well_known_mcp,
)

__all__ += [
    "WELL_KNOWN_MCP_PATH",
    "WELL_KNOWN_MCP_INVALID",
    "DEFAULT_WELL_KNOWN_VERSION",
    "DEFAULT_SUPPORTED_DID_METHODS",
    "DEFAULT_PROOF_ALGORITHMS",
    "WellKnownMcp",
    "WellKnownMcpConfig",
    "WellKnownMcpError",
    "WellKnownMcpResponse",
    "WellKnownMcpValidation",
    "build_well_known_mcp",
    "create_well_known_mcp",
    "validate_well_known_mcp",
    "assert_well_known_mcp",
]
