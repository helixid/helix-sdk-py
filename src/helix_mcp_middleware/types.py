# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""Types, ported from helix-sdk-js's mcp/src/types.ts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Union

from .oauth import OAuthIssuerOptions
from .verify_locally import LocalVerifier, MiddlewareVerifierOptions

if TYPE_CHECKING:  # pragma: no cover - a type only; the module imports the gate's errors
    from .needs_authorization import NeedsAuthorization

MCPToolCall = Dict[str, Any]
"""A dict with at least 'name' and 'input' keys, matching the JS
MCPToolCall interface's structural typing. The KYA-OS request proof is
carried in '_meta' (the MCP request's params._meta) under
"org.kya-os/request-proof", the delegation chain under
"org.kya-os/delegation-chain"; over HTTP an OAuth token comes in 'headers'
(`Authorization: Bearer <token>`); never in 'input'. 'request' is the
JSON-RPC request as received ({"method", "params"}), when the host has it:
the proof's requestHash is recomputed over exactly this, else the request is
rebuilt from 'name', 'input' and '_meta'.

'method' is the JSON-RPC method (``tools/call``, ``resources/read``,
``prompts/get``, ``tools/list``, ...); default the received request's, else
``tools/call``. Pass every request through the gate: it decides which methods
are open (``open_methods``) and checks the rest. 'name' is what the call acts
on: the tool, resource URI or prompt name (default from the request's params).
'client_ip' is the caller's address as the host sees it, recorded in audit
events only."""


@dataclass(frozen=True)
class LegacyCredential:
    """A provider's own credential as the gate found it, for ``legacy.validate``."""

    header: str
    """The header it came in, lower-cased (``authorization``, ``x-api-key``, ...)."""
    value: str
    """The credential itself (for ``Authorization``, without the scheme). Never logged or audited."""
    scheme: Optional[str] = None
    """``Authorization`` only: the scheme (``Bearer``, ``ApiKey``, ...), when the value had one."""


@dataclass(frozen=True)
class LegacyPrincipal:
    """Who a legacy credential belongs to, as the provider's validator says."""

    principal_id: str
    """A stable id for the key's owner (an account or key id, never the key): audited only as a keyed commitment."""
    scopes: Optional[Sequence[str]] = None
    """The scopes the key carries; default ``legacy.default_scopes``, else none."""
    label: Optional[str] = None
    """A display label for the host; never audited."""


@dataclass
class LegacyAuthOptions:
    """A provider's existing API keys or tokens, accepted beside HelixID credentials while its clients move over
    (parity with helix-sdk-js's ``LegacyAuthOptions``). Callers come out as ``legacy``: not verified agents, so a tool
    marked ``credentials_required`` refuses them with an upgrade message."""

    validate: Callable[[LegacyCredential], Any]
    """The provider's own check: return a :class:`LegacyPrincipal` (or a dict with ``principal_id``, ``scopes``,
    ``label``), or None for "not one of mine" (an ``Authorization: Bearer`` value then goes on to OAuth, if configured,
    and is otherwise refused as LEGACY_KEY_INVALID). Raising is a server fault (an MCPAuthError is passed on as the
    refusal it names). May be async with async_helixid_mcp_middleware."""
    headers: Optional[Sequence[str]] = None
    """The headers a legacy credential may come in; default ``["authorization"]``. A bearer JWT from a configured
    ``oauth`` issuer always goes to OAuth; any other ``Authorization`` value goes to ``validate`` first. A header other
    than ``Authorization`` cannot be combined with another credential (CREDENTIAL_CONFLICT)."""
    default_scopes: Optional[Sequence[str]] = None
    """The scopes of a key whose principal names none."""


@dataclass
class InboundDelegationSettings:
    """How the gate verifies downstream calls carrying KYA-OS delegation headers (story L3-D)."""

    audience: Union[None, str, Sequence[str]] = None
    """This service's host(s), as forwarders name it in the proof's ``aud``; default the host of a did:web service DID."""
    forwarders: Union[None, str, Sequence[str]] = None
    """Forwarding services whose own resource is honoured as a chain's target: ``"*"`` (default) or DIDs; ``[]`` for none."""
    cache: Any = None
    """The chain verdict cache (a VerificationCache); default one as long-lived as the verifier's status cache; ``False`` for none."""


@dataclass
class MCPMiddlewareOptions:
    verifier: Optional[Union[LocalVerifier, MiddlewareVerifierOptions]] = None
    """How KYA-OS request proofs are verified: in-process, from the proof and
    the carried chain alone (story F-2), with the Helix API never asked. A
    built LocalVerifier (shared with other gates), or its settings
    (``service_did`` defaults to this middleware's; ``catalog`` to the scopes
    of ``tool_scopes``). Not needed for an OAuth-only server."""
    required_scopes: List[str] = field(default_factory=list)
    """Fallback applied to every tool when `tool_scopes` is not set."""
    expected_target_service: Optional[str] = None
    """This server's own DID: the proof audience. `service_did` is the same setting under its current name."""
    tool_scopes: Optional[Dict[str, List[str]]] = None
    """Per-tool required scopes. Deny by default: when this map is set, a
    tool that is not a key in it is rejected before it runs (an empty list
    allows any authenticated caller). Takes precedence over `required_scopes`."""
    open_methods: Optional[Sequence[str]] = None
    """The JSON-RPC methods let through without a caller; default
    ``DEFAULT_OPEN_METHODS`` (``initialize``, ``notifications/initialized``,
    ``tools/list``), so clients can see what is available. Every other method
    needs a verified caller. ``[]`` opens nothing."""
    resource_scopes: Optional[Dict[str, List[str]]] = None
    """Per-resource required scopes, keyed by URI, for ``resources/read``,
    ``resources/subscribe`` and ``resources/unsubscribe``. Deny by default: a
    URI that is not a key (or any URI when this is not set) is refused.
    ``resources/list`` and ``resources/templates/list`` need a verified caller only."""
    prompt_scopes: Optional[Dict[str, List[str]]] = None
    """Per-prompt required scopes for ``prompts/get``, deny by default like
    ``resource_scopes``. ``prompts/list`` needs a verified caller only."""
    oauth: Optional[Union[OAuthIssuerOptions, Sequence[OAuthIssuerOptions]]] = None
    """Accept `Authorization: Bearer` access tokens from one trusted
    authorization server, or a list of them (see helix_mcp_middleware.oauth
    and the provider presets). Mutually exclusive with `validate_oauth_token`."""
    validate_oauth_token: Optional[Callable[[str], Any]] = None
    """Custom bearer-token validation (your own API keys as bearers). Return
    an AuthResult, or a dict with 'sub' and 'scopes'; raise to reject. May be
    async with async_helixid_mcp_middleware (as may `audit_sink`)."""
    legacy: Optional[LegacyAuthOptions] = None
    """Accept the provider's own API keys or tokens beside HelixID credentials (``auth_method == "legacy"``),
    checked by its ``validate`` hook. Off by default."""
    audit_sink: Optional[Callable[[Dict[str, Any]], None]] = None
    """Receives an event for every decision: allowed and refused, for an
    identified caller and for one the gate could not identify (no credential,
    a bad token, a refused proof naming no DID, a replay, ...). Open methods are
    not audited. `HelixMcpGate` sets it by itself; see
    `McpAuditTrail.tool_audit_sink()` for a sink of your own."""
    on_audit_error: Optional[Callable[[BaseException], None]] = None
    """Called when `audit_sink` raises; default a warning on standard error. Audit failures never block or fail a tool call."""
    service_did: Optional[str] = None
    """This server's DID: the proof audience, included in audit events; defaults to `expected_target_service`."""
    minimum_level: Optional[str] = None
    """Story C-C: the Card level every tool demands, ``L1``, ``L2`` or ``L3``; default ``L3``.
    Checked after the scopes; a call below it raises LevelError (PROOF_LEVEL_INSUFFICIENT)."""
    tools: Optional[Dict[str, Any]] = None
    """Story C-C: per-tool settings, ``{"lookup_order": {"minimum_level": "L2"}}``. ``"require_delegation": True``
    keeps the tool out of an agent's own authority (``allow_own_authority``): the call needs a chain, such as
    the user's consent, and with ``needs_authorization`` a call without one is answered with the consent challenge.
    ``"credentials_required"`` overrides the global setting for that tool (True marks it, False exempts it)."""
    credentials_required: Optional[bool] = None
    """Refuse callers that are not verified agents: a provider's key (``legacy``) or a third-party OAuth token. A
    KYA-OS caller or a HelixID OAuth agent (``helix_oauth``) passes. Default False. Checked after the scopes; a
    refusal is a 401 ``insufficient_user_authentication`` carrying the ``upgrade`` message."""
    upgrade: Optional[Dict[str, str]] = None
    """What a ``credentials_required`` refusal tells the caller: ``{"message"?, "url"?}``; default message
    ``DEFAULT_UPGRADE_MESSAGE``."""
    l3_minus_satisfies_l3: Optional[bool] = None
    """Story C-C: whether L3-minus (a proof with no token ``cnf`` to fuse) meets an ``L3`` minimum; default True."""
    needs_authorization: Optional["NeedsAuthorization"] = None
    """KYA-OS story L3-E: answers a call whose delegation is missing or does
    not cover the tool's scopes with a signed `needs_authorization` challenge
    (instead of the plain 403), and verifies the retry that carries the resume
    token and the new delegation credential. See create_needs_authorization."""
    inbound_delegation: Union[None, bool, "InboundDelegationSettings"] = None
    """KYA-OS story L3-D: a call carrying ``KYA-OS-Delegation-Credential`` and
    ``KYA-OS-Delegation-Proof`` (another service forwarding an agent's
    authority) is verified from those signed artifacts by the local verifier.
    On by default with a verifier; ``False`` turns it off."""
