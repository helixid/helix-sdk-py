# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""KYA-OS auditability for an MCP server (AUDITABILITY.md, AAP-1 Recorded),
the twin of helix-sdk-js's ``mcp-middleware/src/audit.ts``.

The gate in middleware.py hands ``audit_sink`` one ``ToolAuditEvent`` per
authorization decision; ``McpAuditTrail.tool_audit_sink()`` turns each into
the typed events of the protocol (``proof.verified`` / ``proof.rejected``,
``authorization.approved`` / ``authorization.denied``), and
``begin_tool_call()`` records the call's own lifecycle
(``session.established``, ``tool.call.started`` / ``completed`` / ``failed`` /
``denied``) under one correlation id. Every event goes through the SDK's
``AuditTrail``: strictly validated, references bounded, sequenced per source,
digested, and handed to a reporter. The gate builds the trail and its
reporters by itself (``gate_audit.py``: ``POST /v1/audit/submissions``); build
one here only for a destination of your own.

No event ever holds tool arguments, a response, a bearer token or a VP. An
OAuth subject enters only as a keyed commitment under a key the trail holds;
a tool name is withheld unless ``include_tool_names`` is set. Given the same
inputs, clock, event ids and OAuth subject key, this module and the JS one
record byte-identical events.
"""

from __future__ import annotations

import os
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Dict, Iterator, List, Optional

from helix_sdk.audit import (
    AUDIT_BINDING_MCP,
    UNKNOWN_DELEGATION_REF,
    AuditSink as TypedAuditSink,
    AuditTrail,
    AuditTrailEntry,
    PartyRef,
    credential_digest,
    delegation_chain_digests,
    delegation_ref,
    keyed_commitment_value,
    pairwise_did,
    public_did,
)
from helix_sdk.entity_card import did_web_for

ToolAuditEvent = Dict[str, Any]
"""One authorization decision for one tool call, as middleware.py reports it:
event ('AUTHZ_GRANTED' | 'AUTHZ_DENIED'), result ('allowed' | 'denied'),
timestamp, authMethod ('kyaos' | 'helix-oauth' | 'oauth' | 'legacy', or 'none' for a refusal of a caller
the gate could not identify), effectiveScopes, and when known clientId (OAuth callers; not recorded by the trail),
credentialId (HelixID OAuth callers: the consent grant, recorded as the decision's grantRef), legacyPrincipal (legacy
callers: the key's owner, never recorded as such),
agentDid (the DID the request proof verified as), level and fresh (KYA-OS
callers: the level the local verifier derived, story F-2, and whether every
status was read live), oauthSubject (never recorded as such), toolName,
requiredScope, reason, serviceDid; ``correlationId`` defaults to the current
``begin_tool_call()``. Story C-C adds, for KYA-OS callers, proofAssurance
('L3' | 'L3-minus'), l3Minus (an L3 resting on an unfused proof),
cnfDiagnostics (``cnf_present_but_token_unfused``) and, on a level refusal,
requiredLevel; the typed events carry them only in the verification code.
Every event carries method (the JSON-RPC method) and, when known,
resourceUri / promptName, clientIp and userAgent; reasonCode names a refusal
(``proof_missing``, ``oauth_token_invalid``, ``nonce_replayed``,
``resource_not_permitted``, ...). An unidentified refusal ('none') may add
oauthIssuer and claimedDid, what the caller claimed, with claimedVerified False."""

AuditSink = Callable[[ToolAuditEvent], None]
"""Receives every decision (allowed or refused, identified or not), before the tool runs."""

McpAuditContext = Dict[str, Any]
"""What every event of a tool call shares: ``actor``, ``responsibleParty``,
``authorization``, ``correlationId``, ``causationId``; each member overrides
the current ``begin_tool_call()`` context."""

AuditContext = McpAuditContext

OAUTH_SUBJECT_KEY_ID = "oauth-subject-v1"
LEGACY_PRINCIPAL_KEY_ID = "legacy-principal-v1"

#: The prefix of the ``authorization.verificationCode`` that names how an identified caller got in.
AUTH_VERIFICATION_PREFIX = "auth:"

#: Where each kind of caller's authority comes from, as the decision's ``authorization.source``.
_AUTHORIZATION_SOURCE = {"kyaos": "delegation", "helix-oauth": "grant", "oauth": "policy", "legacy": "policy"}


def auth_verification_code(auth_method: str) -> str:
    """``auth:<method>``: the verification code of every authorization decision of an identified caller."""
    return f"{AUTH_VERIFICATION_PREFIX}{auth_method}"
"""The keyId of the keyed commitment an OAuth subject is recorded as."""

_GUARD_REASONS = frozenset({"tool is not in toolScopes", "resource is not in resourceScopes", "prompt is not in promptScopes", "insufficient scope", "needs_authorization", "credentials required"})
"""The guard's own denials of an identified caller; any other reason a KYA-OS caller is denied with is the local verifier's."""


def _kyaos_verification_code(event: ToolAuditEvent) -> str:
    """``KYAOS_PROOF_<level>``, with ``_CACHED`` when the verifier did not read
    every status live (story F-2). Story C-C: an L3 that rests on an unfused
    proof is ``L3_MINUS``, and the ``cnf`` diagnostic
    ``cnf_present_but_token_unfused`` adds ``_CNF_UNFUSED``; the code is the
    only place A-1's events carry them."""
    level = event.get("level")
    l3_minus = event.get("l3Minus")
    if l3_minus is None:
        l3_minus = level == "L3" and event.get("proofAssurance") == "L3-minus"
    code = "KYAOS_PROOF"
    if isinstance(level, str):
        code += "_L3_MINUS" if l3_minus else f"_{level}"
    if event.get("fresh") is False:
        code += "_CACHED"
    if "cnf_present_but_token_unfused" in (event.get("cnfDiagnostics") or []):
        code += "_CNF_UNFUSED"
    return code


#: Story C-C: the reason code of a call refused because its derived level is below the tool's minimum.
LEVEL_INSUFFICIENT_REASON = "proof_level_insufficient"


class ToolCallAudit:
    """The lifecycle events of one tool call; see ``McpAuditTrail.begin_tool_call``."""

    def __init__(
        self,
        audit: "McpAuditTrail",
        correlation_id: str,
        tool_name: Optional[str],
        actor: Optional[PartyRef],
    ) -> None:
        self._audit = audit
        self.correlation_id = correlation_id
        """The id every event of this call carries."""
        self.tool_name = tool_name
        self.actor = actor
        """The caller, once known (given at ``begin_tool_call``, or learned from the authorization decision)."""

    def started(self) -> Optional[AuditTrailEntry]:
        """The tool is about to run."""
        return self._tool_event("started", "unknown")

    def completed(self) -> Optional[AuditTrailEntry]:
        """The tool answered."""
        return self._tool_event("completed", "succeeded")

    def failed(self, reason_code: str) -> Optional[AuditTrailEntry]:
        """The tool failed; ``reason_code`` is a code, never the exception text."""
        return self._tool_event("failed", "failed", reason_code)

    def denied(self, reason_code: str) -> Optional[AuditTrailEntry]:
        """The guard refused the call before the tool ran; ``reason_code`` is the error code."""
        return self._tool_event("denied", "denied", reason_code)

    def context(self) -> McpAuditContext:
        context: McpAuditContext = {"correlationId": self.correlation_id}
        if self.actor is not None:
            context["actor"] = self.actor
        return context

    def _tool_event(self, phase: str, outcome: str, reason_code: Optional[str] = None) -> Optional[AuditTrailEntry]:
        return self._audit.tool(phase, outcome, tool_name=self.tool_name, attempt="1", reason_code=reason_code, context=self.context())


_CURRENT_CALL: "ContextVar[Optional[ToolCallAudit]]" = ContextVar("helix_mcp_audit_current_call", default=None)


def current_tool_call() -> Optional[ToolCallAudit]:
    """The tool call ``begin_tool_call`` opened in this context, if any."""
    return _CURRENT_CALL.get()


class McpAuditTrail:
    """One MCP server's audit source. Every method records one typed event
    (the returned entry holds the event, its canonical text and digest) under
    the MCP binding, with this server as the resource and the current tool
    call's correlation id and actor unless the context says otherwise.
    Errors propagate, as in JS: a call that cannot be recorded does not run.
    ``on_error`` (Python only, for a delivery that degrades instead of
    failing) receives a failed record instead, and the method returns None."""

    def __init__(
        self,
        reporter: TypedAuditSink,
        service_did: Optional[str] = None,
        source_id: Optional[str] = None,
        producer: Optional[PartyRef] = None,
        tenant_ref: Optional[PartyRef] = None,
        include_tool_names: bool = False,
        oauth_subject_key: Optional[bytes] = None,
        clock: Optional[Callable[[], int]] = None,
        new_event_id: Optional[Callable[[], str]] = None,
        on_error: Optional[Callable[[BaseException], None]] = None,
    ) -> None:
        """``reporter`` receives every recorded entry (``create_helix_audit_delivery``,
        a ``MemoryAuditSink``, ...). ``service_did`` is this server's DID: the
        default producer (as a pairwise DID) and the resource of every event.
        ``source_id`` defaults to ``mcp-middleware:<service_did>``;
        ``producer`` overrides the producer and is required without a
        ``service_did``; ``tenant_ref`` defaults to the producer.
        ``include_tool_names`` records tool names (default False: a tool
        name is often sensitive in itself). ``oauth_subject_key`` is the key
        OAuth subjects are committed under (default 32 random bytes per
        trail). ``clock`` (milliseconds) and ``new_event_id`` default to the
        trail's. ``on_error``: see the class docstring."""
        if producer is None and service_did is not None:
            producer = pairwise_did(service_did)
        if producer is None:
            raise ValueError("create_mcp_audit_trail needs service_did (this server's DID) or an explicit producer")
        self.service_did = service_did
        self.include_tool_names = include_tool_names
        self.on_error = on_error
        self._oauth_subject_key = bytes(oauth_subject_key) if oauth_subject_key is not None else os.urandom(32)
        self.trail = AuditTrail(
            sink=reporter,
            source_id=source_id or f"mcp-middleware:{service_did if service_did is not None else 'server'}",
            producer=producer,
            tenant_ref=tenant_ref if tenant_ref is not None else producer,
            binding=AUDIT_BINDING_MCP,
            include_tool_names=include_tool_names,
            clock=clock,
            new_event_id=new_event_id,
        )

    def oauth_actor(self, subject: str) -> PartyRef:
        """The actor an OAuth subject is recorded as: a keyed commitment, never the subject itself."""
        return {"kind": "keyed_commitment", "value": keyed_commitment_value(self._oauth_subject_key, subject), "keyId": OAUTH_SUBJECT_KEY_ID}

    def legacy_actor(self, principal_id: str) -> PartyRef:
        """The actor a legacy key's owner is recorded as: a keyed commitment of ``legacy:<principal_id>``, never the id (or the key)."""
        return {"kind": "keyed_commitment", "value": keyed_commitment_value(self._oauth_subject_key, f"legacy:{principal_id}"), "keyId": LEGACY_PRINCIPAL_KEY_ID}

    # -- one typed event per method ---------------------------------------------

    def session(self, phase: str, succeeded: bool, reason_code: Optional[str] = None, context: Optional[McpAuditContext] = None) -> Optional[AuditTrailEntry]:
        outcome = "succeeded" if succeeded else ("failed" if phase == "expired" else "denied")
        details: Dict[str, Any] = {"family": "session", "phase": phase}
        if reason_code is not None:
            details["reasonCode"] = reason_code
        return self._record(self._input(f"session.{phase}", "session", outcome, details, reason_code), context)

    def proof(
        self,
        phase: str,
        outcome: str,
        proof_digest: Optional[str] = None,
        verification_code: Optional[str] = None,
        reason_code: Optional[str] = None,
        context: Optional[McpAuditContext] = None,
    ) -> Optional[AuditTrailEntry]:
        details: Dict[str, Any] = {"family": "proof", "phase": phase}
        if proof_digest is not None:
            details["proofDigest"] = proof_digest
        if verification_code is not None:
            details["verificationCode"] = verification_code
        return self._record(self._input(f"proof.{phase}", "proof", outcome, details, reason_code), context)

    def delegation(
        self,
        phase: str,
        delegation_ref: str,
        outcome: str,
        reason_code: Optional[str] = None,
        parent_ref: Optional[str] = None,
        context: Optional[McpAuditContext] = None,
    ) -> Optional[AuditTrailEntry]:
        details: Dict[str, Any] = {"family": "delegation", "phase": phase, "delegationRef": delegation_ref}
        if parent_ref is not None:
            details["parentRef"] = parent_ref
        return self._record(self._input(f"delegation.{phase}", "delegation", outcome, details, reason_code), context)

    def outbound_attached(self, attachment: Any, target_did: Optional[str] = None, context: Optional[McpAuditContext] = None) -> Optional[AuditTrailEntry]:
        """Story L3-D (L3.26): one outbound delegation attachment (an
        OutboundAttachment), as ``delegation.outbound_attached``: the chain
        string as the action name (verbatim up to 256 characters, else its
        digest), the target as the resource (its DID when given, else the
        did:web of the audience host), the forwarded credential's reference,
        digest and the chain's digests root first, the agent as actor and the
        Responsible Party."""
        chain = list(attachment.chain)
        leaf = chain[-1] if chain else None
        parent = chain[-2] if len(chain) > 1 else None
        leaf_ref = delegation_ref(leaf) or UNKNOWN_DELEGATION_REF
        parent_ref = delegation_ref(parent) if parent is not None else None
        target = target_did
        if target is None:
            try:
                target = did_web_for(attachment.audience)
            except Exception:  # noqa: BLE001 - an audience that names no host has no DID
                target = None
        authorization: Dict[str, Any] = {"source": "delegation", "decision": "allowed", "delegationRef": leaf_ref}
        digest = credential_digest(leaf)
        if digest is not None:
            authorization["delegationCredentialDigest"] = digest
        digests = delegation_chain_digests(chain)
        if digests is not None:
            authorization["delegationChainDigests"] = digests
        details: Dict[str, Any] = {"family": "delegation", "phase": "outbound_attached", "delegationRef": leaf_ref}
        if parent_ref is not None:
            details["parentRef"] = parent_ref
        event = {
            "eventType": "delegation.outbound_attached",
            "action": {"category": "delegation.outbound", "name": attachment.chain_string},
            "outcome": "succeeded",
            "details": details,
        }
        merged: McpAuditContext = {
            "actor": pairwise_did(attachment.agent_did),
            "responsibleParty": pairwise_did(attachment.responsible_party),
            "authorization": authorization,
            "causationId": attachment.jti,
        }
        if attachment.correlation_id is not None:
            merged["correlationId"] = attachment.correlation_id
        merged.update(context or {})
        return self._record(event, merged, resource=public_did(target) if target is not None else None)

    def outbound_audit(self, target_did: Optional[Callable[[Any], Optional[str]]] = None) -> Callable[[Any], None]:
        """``with_delegation``'s ``audit``: every outbound attachment recorded by ``outbound_attached``."""

        def record(attachment: Any) -> None:
            self.outbound_attached(attachment, target_did(attachment) if target_did is not None else None)

        return record

    def authorization(
        self,
        phase: str,
        outcome: str,
        reason_code: Optional[str] = None,
        grant_ref: Optional[str] = None,
        tool_name: Optional[str] = None,
        context: Optional[McpAuditContext] = None,
    ) -> Optional[AuditTrailEntry]:
        details: Dict[str, Any] = {"family": "authorization", "phase": phase}
        if grant_ref is not None:
            details["grantRef"] = grant_ref
        event_type = "grant.used" if phase == "grant_used" else f"authorization.{phase}"
        return self._record(self._input(event_type, "authorization", outcome, details, reason_code), context, tool_name)

    def tool(
        self,
        phase: str,
        outcome: str,
        tool_name: Optional[str] = None,
        attempt: str = "1",
        reason_code: Optional[str] = None,
        context: Optional[McpAuditContext] = None,
    ) -> Optional[AuditTrailEntry]:
        details = {"family": "tool", "phase": phase, "attempt": attempt}
        return self._record(self._input(f"tool.call.{phase}", "tool.call", outcome, details, reason_code), context, tool_name)

    # -- one tool call ----------------------------------------------------------

    @contextmanager
    def begin_tool_call(
        self,
        tool_name: Optional[str] = None,
        correlation_id: Optional[str] = None,
        actor: Optional[PartyRef] = None,
    ) -> Iterator[ToolCallAudit]:
        """Starts one tool call's audit: records ``session.established``, then
        yields the call with itself as the current context, so a gate sink
        called inside attributes its events to this call (same correlation
        id, same actor). Call ``started()`` / ``completed()`` / ``failed()`` /
        ``denied()`` as the call goes. ``correlation_id`` defaults to
        ``audit_<uuid>``."""
        call = ToolCallAudit(
            self,
            correlation_id or f"audit_{uuid.uuid4()}",
            tool_name,
            actor,
        )
        self.session("established", True, context=call.context())
        token = _CURRENT_CALL.set(call)
        try:
            yield call
        finally:
            _CURRENT_CALL.reset(token)

    # -- the gate's decisions ---------------------------------------------------

    def tool_audit_sink(self) -> AuditSink:
        """The middleware's ``audit_sink``: translates each authorization
        decision into the typed events. A KYA-OS caller (story F-2):
        ``proof.verified``, its verification code naming the level the local
        verifier derived (and ``_CACHED`` when a status was not read live),
        then ``authorization.approved`` or ``authorization.denied`` (reason
        ``needs_authorization`` for an L3-E challenge); a request proof the
        verifier refused is ``proof.rejected`` by its first reason code, and
        nothing else. Story C-C: the verification code also names L3-minus and
        an unfused ``cnf``, and a call below the tool's minimum level is
        ``proof.verified`` then ``authorization.denied`` with reason
        ``proof_level_insufficient``. An OAuth caller: only the authorization event, with the
        subject as a keyed commitment. A HelixID OAuth caller: only the authorization event, its agent DID the actor
        and its consent grant the ``grantRef`` (source ``grant``). A legacy caller: only the authorization event, its
        owner as a keyed commitment. Every decision of an identified caller carries ``verificationCode: auth:<method>``."""

        def sink(event: ToolAuditEvent) -> None:
            call = _CURRENT_CALL.get()
            actor = self._actor_of(event)
            if actor is None and call is not None:
                actor = call.actor
            if call is not None and call.actor is None and actor is not None:
                call.actor = actor
            base: McpAuditContext = {}
            if actor is not None:
                base["actor"] = actor
            if isinstance(event.get("correlationId"), str):
                base["correlationId"] = event["correlationId"]
            tool_name = event.get("toolName") if isinstance(event.get("toolName"), str) else None
            scope_id = event.get("requiredScope") if isinstance(event.get("requiredScope"), str) else None
            allowed = event.get("result") == "allowed"
            kyaos = event.get("authMethod") == "kyaos"
            reason = event.get("reason") if isinstance(event.get("reason"), str) else None
            level_refused = kyaos and not allowed and event.get("requiredLevel") is not None
            reason_code = event.get("reasonCode") if isinstance(event.get("reasonCode"), str) else None
            if event.get("authMethod") == "none":
                # A caller the gate could not identify: the refusal, with no actor (what it claimed stays in the sink's event only).
                self.authorization("denied", "denied", reason_code=reason_code or "unidentified", context=base, tool_name=tool_name)
                return
            if kyaos and not allowed and not level_refused and scope_id is None and reason is not None and reason not in _GUARD_REASONS:
                # The local verifier refused the request proof: its reasons are codes, the first one names the refusal.
                self.proof("rejected", "denied", reason_code=reason.split(",")[0].strip() or "proof_invalid", context=base)
                return
            if kyaos:
                self.proof("verified", "succeeded", verification_code=_kyaos_verification_code(event), context=dict(base))
            decision = "allowed" if allowed else "denied"
            method = str(event.get("authMethod"))
            # How the caller got in rides in the decision itself: the source of its authority and `auth:<method>`.
            authorization: Dict[str, Any] = {"source": _AUTHORIZATION_SOURCE.get(method, "policy"), "decision": decision}
            if scope_id is not None:
                authorization["scopeId"] = scope_id
            if method == "helix-oauth" and isinstance(event.get("credentialId"), str):
                authorization["grantRef"] = event["credentialId"]
            authorization["verificationCode"] = auth_verification_code(method)
            context = {**base, "authorization": authorization}
            if allowed:
                self.authorization("approved", "succeeded", context=context, tool_name=tool_name)
            else:
                self.authorization(
                    "denied",
                    "denied",
                    # KYA-OS story L3-E: a signed needs_authorization challenge keeps its reason; story C-C: a level refusal is its own code.
                    reason_code=(
                        LEVEL_INSUFFICIENT_REASON
                        if level_refused
                        else reason_code
                        if reason_code is not None
                        else "needs_authorization"
                        if event.get("reason") == "needs_authorization"
                        else "insufficient_scope" if scope_id is not None else "tool_not_permitted"
                    ),
                    context=context,
                    tool_name=tool_name,
                )

        return sink

    def _actor_of(self, event: ToolAuditEvent) -> Optional[PartyRef]:
        if event.get("authMethod") == "oauth":
            subject = event.get("oauthSubject")
            return self.oauth_actor(subject) if isinstance(subject, str) else None
        if event.get("authMethod") == "legacy":
            principal = event.get("legacyPrincipal")
            return self.legacy_actor(principal) if isinstance(principal, str) else None
        agent_did = event.get("agentDid")
        return pairwise_did(agent_did) if isinstance(agent_did, str) else None

    # -- recording --------------------------------------------------------------

    @staticmethod
    def _input(event_type: str, category: str, outcome: str, details: Dict[str, Any], reason_code: Optional[str]) -> Dict[str, Any]:
        event: Dict[str, Any] = {"eventType": event_type, "action": {"category": category}, "outcome": outcome}
        if reason_code is not None:
            event["reason"] = {"code": reason_code}
        event["details"] = details
        return event

    def _record(
        self, event: Dict[str, Any], context: Optional[McpAuditContext], tool_name: Optional[str] = None, resource: Any = ...
    ) -> Optional[AuditTrailEntry]:
        """Fills the context (explicit members over the current call's) and the resource, applies the tool-name policy, records."""
        call = _CURRENT_CALL.get()
        context = context or {}
        correlation_id = context.get("correlationId")
        if correlation_id is None and call is not None:
            correlation_id = call.correlation_id
        actor = context.get("actor")
        if actor is None and call is not None:
            actor = call.actor
        if correlation_id is not None:
            event["correlationId"] = correlation_id
        if context.get("causationId") is not None:
            event["causationId"] = context["causationId"]
        if actor is not None:
            event["actor"] = actor
        if context.get("responsibleParty") is not None:
            event["responsibleParty"] = context["responsibleParty"]
        if resource is not ...:
            if resource is not None:  # an explicit None: the event names no resource, never this server instead
                event["resource"] = resource
        elif self.service_did is not None:
            event["resource"] = public_did(self.service_did)
        if context.get("authorization") is not None:
            event["authorization"] = context["authorization"]
        if tool_name is not None and self.include_tool_names:
            event["action"] = {**event["action"], "name": tool_name}
        try:
            return self.trail.record(event)
        except Exception as error:  # noqa: BLE001 - reported to on_error when one is set
            if self.on_error is None:
                raise
            self.on_error(error)
            return None


def create_mcp_audit_trail(
    reporter: TypedAuditSink,
    service_did: Optional[str] = None,
    source_id: Optional[str] = None,
    producer: Optional[PartyRef] = None,
    tenant_ref: Optional[PartyRef] = None,
    include_tool_names: bool = False,
    oauth_subject_key: Optional[bytes] = None,
    clock: Optional[Callable[[], int]] = None,
    new_event_id: Optional[Callable[[], str]] = None,
    on_error: Optional[Callable[[BaseException], None]] = None,
) -> McpAuditTrail:
    """``McpAuditTrail(...)``, as JS's ``createMcpAuditTrail`` (plus the Python-only ``on_error``)."""
    return McpAuditTrail(
        reporter,
        service_did=service_did,
        source_id=source_id,
        producer=producer,
        tenant_ref=tenant_ref,
        include_tool_names=include_tool_names,
        oauth_subject_key=oauth_subject_key,
        clock=clock,
        new_event_id=new_event_id,
        on_error=on_error,
    )


__all__: List[str] = [
    "AuditContext",
    "AuditSink",
    "McpAuditContext",
    "McpAuditTrail",
    "AUTH_VERIFICATION_PREFIX",
    "LEGACY_PRINCIPAL_KEY_ID",
    "OAUTH_SUBJECT_KEY_ID",
    "auth_verification_code",
    "ToolAuditEvent",
    "ToolCallAudit",
    "create_mcp_audit_trail",
    "current_tool_call",
]
