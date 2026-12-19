# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""One shape for every identified caller, however it got in (parity with helix-sdk-js's ``principal.ts``):

- ``kyaos``: ``id`` and ``agent_did`` are the proof's DID; ``credential_id`` the chain's root, if any; a verified agent.
- ``helix-oauth``: ``id`` and ``agent_did`` are the Helix-held agent (``act.sub``); ``subject`` the hashed user (``sub``);
  ``issuer``, ``client_id``; ``credential_id`` the consent grant; a verified agent.
- ``oauth``: ``id`` is ``oauth:<iss>#<sub>``; ``subject``, ``issuer``, ``client_id``; not a verified agent.
- ``legacy``: ``id`` is ``legacy:<principalId>``; ``legacy`` what the provider's validator said; not a verified agent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

#: The auth methods whose caller is a verified agent: a DID HelixID vouches for.
VERIFIED_AUTH_METHODS = ("kyaos", "helix-oauth")


@dataclass(frozen=True)
class LegacyIdentity:
    """Legacy callers: what the provider's validator said about the key (never the key)."""

    principal_id: str
    label: Optional[str] = None


@dataclass(frozen=True)
class HelixPrincipal:
    auth_method: str
    """``kyaos``, ``helix-oauth``, ``oauth`` or ``legacy``."""
    id: str
    """A stable id for the caller, unique across auth methods."""
    verified_agent: bool
    """True for a KYA-OS agent or a HelixID OAuth agent: what ``credentials_required`` asks for."""
    scopes: List[str] = field(default_factory=list)
    agent_did: Optional[str] = None
    subject: Optional[str] = None
    issuer: Optional[str] = None
    client_id: Optional[str] = None
    credential_id: Optional[str] = None
    level: Optional[str] = None
    proof_assurance: Optional[str] = None
    legacy: Optional[LegacyIdentity] = None


def _root_id_of(chain: Any) -> Optional[str]:
    root = chain[0] if isinstance(chain, list) and chain else None
    identifier = root.get("id") if isinstance(root, Mapping) else None
    return identifier if isinstance(identifier, str) and identifier else None


def principal_of(caller: Mapping[str, Any]) -> Optional[HelixPrincipal]:
    """The principal of an identified caller (the gate's camelCase caller fields); None for ``none`` (an open method)."""
    method = caller.get("authMethod")
    scopes = list(caller.get("scopes") or [])
    if method == "kyaos":
        agent_did = caller.get("agentDid")
        return HelixPrincipal(
            auth_method="kyaos",
            id=agent_did or "kyaos:unknown",
            verified_agent=True,
            scopes=scopes,
            agent_did=agent_did,
            credential_id=_root_id_of(caller.get("chain")),
            level=caller.get("level"),
            proof_assurance=caller.get("proofAssurance"),
        )
    if method == "helix-oauth":
        return HelixPrincipal(
            auth_method="helix-oauth",
            id=caller["agentDid"],
            verified_agent=True,
            scopes=scopes,
            agent_did=caller["agentDid"],
            subject=caller.get("oauthSubject"),
            issuer=caller.get("oauthIssuer"),
            client_id=caller.get("clientId"),
            credential_id=caller.get("credentialId"),
        )
    if method == "oauth":
        return HelixPrincipal(
            auth_method="oauth",
            id=f"oauth:{caller.get('oauthIssuer') or ''}#{caller.get('oauthSubject') or ''}",
            verified_agent=False,
            scopes=scopes,
            subject=caller.get("oauthSubject"),
            issuer=caller.get("oauthIssuer"),
            client_id=caller.get("clientId"),
        )
    if method == "legacy":
        principal_id = caller.get("legacyPrincipal") or ""
        return HelixPrincipal(
            auth_method="legacy",
            id=f"legacy:{principal_id}",
            verified_agent=False,
            scopes=scopes,
            legacy=LegacyIdentity(principal_id=principal_id, label=caller.get("legacyLabel")),
        )
    return None


def principal_dict(principal: HelixPrincipal) -> Dict[str, Any]:
    """The principal as JSON-shaped camelCase, as helix-sdk-js hands it out (members that do not apply left out)."""
    out: Dict[str, Any] = {"authMethod": principal.auth_method, "id": principal.id, "verifiedAgent": principal.verified_agent, "scopes": list(principal.scopes)}
    for key, value in (
        ("agentDid", principal.agent_did),
        ("subject", principal.subject),
        ("issuer", principal.issuer),
        ("clientId", principal.client_id),
        ("credentialId", principal.credential_id),
        ("level", principal.level),
        ("proofAssurance", principal.proof_assurance),
    ):
        if value is not None:
            out[key] = value
    if principal.legacy is not None:
        out["legacy"] = {"principalId": principal.legacy.principal_id, **({"label": principal.legacy.label} if principal.legacy.label is not None else {})}
    return out


__all__ = ["VERIFIED_AUTH_METHODS", "HelixPrincipal", "LegacyIdentity", "principal_dict", "principal_of"]
