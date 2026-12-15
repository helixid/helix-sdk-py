# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
An agent hands work to another agent: the Python twin of helix-sdk-js's
``kyaos.handOff``. The agent signs the link itself, with its own Signer; Helix
signs nothing.

0. It checks the delegation depth limits first (Harish, 2026-11-30): its own,
   and that of every agent that signed a link of the chain it passes on, read
   from their cards' base visas. A link that would go too deep is never
   signed. The service checks again when the call arrives; that check is the
   one that counts.
1. The agent asks Helix for a revocation entry on its own list, in a request
   it signs (``helix-status-entry+jwt``).
2. It signs the link: a first link of its own (a hand-off it starts), or a
   link under a chain it holds (it passes on a user's consent).
3. When it holds its own key it signs its own list too, so the list is
   served; Helix signs it for a key Helix holds.
4. It hands Helix the copy of the link (``helix-link-copy+jwt``), which Helix
   checks and keeps like every credential it signs itself.

The chain then travels inside the request (``with_request_proof(..., chain=...)``).
Synchronous, over a ``requests``-shaped ``http`` like :mod:`helix_sdk.consent`.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from .credentials import build_delegation_hop, first_link_input, sign_data_integrity
from .crypto.jws import Signer, sign_jws
from .custody import HelixCustodialSigner
from .document_limits import DocumentTooLargeError, response_json_document
from .entity_card import card_endpoint_of
from .verifier.attestation import whole_number
from .verifier.resolve import create_did_resolver

STATUS_ENTRY_REQUEST_TYP = "helix-status-entry+jwt"
LINK_COPY_REQUEST_TYP = "helix-link-copy+jwt"

Http = Any
"""``requests``-shaped: ``get(url, timeout=…)``, ``post(url, json=…, timeout=…)`` and ``put(url, json=…, timeout=…)``
returning a response with ``status_code`` and ``json()``."""


class HandOffError(Exception):
    """A step of a hand-off that Helix refused or could not be reached for. ``step`` says which: ``depth`` (a
    delegation depth limit the link would break, checked before anything is sent), ``entry``, ``list`` or ``copy``;
    ``status`` is the HTTP status Helix answered with, or None when it did not answer."""

    def __init__(self, step: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.step = step
        self.status = status


def _http(http: Optional[Http]) -> Http:
    if http is not None:
        return http
    import requests

    return requests


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _body(response: Any) -> Any:
    try:
        return response.json()
    except Exception:  # noqa: BLE001 - a body that is not JSON reads as none
        return None


def card_depth_limit(card: Any, did: str) -> Optional[int]:
    """An agent's delegation depth limit as its card shows it: the smallest ``maxDelegationDepth`` among its base
    visas (attestations about it). None when none names one. The signatures are the service's to check; this is
    the early warning."""
    capabilities = card.get("capabilities") if isinstance(card, Mapping) else None
    limits: List[int] = []
    for capability in capabilities if isinstance(capabilities, list) else []:
        attestations = capability.get("attestations") if isinstance(capability, Mapping) else None
        for attestation in attestations if isinstance(attestations, list) else []:
            vc = attestation.get("vc") if isinstance(attestation, Mapping) else None
            subject = vc.get("credentialSubject") if isinstance(vc, Mapping) else None
            if not isinstance(subject, Mapping) or subject.get("id") != did:
                continue
            limit = whole_number(subject.get("maxDelegationDepth"))
            if limit is not None:
                limits.append(limit)
    return min(limits) if limits else None


def _default_card_resolver(http: Http) -> Callable[[str], Any]:
    """The card a DID's document points to, read over ``http``; None when it points to none, or the card is not served
    or is over the document size limit (measured on the raw body, before it is parsed)."""

    def fetch_json(url: str) -> Any:
        response = http.get(url, timeout=10)
        if response.status_code >= 300:
            return None
        try:
            return response_json_document(response)
        except DocumentTooLargeError:
            return None

    resolve_did = create_did_resolver(fetch_json)

    def resolve(did: str) -> Any:
        endpoint = card_endpoint_of(resolve_did(did))
        return None if endpoint is None else fetch_json(endpoint)

    return resolve


def _check_depth(chain: Sequence[Mapping[str, Any]], signer_did: str, resolve_card: Callable[[str], Any]) -> None:
    """Raises HandOffError (``depth``) when the new link would put more links below an agent than its base visas
    allow: the signer itself, and every agent that signed a link of ``chain``."""
    # The issuer of each link that an agent signed, with how many links will sit below it once the new one is added.
    total = len(chain) + 1
    signers = [(link.get("issuer"), total - index) for index, link in enumerate(chain) if (link.get("credentialSubject") or {}).get("issuerType") == "agent"]
    signers.append((signer_did, 1))
    for did, below in signers:
        try:
            card = resolve_card(did)
        except Exception as error:  # noqa: BLE001 - any failure to read the card stops the hand-off here
            raise HandOffError("depth", f"the card of {did} could not be read for its delegation depth limit: {error}") from error
        limit = card_depth_limit(card, did)
        if limit is None:
            raise HandOffError("depth", f"{did} names no delegation depth limit in its base visas: a service would refuse the chain")
        if below > limit:
            raise HandOffError("depth", f"{did} allows {limit} link(s) below it; this link would put {below} below it")


class _Context:
    def __init__(self, base: str, http: Http, signer: Signer, now: float) -> None:
        self.base = base
        self.http = http
        self.signer = signer
        self.now = now

    def send(self, step: str, method: str, path: str, body: Any = None) -> Any:
        url = f"{self.base}{path}"
        try:
            if method == "GET":
                response = self.http.get(url, timeout=10)
            else:
                response = getattr(self.http, method.lower())(url, json=body, timeout=10)
        except Exception as error:  # no answer at all
            raise HandOffError(step, f"Helix could not be reached: {error}") from error
        answer = _body(response)
        if response.status_code >= 300:
            error = answer.get("error") if isinstance(answer, Mapping) else None
            code = error.get("code") if isinstance(error, Mapping) else None
            message = error.get("message") if isinstance(error, Mapping) else None
            said = f"{code if code is not None else response.status_code}{'' if message is None else f' {message}'}"
            raise HandOffError(step, f"Helix refused {method} {path}: {said}", response.status_code)
        return answer

    def signed(self, typ: str, path: str, claims: Mapping[str, Any]) -> Dict[str, str]:
        """A request the agent signs for ``path``, carrying ``claims``."""
        payload = {**claims, "iss": self.signer.did, "aud": f"{self.base}{path}", "iat": int(self.now), "jti": f"urn:uuid:{uuid.uuid4()}"}
        return {"request": sign_jws(payload, self.signer, header={"typ": typ})}


def hand_off(
    helix_url: str,
    signer: Signer,
    invoker: str,
    scopes: Sequence[str],
    *,
    chain: Optional[Sequence[Mapping[str, Any]]] = None,
    service_did: Optional[str] = None,
    valid_until: Optional[str] = None,
    caveats: Optional[Sequence[Mapping[str, Any]]] = None,
    sign_own_list: Optional[bool] = None,
    http: Optional[Http] = None,
    resolve_card: Optional[Callable[[str], Any]] = None,
    check_depth: bool = True,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Signs a link to ``invoker`` and has Helix keep its copy: a hand-off of the agent's own when no ``chain`` is
    given, else a link under the last link of ``chain`` (which must have been given to this agent).

    ``helix_url`` is Helix's API base URL, where the agent's list is hosted; ``signer`` the Signer of the agent
    handing on: it signs the requests, the link and (with its own key) its own list. ``scopes`` are the scopes
    handed on: never more than the agent holds itself, nor more than the chain allows. ``chain`` is the chain the
    agent holds, root first, to pass on (a user's consent). ``service_did`` is the service the chain is for,
    required when the agent starts a hand-off (no ``chain``). ``valid_until`` (RFC 3339) defaults to the end of the
    parent link, or one hour for a hand-off of its own. ``sign_own_list``: whether the agent signs its own list
    after taking an entry; by default when it holds its own key (any Signer but ``HelixCustodialSigner``).
    ``resolve_card(did)`` reads an agent's Entity Card for the depth check; by default the card its DID document
    points to, over ``http``. ``check_depth=False`` leaves that check to the service. ``now`` is seconds since the
    epoch.

    Returns ``{link, chain}``: the link the agent signed, and what the receiving agent carries (the chain passed
    on with the new link last). Raises HandOffError naming the step that failed (``depth`` before anything is
    sent), or the link builder's ValueError for an input the link schema refuses."""
    context = _Context(helix_url.rstrip("/"), _http(http), signer, now if now is not None else time.time())
    held: List[Dict[str, Any]] = [dict(link) for link in (chain or [])]
    parent = held[-1] if held else None
    if parent is None and service_did is None:
        raise ValueError("hand_off: service_did is required to start a hand-off of your own")
    parent_subject: Mapping[str, Any] = (parent or {}).get("credentialSubject") or {}
    if parent is not None and parent_subject.get("invoker") != signer.did:
        raise ValueError(f"hand_off: the last link of the chain was given to {parent_subject.get('invoker')}, not {signer.did}")

    # 0. The depth limits, before anything is asked or signed.
    if check_depth is not False:
        _check_depth(held, signer.did, resolve_card if resolve_card is not None else _default_card_resolver(context.http))

    # 1. An entry on the agent's own list.
    entry = context.send("entry", "POST", "/v1/status-list/entries", context.signed(STATUS_ENTRY_REQUEST_TYP, "/v1/status-list/entries", {}))

    # 2. The link.
    common: Dict[str, Any] = {"invoker": invoker, "allowed_action": list(scopes), "status_entry": entry}
    if caveats is not None:
        common["caveats"] = caveats
    if parent is None:
        first = {**common, "invocation_target": service_did, "valid_until": valid_until if valid_until is not None else _iso(context.now + 3600)}
        arguments = first_link_input(first, signer.did)
    else:
        root = held[0]
        root_subject = root.get("credentialSubject") or {}
        arguments = {
            **common,
            "parent_capability": parent_subject.get("id"),
            "invocation_target": parent_subject.get("invocationTarget"),
            "valid_until": valid_until if valid_until is not None else parent.get("validUntil"),
            "on_behalf_of": root_subject.get("onBehalfOf") if root_subject.get("onBehalfOf") is not None else root.get("issuer"),
            "issuer_type": "agent",
        }
    link = build_delegation_hop(signer, **arguments)

    # 3. With its own key the agent signs its own list; Helix serves nothing for it until it has.
    if sign_own_list if sign_own_list is not None else not isinstance(signer, HelixCustodialSigner):
        path = f"/v1/status-list/{str(entry.get('statusListCredential')).split('/')[-1]}"
        unsigned = context.send("list", "GET", f"{path}/unsigned")
        context.send("list", "PUT", path, sign_data_integrity(unsigned, signer, _iso(context.now)))

    # 4. Helix keeps the copy.
    context.send("copy", "POST", "/v1/status-list/links", context.signed(LINK_COPY_REQUEST_TYP, "/v1/status-list/links", {"link": link}))
    return {"link": link, "chain": [*held, link]}
