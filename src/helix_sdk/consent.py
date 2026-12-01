# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
User consent, both sides, over Helix's consent API: the Python twin of
helix-sdk-js's ``kyaos.consent``. The first link of an agent's chain (the
grant) is signed by the user's own did:key on the Helix-hosted consent page,
for as long as the user chose there; neither the service nor the SDK ever
holds a key able to sign as the user.

Service side (the middleware uses these): :func:`create_consent_request`
submits the unsigned grant for one of the service's users in a request the
service signs (``helix-consent-request+jwt``) and answers the consent page URL,
the ``authorizationUrl`` of the signed ``needs_authorization`` challenge;
:func:`withdraw_consent`: the user withdrew in the service's settings, and
Helix revokes the grant under the user's key.

Agent side: :func:`call_with_consent` is the whole loop in one call. It sends
the tool call with the grant it holds; when the service asks for the user's
consent it checks the service's signature on that answer, reads back a grant
the user already gave (after a restart nothing was kept in a file), or hands
the app the link and waits for the user, then sends the call again. Grants are
kept per user and service, in memory (:class:`ConsentGrants`) or any
:class:`ConsentGrantStore` (:class:`FileConsentGrantStore` outlives a restart).
A challenge that starts at the service names its Helix
(:func:`verify_service_helix`), which the agent asks about the request made for
it (:func:`find_challenge_consent`, :func:`await_challenge_consent`). A grant is never
renewed: when it ends, or the user withdraws it, the user is asked again. The
steps on their own: :func:`await_consent_hop` (the grant once the user
approved, checked by :func:`verify_consent_hop`) and
:func:`find_consent_grants` (the live grants Helix holds for this agent).
:func:`withdraw_consent`: the user tells the agent to stop; the agent
withdraws the grant in a request it signs.

Both sides: :func:`list_consent_grants` lists the grants the signer may read
(an agent, those given to it; a service, those given at it).

Every request carries a JWS, never key material; signing goes through the
Signer.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, Union
from urllib.parse import quote, unquote, urlsplit

from .credentials import evaluate_delegation_chain, invoker_of, link_origin_problems, validate_credential, verify_data_integrity
from .crypto.jws import Signer, sign_jws
from .errors import ConsentFlowError
from .needs_authorization import handle_needs_authorization, is_needs_authorization
from .request_proof import with_request_proof
from .response_proof import DidResolver, as_did_resolver
from .verifier.resolve import did_key_document

CONSENT_REQUEST_TYP = "helix-consent-request+jwt"
CONSENT_LOOKUP_TYP = "helix-consent-lookup+jwt"
CONSENT_WITHDRAWAL_TYP = "helix-consent-withdrawal+jwt"
#: A service handing its logged-in user to Helix's consent page.
CONSENT_PASS_TYP = "helix-consent-pass+jwt"
#: The longest a consent pass may live; Helix refuses a longer one.
CONSENT_PASS_MAX_SECONDS = 120


class ConsentReasons:
    REQUEST_REFUSED = "consent_request_refused"
    HOP_INVALID = "consent_hop_invalid"
    NOT_APPROVED = "consent_not_approved"
    TIMEOUT = "consent_timeout"
    LOOKUP_REFUSED = "consent_lookup_refused"
    WITHDRAWAL_REFUSED = "consent_withdrawal_refused"
    URL_INVALID = "consent_url_invalid"
    #: Helix could not be reached (the request never got an answer).
    UNREACHABLE = "consent_unreachable"
    #: The Helix a challenge names is not the one the service's DID document names.
    HELIX_URL_MISMATCH = "helix_url_mismatch"


Http = Any
"""``requests``-shaped: ``get(url, timeout=…)`` and ``post(url, json=…, timeout=…)`` returning a response with ``status_code`` and ``json()``."""


def _http(http: Optional[Http]) -> Http:
    if http is not None:
        return http
    import requests

    return requests


def _iso(value: Union[datetime, str]) -> str:
    if isinstance(value, str):
        return value
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_time(value: Any) -> Optional[float]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def unsigned_root_grant(
    agent_did: str,
    service_did: str,
    scopes: Sequence[str],
    valid_until: Union[datetime, str],
    caveats: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """The unsigned grant a service fills from its catalog (SPEC.md §6.10). ``valid_until`` is the longest the
    user may allow; the user chooses this or less on the consent page."""
    subject: Dict[str, Any] = {
        "invoker": agent_did,
        "invocationTarget": service_did,
        "parentCapability": service_did,
        "allowedAction": list(scopes),
    }
    if caveats is not None:
        subject["caveats"] = [dict(caveat) for caveat in caveats]
    return {"validUntil": _iso(valid_until), "credentialSubject": subject}


def _signed_request(body: Mapping[str, Any], signer: Signer, typ: str, audience: str, now: Optional[float]) -> str:
    claims = {**body, "iss": signer.did, "aud": audience, "iat": int(now if now is not None else time.time()), "jti": f"urn:uuid:{uuid.uuid4()}"}
    return sign_jws(claims, signer, header={"typ": typ})


def _body(response: Any) -> Any:
    try:
        return response.json()
    except Exception:  # noqa: BLE001 - a body that is not JSON reads as none
        return None


def _post(http: Http, url: str, request: str) -> Any:
    try:
        return _http(http).post(url, json={"request": request}, timeout=10)
    except Exception as error:  # no answer at all: an outage, never a refusal
        raise ConsentFlowError(ConsentReasons.UNREACHABLE, f"Helix could not be reached: {error}", 503) from error


def _refusal(reason: str, what: str, status: int, body: Any) -> ConsentFlowError:
    error = body.get("error") if isinstance(body, Mapping) else None
    code = error.get("code") if isinstance(error, Mapping) else None
    message = error.get("message") if isinstance(error, Mapping) else None
    return ConsentFlowError(reason, f"{what}: {code or status} {message or ''}".strip(), status, code if isinstance(code, str) else None)


def _trim(url: str) -> str:
    return url.rstrip("/")


def create_consent_request(
    helix_url: str,
    signer: Signer,
    service_user_id: str,
    grant: Mapping[str, Any],
    *,
    display: Optional[Mapping[str, Any]] = None,
    return_url: Optional[str] = None,
    challenge_ref: Optional[str] = None,
    reuse_live_grant: Optional[bool] = None,
    http: Optional[Http] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Service side: ``POST /v1/consent/requests``. Returns ``{id, authorizationUrl, resultUrl, expiresAt, status}``:
    ``status`` is ``approved`` at once when a live grant was reused (``consentId`` names it), else ``pending``.

    ``return_url`` is where the page sends the user back, with ``consent=approved|denied&request=<id>``.
    ``challenge_ref`` is the start reference of the challenge this request answers: the agent asks Helix about the
    request by it. ``reuse_live_grant`` answers the request at once with a live grant this user already gave this
    agent that covers it."""
    audience = f"{_trim(helix_url)}/v1/consent/requests"
    body: Dict[str, Any] = {"serviceUserId": service_user_id, "grant": dict(grant)}
    if display is not None:
        body["display"] = dict(display)
    if return_url is not None:
        body["returnUrl"] = return_url
    if challenge_ref is not None:
        body["challengeRef"] = challenge_ref
    if reuse_live_grant is not None:
        body["reuseLiveGrant"] = reuse_live_grant
    response = _post(http, audience, _signed_request(body, signer, CONSENT_REQUEST_TYP, audience, now))
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.REQUEST_REFUSED, "Helix refused the consent request", response.status_code, answer)
    if not isinstance(answer, Mapping) or not isinstance(answer.get("id"), str) or not isinstance(answer.get("authorizationUrl"), str):
        raise ConsentFlowError(ConsentReasons.REQUEST_REFUSED, "Helix answered the consent request without an authorizationUrl", 502)
    return dict(answer)


def sign_consent_pass(
    helix_url: str,
    signer: Signer,
    request_id: str,
    service_user_id: str,
    *,
    ttl_seconds: int = CONSENT_PASS_MAX_SECONDS,
    now: Optional[float] = None,
) -> str:
    """Service side: the pass that opens Helix's consent page for one request and the user the service just
    logged in. Short-lived (``ttl_seconds``, 1 to :data:`CONSENT_PASS_MAX_SECONDS`) and used once: the service
    redirects its user with it at once (:func:`consent_page_url`). Helix opens the page only with it."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= CONSENT_PASS_MAX_SECONDS:
        raise ValueError(f"sign_consent_pass: ttl_seconds must be a whole number from 1 to {CONSENT_PASS_MAX_SECONDS}")
    if not service_user_id:
        raise ValueError("sign_consent_pass: service_user_id names the logged-in user")
    issued = int(now if now is not None else time.time())
    body = {"consentRequestId": request_id, "serviceUserId": service_user_id, "exp": issued + ttl_seconds}
    return _signed_request(body, signer, CONSENT_PASS_TYP, consent_page_url(helix_url, request_id), issued)


def consent_page_url(helix_url: str, request_id: str, consent_pass: Optional[str] = None) -> str:
    """Helix's consent page for ``request_id``, with the service's pass when given (where the service redirects its user)."""
    page = f"{_trim(helix_url)}/consent/{quote(request_id, safe='')}"
    return page if consent_pass is None else f"{page}?pass={quote(consent_pass, safe='')}"


def withdraw_consent(helix_url: str, signer: Signer, consent_id: str, *, http: Optional[Http] = None, now: Optional[float] = None) -> Dict[str, Any]:
    """``POST /v1/consent/withdrawals``: Helix revokes the grant ``consent_id`` names under the user's key. Signed by
    the service the grant was given at (the user withdrew in its settings) or by the agent it was given to (the user
    said so in chat): ``signer`` is the Signer of either. Returns ``{consentId, userDid, revoked}``: the grant
    withdrawn, and every credential revoked (the grant and each link under it)."""
    audience = f"{_trim(helix_url)}/v1/consent/withdrawals"
    response = _post(http, audience, _signed_request({"consentId": consent_id}, signer, CONSENT_WITHDRAWAL_TYP, audience, now))
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.WITHDRAWAL_REFUSED, "Helix refused the withdrawal", response.status_code, answer)
    return dict(answer)


_PAGE_PATH = re.compile(r"^(.*)/consent/([^/]+)$")
_RESULT_PATH = "/v1/consent/requests/"


def consent_result_url(authorization_url: str) -> str:
    """Where Helix answers for the consent request an ``authorizationUrl`` names: ``<API>/consent/<id>`` → ``<API>/v1/consent/requests/<id>``."""
    try:
        parts = urlsplit(authorization_url)
    except ValueError as error:
        raise ConsentFlowError(ConsentReasons.URL_INVALID, f"not a URL: {authorization_url}") from error
    match = _PAGE_PATH.match(parts.path)
    if parts.scheme not in ("http", "https") or not parts.netloc or match is None:
        raise ConsentFlowError(ConsentReasons.URL_INVALID, f"not a Helix consent page URL: {authorization_url}")
    return f"{parts.scheme}://{parts.netloc}{match.group(1)}/v1/consent/requests/{match.group(2)}"


def helix_url_of(authorization_url: str) -> str:
    """The API base URL of the Helix deployment whose consent page ``authorization_url`` is."""
    result = consent_result_url(authorization_url)
    return result[: result.index(_RESULT_PATH)]


def fetch_consent_result(authorization_url: str, http: Optional[Http] = None) -> Dict[str, Any]:
    """``GET /v1/consent/requests/:id`` for the request ``authorization_url`` names. Returns
    ``{id, status, expiresAt}`` and, once approved, ``consentId`` (the grant's id: what a withdrawal names) and ``hop``."""
    response = _http(http).get(consent_result_url(authorization_url), timeout=10)
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.NOT_APPROVED, "Helix has no such consent request", response.status_code, answer)
    return dict(answer)


def _did_key_only(did: str) -> Optional[Mapping[str, Any]]:
    return did_key_document(did) if did.startswith("did:key:") else None


def verify_consent_hop(value: Any, agent_did: str, service_did: str, now: Optional[float] = None) -> Dict[str, Any]:
    """The grant the consent page signed, checked before the agent keeps or carries it: a §6.10 link whose
    issuer is a did:key and whose proof verifies from that DID alone (no lookup, no hosting), delegating to
    ``agent_did`` at ``service_did`` as a first link, not yet expired, and (where it says who it acts for) on
    behalf of the user who signed it. Raises ConsentFlowError."""

    def invalid(message: str) -> ConsentFlowError:
        return ConsentFlowError(ConsentReasons.HOP_INVALID, message)

    if not isinstance(value, Mapping) or validate_credential("hop", value):
        raise invalid("not a DelegationCredential")
    hop = dict(value)
    issuer = hop.get("issuer")
    if not isinstance(issuer, str) or not issuer.startswith("did:key:"):
        raise invalid("the root issuer must be the user did:key")
    if invoker_of(hop) != agent_did:
        raise invalid(f"the hop delegates to {invoker_of(hop)}, not {agent_did}")
    if hop["credentialSubject"].get("invocationTarget") != service_did:
        raise invalid(f"the hop targets {hop['credentialSubject'].get('invocationTarget')}, not {service_did}")
    now_s = now if now is not None else time.time()
    evaluation = evaluate_delegation_chain([hop], resource=service_did, now_ms=int(now_s * 1000))
    if not evaluation.ok:
        raise invalid(f"the hop is not a valid root: {', '.join(evaluation.reasons)}")
    origin = link_origin_problems([hop])
    if origin:
        raise invalid(f"the hop does not say who it acts for: {'; '.join(origin)}")
    issuer_type = hop["credentialSubject"].get("issuerType")
    if issuer_type is not None and issuer_type != "user":
        raise invalid(f"a grant is issued by a user, not by {issuer_type}")
    proof = verify_data_integrity(hop, _did_key_only)
    if not proof.ok:
        raise invalid(f"the user's signature does not verify: {proof.reason}")
    until = _parse_time(hop.get("validUntil"))
    if until is None or until <= now_s:
        raise invalid("the hop has expired")
    return hop


def await_consent_hop(
    authorization_url: str,
    agent_did: str,
    service_did: str,
    *,
    http: Optional[Http] = None,
    interval_seconds: float = 1.0,
    timeout_seconds: float = 300.0,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Agent side: polls the consent request the (verified) ``authorization_url`` names until the user decided.
    Returns ``{consentId, hop, helixUrl}`` (the grant's id, the grant once checked, Helix's API base URL); raises
    when declined, expired or too slow."""
    deadline = time.time() + timeout_seconds
    while True:
        result = fetch_consent_result(authorization_url, http)
        status = result.get("status")
        if status == "approved" and result.get("hop") is not None and result.get("consentId") is not None:
            hop = verify_consent_hop(result["hop"], agent_did, service_did)
            return {"consentId": result["consentId"], "hop": hop, "helixUrl": helix_url_of(authorization_url)}
        if status in ("denied", "expired"):
            raise ConsentFlowError(ConsentReasons.NOT_APPROVED, f"the consent request is {status}", 403)
        if time.time() >= deadline:
            raise ConsentFlowError(ConsentReasons.TIMEOUT, "the user did not decide in time", 408)
        sleep(interval_seconds)


def find_consent_grants(
    agent_did: str,
    service_did: str,
    signer: Signer,
    *,
    authorization_url: Optional[str] = None,
    helix_url: Optional[str] = None,
    service_user_id: Optional[str] = None,
    http: Optional[Http] = None,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Agent side: ``POST /v1/consent/grants``. The live grants a user gave this agent at ``service_did``, newest
    first, each checked like a new one (:func:`verify_consent_hop`); one that does not pass is left out. This is
    how an agent gets its grant back after a restart: nothing is kept in a file.

    ``signer`` is the agent's Signer: only grants given to the signing agent are returned, and ``agent_did`` must
    be its DID. ``authorization_url`` is the consent page URL of a challenge the service just answered with: the
    grants that already cover what that request asks, for that user (Helix's address is read from it). Without
    it: ``helix_url`` (Helix's API base URL) and ``service_user_id`` (the service's own id for the user)."""
    now_s = now if now is not None else time.time()
    body: Dict[str, Any]
    if authorization_url is not None:
        result = consent_result_url(authorization_url)
        at = result.index(_RESULT_PATH)
        base = result[:at]
        body = {"requestId": unquote(result[at + len(_RESULT_PATH):])}
    else:
        if helix_url is None or service_user_id is None:
            raise ConsentFlowError(ConsentReasons.LOOKUP_REFUSED, "find_consent_grants needs authorization_url, or helix_url and service_user_id")
        base = _trim(helix_url)
        body = {"serviceDid": service_did, "serviceUserId": service_user_id}
    audience = f"{base}/v1/consent/grants"
    response = _post(http, audience, _signed_request(body, signer, CONSENT_LOOKUP_TYP, audience, now_s))
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.LOOKUP_REFUSED, "Helix refused the grant lookup", response.status_code, answer)
    found = answer.get("grants") if isinstance(answer, Mapping) else None
    grants: List[Dict[str, Any]] = []
    for candidate in found if isinstance(found, list) else []:
        try:
            grants.append(verify_consent_hop(candidate, agent_did, service_did, now_s))
        except Exception:  # noqa: BLE001 - not a grant this agent can carry here: left out, as if Helix had not returned it
            continue
    return grants


#: The DID document service type naming a service's Helix.
HELIX_ID_SERVICE_TYPE = "HelixIdService"

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _url_host(url: str) -> Optional[str]:
    """The host of ``url`` with its port (the default one left out), as WHATWG URL's ``host``; None when it is no URL."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme:
        return None
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return host if port is None or port == _DEFAULT_PORTS.get(parts.scheme) else f"{host}:{port}"


def verify_service_helix(service_did: str, helix_url: str, resolve_did: Any) -> None:
    """Agent side: whether ``helix_url``, the Helix a service's (verified) challenge names, is that service's Helix.
    True when the service's DID document names it (a service entry of type ``HelixIdService``, which Helix writes on
    every service's DID document), or when the service DID is a did:web hosted on that Helix. Raises
    ConsentFlowError ``helix_url_mismatch`` otherwise: the agent then asks no Helix about the request. The agent's
    own Helix is never used for this. ``resolve_did`` is a resolver function or an object with ``resolve(did)``."""
    wanted = _trim(helix_url)
    host = _url_host(wanted)
    if host is None:
        raise ConsentFlowError(ConsentReasons.HELIX_URL_MISMATCH, f"the challenge names no usable Helix: {helix_url}")
    try:
        document = as_did_resolver(resolve_did)(service_did)
    except Exception:  # noqa: BLE001 - a document that cannot be read names nothing
        document = None
    named = document.get("service") if isinstance(document, Mapping) else None
    if isinstance(named, list) and any(
        isinstance(entry, Mapping)
        and entry.get("type") == HELIX_ID_SERVICE_TYPE
        and isinstance(entry.get("serviceEndpoint"), str)
        and _trim(entry["serviceEndpoint"]) == wanted
        for entry in named
    ):
        return
    # A did:web Helix hosts: its host (with its port) is the Helix's.
    if service_did.startswith("did:web:") and unquote(service_did[len("did:web:"):].split(":")[0]).lower() == host.lower():
        return
    raise ConsentFlowError(
        ConsentReasons.HELIX_URL_MISMATCH,
        f"the challenge names {wanted} as the service's Helix, but {service_did}'s DID document does not "
        f"(no {HELIX_ID_SERVICE_TYPE} entry for it, and the DID is not hosted there)",
        403,
    )


def find_challenge_consent(
    signer: Signer,
    service_did: str,
    helix_consent: Mapping[str, str],
    *,
    http: Optional[Http] = None,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Agent side: ``POST /v1/consent/challenges``, the state of the consent request the service made for this
    challenge (pending, approved with the grant, denied, expired), in a request the agent signs: only the agent the
    request names may read it. ``helix_consent`` is the challenge's ``{"helixUrl", "ref"}`` (its Helix already checked
    with :func:`verify_service_helix`). None while there is none yet: the user has not logged in at the service."""
    audience = f"{_trim(helix_consent['helixUrl'])}/v1/consent/challenges"
    body = {"serviceDid": service_did, "challengeRef": helix_consent["ref"]}
    response = _post(http, audience, _signed_request(body, signer, CONSENT_LOOKUP_TYP, audience, now if now is not None else time.time()))
    if response.status_code == 404:
        return None
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.LOOKUP_REFUSED, "Helix refused the consent lookup", response.status_code, answer)
    return dict(answer) if isinstance(answer, Mapping) else None


def await_challenge_consent(
    signer: Signer,
    service_did: str,
    helix_consent: Mapping[str, str],
    *,
    http: Optional[Http] = None,
    interval_seconds: float = 1.0,
    timeout_seconds: float = 300.0,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Agent side: waits until the user decided on the request made for this challenge, and returns
    ``{consentId, hop, helixUrl}`` once the grant is checked. Raises when the user declined (at once), the request
    expired, or the time ran out. Also how a reused grant arrives: the service answered the request with it straight
    away."""
    deadline = time.time() + timeout_seconds
    while True:
        result = find_challenge_consent(signer, service_did, helix_consent, http=http)
        status = result.get("status") if result is not None else None
        if result is not None and status == "approved" and result.get("hop") is not None and result.get("consentId") is not None:
            hop = verify_consent_hop(result["hop"], signer.did, service_did)
            return {"consentId": result["consentId"], "hop": hop, "helixUrl": _trim(helix_consent["helixUrl"])}
        if status in ("denied", "expired"):
            raise ConsentFlowError(ConsentReasons.NOT_APPROVED, f"the consent request is {status}", 403)
        if time.time() >= deadline:
            raise ConsentFlowError(ConsentReasons.TIMEOUT, "the user did not decide in time", 408)
        sleep(interval_seconds)


def list_consent_grants(
    helix_url: str,
    signer: Signer,
    *,
    service_did: Optional[str] = None,
    service_user_id: Optional[str] = None,
    agent_did: Optional[str] = None,
    http: Optional[Http] = None,
    now: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """``POST /v1/consent/grants``: the live grants the signer may read, newest first, each checked like a new one
    (:func:`verify_consent_hop`) for the agent and service it names; one that fails, or that names neither the
    signer as its agent nor as its service, is left out.

    ``signer`` says who reads, and so what is returned: an agent's Signer reads grants given to that agent; a
    service's Signer reads grants its users gave at it. Nobody reads anyone else's.

    - An agent lists what users gave it: ``list_consent_grants(helix_url, signer)``, or at one service
      (``service_did``), or one user there (``service_user_id``, the service's own id for the user).
    - A service lists what one of its users gave at it: ``list_consent_grants(helix_url, signer,
      service_user_id=...)`` (required for a service), or to one agent (``agent_did``). ``service_did`` is not for
      a service, which reads grants at itself."""
    now_s = now if now is not None else time.time()
    audience = f"{_trim(helix_url)}/v1/consent/grants"
    body: Dict[str, Any] = {}
    if service_did is not None:
        body["serviceDid"] = service_did
    if service_user_id is not None:
        body["serviceUserId"] = service_user_id
    if agent_did is not None:
        body["agentDid"] = agent_did
    response = _post(http, audience, _signed_request(body, signer, CONSENT_LOOKUP_TYP, audience, now_s))
    answer = _body(response)
    if response.status_code >= 300:
        raise _refusal(ConsentReasons.LOOKUP_REFUSED, "Helix refused the grant listing", response.status_code, answer)
    found = answer.get("grants") if isinstance(answer, Mapping) else None
    grants: List[Dict[str, Any]] = []
    for candidate in found if isinstance(found, list) else []:
        subject = candidate.get("credentialSubject") if isinstance(candidate, Mapping) else None
        named_agent = subject.get("invoker") if isinstance(subject, Mapping) else None
        named_service = subject.get("invocationTarget") if isinstance(subject, Mapping) else None
        if not isinstance(named_agent, str) or not isinstance(named_service, str) or signer.did not in (named_agent, named_service):
            continue
        try:
            grants.append(verify_consent_hop(candidate, named_agent, named_service, now_s))
        except Exception:  # noqa: BLE001 - not a grant: left out, as if Helix had not returned it
            continue
    return grants


@dataclass
class ConsentPrompt:
    """What the user is asked to open, from a challenge whose signature was checked."""

    #: The link the user opens: the service's own consent page (it logs the user in first), or Helix's.
    authorization_url: str
    scopes: List[str]
    #: Unix seconds: when the service stops waiting for this request.
    expires_at: int
    #: The service's own words for the request.
    message: str
    #: Consent that starts at the service: ``{"helixUrl", "ref"}``, its Helix (checked against its DID document) and
    #: the challenge's start reference.
    helix_consent: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class ConsentGrantKey:
    """Which user's grants, at which service. ``user`` is the agent's own id for the person it acts for; omitted, the
    one user of a single-user agent."""

    service_did: str
    user: Optional[str] = None


class ConsentGrantStore(Protocol):
    """Where an agent keeps the grants it was given, per user and service, and the link a user has not answered
    yet. :class:`ConsentGrants` keeps them in memory; :class:`FileConsentGrantStore` in a JSON file, so they outlive
    a restart."""

    def get(self, key: ConsentGrantKey) -> Optional[Dict[str, Any]]:
        """The grant held for this user at this service, while it is still valid."""
        ...

    def put(self, key: ConsentGrantKey, grant: Dict[str, Any]) -> None:
        """Keeps ``grant``; a link the user was still deciding on is closed."""
        ...

    def drop(self, key: ConsentGrantKey) -> None:
        """Forgets the grant (the service refused it, or the user withdrew)."""
        ...

    def pending(self, key: ConsentGrantKey) -> Optional[ConsentPrompt]:
        """The link the user was given and has not answered yet, until the service stops waiting for it."""
        ...

    def set_pending(self, key: ConsentGrantKey, prompt: Optional[ConsentPrompt]) -> None:
        """Remembers the link the user was given, or (None) forgets it."""
        ...


class ConsentGrants:
    """The grants an agent holds, in memory, per user and service. Nothing is written anywhere: after a restart
    :func:`call_with_consent` reads a grant back from Helix the first time a service asks for one. A grant past
    its ``validUntil`` is forgotten. ``clock`` answers seconds since the epoch (default ``time.time``)."""

    def __init__(self, *, clock: Optional[Callable[[], float]] = None) -> None:
        self._grants: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._pending: Dict[Tuple[str, str], ConsentPrompt] = {}
        self._clock = clock if clock is not None else time.time

    @staticmethod
    def _key(key: ConsentGrantKey) -> Tuple[str, str]:
        return (key.service_did, key.user if key.user is not None else "")

    def get(self, key: ConsentGrantKey) -> Optional[Dict[str, Any]]:
        """The grant held for this user at this service, while it is still valid."""
        name = self._key(key)
        grant = self._grants.get(name)
        until = _parse_time(grant.get("validUntil")) if grant is not None else None
        if until is not None and until <= self._clock():
            del self._grants[name]
        return self._grants.get(name)

    def put(self, key: ConsentGrantKey, grant: Dict[str, Any]) -> None:
        """Keeps ``grant`` for this user at this service; a request the user was still deciding on is closed."""
        name = self._key(key)
        self._grants[name] = grant
        self._pending.pop(name, None)

    def drop(self, key: ConsentGrantKey) -> None:
        """Forgets the grant (the service refused it, or the user withdrew)."""
        self._grants.pop(self._key(key), None)

    def pending(self, key: ConsentGrantKey) -> Optional[ConsentPrompt]:
        """The link the user was given and has not answered yet, until the service stops waiting for it."""
        name = self._key(key)
        prompt = self._pending.get(name)
        if prompt is not None and prompt.expires_at <= self._clock():
            del self._pending[name]
        return self._pending.get(name)

    def set_pending(self, key: ConsentGrantKey, prompt: Optional[ConsentPrompt]) -> None:
        """Remembers the link the user was given, or (None) forgets it."""
        name = self._key(key)
        if prompt is None:
            self._pending.pop(name, None)
        else:
            self._pending[name] = prompt


def _prompt_to_json(prompt: ConsentPrompt) -> Dict[str, Any]:
    out: Dict[str, Any] = {"authorizationUrl": prompt.authorization_url, "scopes": list(prompt.scopes), "expiresAt": prompt.expires_at, "message": prompt.message}
    if prompt.helix_consent is not None:
        out["helixConsent"] = dict(prompt.helix_consent)
    return out


def _prompt_from_json(value: Any) -> Optional[ConsentPrompt]:
    if not isinstance(value, Mapping):
        return None
    try:
        consent = value.get("helixConsent")
        return ConsentPrompt(
            authorization_url=value["authorizationUrl"],
            scopes=list(value["scopes"]),
            expires_at=value["expiresAt"],
            message=value["message"],
            helix_consent=dict(consent) if isinstance(consent, Mapping) else None,
        )
    except (KeyError, TypeError):
        return None


class FileConsentGrantStore:
    """A :class:`ConsentGrantStore` in one JSON file, so an agent's grants outlive a restart. Keep the file private
    (it is written with mode 0600): a grant is useless without the agent's key, but it says who allowed what. An
    example; a database works the same way. ``clock`` answers seconds since the epoch (default ``time.time``). The
    file is the one helix-sdk-js's ``FileConsentGrantStore`` writes."""

    def __init__(self, path: Union[str, "os.PathLike[str]"], *, clock: Optional[Callable[[], float]] = None) -> None:
        self._path = path
        self._clock = clock if clock is not None else time.time

    @staticmethod
    def _key(key: ConsentGrantKey) -> str:
        return json.dumps([key.service_did, key.user if key.user is not None else ""], separators=(",", ":"), ensure_ascii=False)

    def _read(self) -> Dict[str, Dict[str, Any]]:
        try:
            with open(self._path, encoding="utf-8") as file:
                data = json.load(file)
        except Exception:  # noqa: BLE001 - a missing or unreadable file reads as empty
            data = None
        grants = data.get("grants") if isinstance(data, dict) else None
        pending = data.get("pending") if isinstance(data, dict) else None
        return {"grants": grants if isinstance(grants, dict) else {}, "pending": pending if isinstance(pending, dict) else {}}

    def _write(self, data: Mapping[str, Any]) -> None:
        descriptor = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(data, file, separators=(",", ":"), ensure_ascii=False)

    def get(self, key: ConsentGrantKey) -> Optional[Dict[str, Any]]:
        data = self._read()
        name = self._key(key)
        grant = data["grants"].get(name)
        if grant is None:
            return None
        until = _parse_time(grant.get("validUntil")) if isinstance(grant, Mapping) else None
        if until is not None and until > self._clock():
            return grant  # type: ignore[no-any-return]
        # Ended, or its end cannot be read.
        del data["grants"][name]
        self._write(data)
        return None

    def put(self, key: ConsentGrantKey, grant: Dict[str, Any]) -> None:
        data = self._read()
        name = self._key(key)
        data["grants"][name] = grant
        data["pending"].pop(name, None)
        self._write(data)

    def drop(self, key: ConsentGrantKey) -> None:
        data = self._read()
        data["grants"].pop(self._key(key), None)
        self._write(data)

    def pending(self, key: ConsentGrantKey) -> Optional[ConsentPrompt]:
        prompt = _prompt_from_json(self._read()["pending"].get(self._key(key)))
        return prompt if prompt is not None and prompt.expires_at > self._clock() else None

    def set_pending(self, key: ConsentGrantKey, prompt: Optional[ConsentPrompt]) -> None:
        data = self._read()
        if prompt is None:
            data["pending"].pop(self._key(key), None)
        else:
            data["pending"][self._key(key)] = _prompt_to_json(prompt)
        self._write(data)


@dataclass
class CalledWithConsent:
    """What :func:`call_with_consent` returns when the call went through."""

    #: The JSON-RPC result of the call.
    response: Any
    #: The grant the call carried, when it carried one.
    grant: Optional[Dict[str, Any]] = None
    status: str = "ok"


@dataclass
class AuthorizationRequired(ConsentPrompt):
    """What :func:`call_with_consent` returns when the user has still to decide: the prompt's fields."""

    status: str = "authorization_required"


CallWithConsentResult = Union[CalledWithConsent, AuthorizationRequired]

# One store per Signer, kept while the Signer lives: by the Signer's identity, with a weak reference to it.
_default_grants: Dict[int, Tuple[Callable[[], Any], ConsentGrants]] = {}


def _grants_of(signer: Signer, clock: Optional[Callable[[], float]]) -> ConsentGrants:
    name = id(signer)
    kept = _default_grants.get(name)
    if kept is not None and kept[0]() is signer:
        return kept[1]
    grants = ConsentGrants(clock=clock)
    holder: Callable[[], Any]
    try:
        holder = weakref.ref(signer, lambda _gone: _default_grants.pop(name, None))
    except TypeError:
        # A Signer that cannot be weakly referenced is held itself: its store lasts as long as the process.
        holder = lambda: signer  # noqa: E731
    _default_grants[name] = (holder, grants)
    return grants


def _is_refusal(error: BaseException) -> bool:
    for name in ("status", "http_status", "status_code"):
        status = getattr(error, name, None)
        if status is not None:
            return status in (401, 403)
    return False


def call_with_consent(
    call: Mapping[str, Any],
    *,
    signer: Signer,
    service_did: str,
    send: Callable[[Dict[str, Any]], Any],
    resolve_did: DidResolver,
    grants: Optional[ConsentGrantStore] = None,
    for_user: Optional[str] = None,
    user: Optional[str] = None,
    on_authorization_required: Optional[Callable[[ConsentPrompt], Any]] = None,
    wait_for_user: bool = True,
    timeout_seconds: float = 300.0,
    interval_seconds: float = 1.0,
    http: Optional[Http] = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Optional[Callable[[], float]] = None,
) -> CallWithConsentResult:
    """One tool call (``{"name", "arguments"?}``) on a user's behalf, with the consent loop inside.

    1. The call is sent with a request proof and the grant held for this user at this service, when there is
       one. A grant the service refuses is forgotten and the call is sent once more without it.
    2. When the service answers ``needs_authorization``, its signature on that answer is checked first. A
       challenge that starts at the service (``helixConsent``) names its Helix, accepted only when the service's
       DID document agrees (:func:`verify_service_helix`). For a Helix consent page link, Helix is asked for a
       grant the user already gave that covers the request (a restart loses nothing).
    3. With none, ``on_authorization_required`` gets the link. By default the call waits for the user (through
       the request the service made for its challenge, or the Helix page's request) and sends the call again
       with the new grant; ``wait_for_user=False`` returns ``authorization_required`` instead, and the next call
       picks the grant up.

    ``signer`` is the agent's Signer. ``service_did`` is the audience of every proof, and the signer of the
    service's answers. ``send`` sends one signed ``tools/call`` (``{"method", "params"}``) and returns the
    JSON-RPC ``result``; it raises when the service refuses the call, and an exception whose ``status``,
    ``http_status`` or ``status_code`` is 401 or 403 is read as "the service refused the grant". ``resolve_did``
    resolves the service's DID document, to check its signature on a consent challenge. ``grants`` is where the
    grants are kept: memory by default (one store per Signer), or any :class:`ConsentGrantStore`
    (:class:`FileConsentGrantStore` outlives a restart). ``for_user`` is the agent's own id for the person it acts
    for: each grant is kept under (this person, this service) and sent on later calls until it ends; omitted, the
    one user of a single-user agent. ``user`` is the same (its earlier name). ``timeout_seconds`` is how long to
    wait for the user. ``clock`` answers seconds since the epoch.

    Returns :class:`CalledWithConsent` (``status`` ``ok``) or :class:`AuthorizationRequired` (``status``
    ``authorization_required``). Raises ConsentFlowError when the user declined or did not decide in time, and
    what ``send`` raises when the service refuses the call itself."""
    now = clock if clock is not None else time.time
    store: ConsentGrantStore = grants if grants is not None else _grants_of(signer, clock)
    key = ConsentGrantKey(service_did, for_user if for_user is not None else user)
    agent_did = signer.did

    def attempt(grant: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Any]:
        request = with_request_proof(
            {"method": "tools/call", "params": dict(call)},
            signer,
            audience=service_did,
            now_ms=int(now() * 1000),
            chain=None if grant is None else [grant],
        )
        return request, send(request)

    def waiting(prompt: ConsentPrompt) -> AuthorizationRequired:
        return AuthorizationRequired(prompt.authorization_url, prompt.scopes, prompt.expires_at, prompt.message, prompt.helix_consent)

    def send_with(grant: Dict[str, Any]) -> CalledWithConsent:
        # Sends the call with a grant just obtained; the service has no reason left to ask.
        store.put(key, grant)
        return CalledWithConsent(response=attempt(grant)[1], grant=grant)

    def answer_to(prompt: ConsentPrompt) -> Optional[Dict[str, Any]]:
        # Where the user's answer to ``prompt`` is read: the request made for the challenge, or (a Helix page link) that request.
        if prompt.helix_consent is not None:
            return find_challenge_consent(signer, service_did, prompt.helix_consent, http=http, now=now())
        return fetch_consent_result(prompt.authorization_url, http)

    held = store.get(key)
    if held is None:
        # The user was handed a link earlier: has it been answered?
        pending = store.pending(key)
        if pending is not None:
            result: Optional[Dict[str, Any]] = None
            failed = False
            try:
                result = answer_to(pending)
            except Exception:  # noqa: BLE001 - Helix no longer knows the request, or did not answer
                failed = True
            if result is not None and result.get("status") == "approved" and "hop" in result:
                held = verify_consent_hop(result["hop"], agent_did, service_did, now())
                store.put(key, held)
            elif failed or (result is not None and result.get("status") != "pending"):
                store.set_pending(key, None)
            else:
                # Still deciding (or not started at the service yet): the same link, and the service is not asked again.
                return waiting(pending)

    try:
        request, response = attempt(held)
    except Exception as error:
        if held is None or not _is_refusal(error):
            raise
        # The grant ended early (withdrawn, or the service's clock is ahead): forget it and ask as if there were none.
        store.drop(key)
        held = None
        request, response = attempt(None)
    if not is_needs_authorization(response):
        return CalledWithConsent(response=response, grant=held)

    # The service's signature over the challenge, checked before its link is trusted or shown.
    challenge = handle_needs_authorization(response, service_did, resolve_did, request=request, now=now()).challenge
    if held is not None:
        store.drop(key)
    # The Helix the challenge names, only once the service's DID document agrees.
    if challenge.helix_consent is not None:
        verify_service_helix(service_did, challenge.helix_consent["helixUrl"], resolve_did)
    prompt = ConsentPrompt(
        authorization_url=challenge.authorization_url,
        scopes=challenge.scopes,
        expires_at=challenge.expires_at,
        message=challenge.message,
        helix_consent=challenge.helix_consent,
    )
    if prompt.helix_consent is None:
        # A Helix consent page link: a grant the user already gave that covers this request needs no asking.
        try:
            existing = find_consent_grants(agent_did, service_did, signer, authorization_url=prompt.authorization_url, http=http, now=now())
        except Exception:  # noqa: BLE001 - the lookup is a shortcut: without it the user is asked
            existing = []
        if existing:
            return send_with(existing[0])

    store.set_pending(key, prompt)
    if on_authorization_required is not None:
        on_authorization_required(prompt)
    if wait_for_user is False:
        return waiting(prompt)
    try:
        if prompt.helix_consent is not None:
            approved = await_challenge_consent(
                signer, service_did, prompt.helix_consent, http=http, interval_seconds=interval_seconds, timeout_seconds=timeout_seconds, sleep=sleep
            )
        else:
            approved = await_consent_hop(
                prompt.authorization_url,
                agent_did,
                service_did,
                http=http,
                interval_seconds=interval_seconds,
                timeout_seconds=timeout_seconds,
                sleep=sleep,
            )
    except Exception as error:
        # Declined, expired or timed out: the link is spent either way for this call.
        if not isinstance(error, ConsentFlowError) or error.reason != ConsentReasons.TIMEOUT:
            store.set_pending(key, None)
        raise
    return send_with(approved["hop"])


__all__ = [
    "CONSENT_LOOKUP_TYP", "CONSENT_PASS_MAX_SECONDS", "CONSENT_PASS_TYP", "CONSENT_REQUEST_TYP", "CONSENT_WITHDRAWAL_TYP",
    "HELIX_ID_SERVICE_TYPE", "AuthorizationRequired", "CallWithConsentResult", "consent_page_url", "sign_consent_pass",
    "CalledWithConsent", "ConsentGrantKey", "ConsentGrantStore", "ConsentGrants", "ConsentPrompt", "ConsentReasons",
    "FileConsentGrantStore", "await_challenge_consent", "await_consent_hop", "call_with_consent", "consent_result_url",
    "create_consent_request", "fetch_consent_result", "find_challenge_consent", "find_consent_grants", "helix_url_of",
    "list_consent_grants", "unsigned_root_grant", "verify_consent_hop", "verify_service_helix", "withdraw_consent",
]
