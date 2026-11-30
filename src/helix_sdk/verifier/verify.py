# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""The local verifier (KYA-OS story F-2), the Python port of helix-sdk-js
``kyaos.verifier.verify``: one pure module that verifies one shape, a
per-request holder-of-key proof (``org.kya-os/proof.v1``, SPEC-ENTITY-CARD.md
section 8) plus the delegation chain the request carries (section 10.5,
SPEC.md section 6.10), from the presented artifacts and what its seams
answer, and nothing else. Same seams, same order, same reason codes, same
results as the JavaScript reference, which the shared fixtures prove.

No network, no database, no global clock inside. A missing seam fails closed
with its own reason code; it never skips the check. Cross-border rule
(stories rule 4): the module never asks a Helix database anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from ..credentials import (
    MAX_DELEGATION_DEPTH,
    TRUST_ALL_ISSUERS,
    DidResolver,
    TrustedIssuers,
    derive_conformance_level,
    derive_effective_scopes,
    link_origin_problems,
    validate_json_schema,
    verify_data_integrity,
)
from .attestation import CapabilityCheck, check_capabilities
from .card_schema import ENTITY_CARD_SCHEMA
from .chain import evaluate_delegation_chain_rules
from .codes import ReasonCodes
from .request_proof import DEFAULT_PROOF_SKEW_SECONDS, MAX_PROOF_TTL_SECONDS
from .revocation import RevocationChecker, RevocationContext, RevocationVerdict, check_chain_revocation, revocation_checker_of
from .status import FetchStatusList, StatusListRead
from .verify_request_proof import RequestProofOptions, verify_request_proof


class NonceStore:
    """The local replay store: one atomic conditional insert (the middleware's shape)."""

    def insert(self, nonce: str, agent_did: Optional[str], expires_at_ms: int) -> bool:  # pragma: no cover - protocol only
        raise NotImplementedError


class MemoryNonceStore(NonceStore):
    """Single-process store: a map of key to expiry, swept of expired entries on every insert."""

    def __init__(self, now_ms: Optional[Callable[[], int]] = None) -> None:
        self._entries: Dict[str, int] = {}
        self._now = now_ms or (lambda: int(__import__("time").time() * 1000))

    def insert(self, nonce: str, agent_did: Optional[str], expires_at_ms: int) -> bool:
        now = self._now()
        for key in [key for key, expiry in self._entries.items() if expiry <= now]:
            del self._entries[key]
        key = f"{agent_did or ''}|{nonce}"
        if key in self._entries:
            return False
        self._entries[key] = expires_at_ms
        return True


@dataclass
class VerifierSeams:
    resolve_did: Optional[DidResolver] = None
    resolve_did_keys: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None
    fetch_status_list: Optional[FetchStatusList] = None
    #: The revocation check of one credential (story L3-C); default one over ``fetch_status_list``, no cache.
    check_revocation: Optional[RevocationChecker] = None
    resolve_card: Optional[Callable[[str], Any]] = None
    nonce_store: Optional[Any] = None
    clock: Optional[Callable[[], int]] = None
    trusted_issuers: TrustedIssuers = TRUST_ALL_ISSUERS


@dataclass
class VerifierOptions:
    expected_audience: str
    max_chain_length: int = MAX_DELEGATION_DEPTH
    skew_seconds: int = DEFAULT_PROOF_SKEW_SECONDS
    max_ttl_seconds: int = MAX_PROOF_TTL_SECONDS
    max_clock_skew_ms: Any = None
    resource: Optional[str] = None
    resource_owner: Optional[str] = None
    trusted_root_issuers: Optional[Sequence[str]] = None
    catalog: Optional[Sequence[str]] = None
    action: Optional[str] = None
    token_cnf_jkt: Optional[str] = None
    require_proof: bool = True
    """Default True: a call without a request proof is refused ``proof_missing``. False (story C-C):
    a call carrying a chain and no proof is verified on the chain alone, with the proof floor
    unmet, so its level is at most L2."""
    live_status: bool = False
    """Read every status list live, past the status cache (story L3-C with C-C's levels): a call to
    a tool whose minimum Card level is L3 needs fresh revocation status, which a cached read is not.
    Default False: the cache serves, and a cached read is not fresh, so at most L2."""
    allow_own_authority: bool = False
    """Own authority (the service's opt-in; default False): a call carrying no chain, from an agent
    whose card names no ``responsibleParty``, acts on what the agent is attested for, intersected
    with ``catalog`` (none without one). A card naming a ``responsibleParty`` still needs its chain
    (SPEC-ENTITY-CARD section 11.1 step 6), so it gets no scopes this way."""
    own_authority_catalog: Optional[Sequence[str]] = None
    """The scopes own authority may grant, in place of ``catalog``; a call with a chain still uses ``catalog``."""
    require_link_origin: bool = False
    """Whether every link must say who the chain acts on behalf of
    (``credentialSubject.onBehalfOf`` and ``issuerType``; Harish, 2026-11-28).
    Default False: the fields are checked wherever a link carries them (they
    must agree with the chain, and the first link's issuer must be what it
    says: a user with no agent card, or an agent with one that is not
    revoked and holds every scope the link hands on), and a link without
    them is read as before. True refuses a link without them."""

    @classmethod
    def from_dict(cls, options: Mapping[str, Any]) -> "VerifierOptions":
        """The options as the shared fixtures write them (camelCase, as the JavaScript verifier takes them)."""
        names = {
            "expectedAudience": "expected_audience",
            "maxChainLength": "max_chain_length",
            "skewSeconds": "skew_seconds",
            "maxTtlSeconds": "max_ttl_seconds",
            "maxClockSkewMs": "max_clock_skew_ms",
            "resource": "resource",
            "resourceOwner": "resource_owner",
            "trustedRootIssuers": "trusted_root_issuers",
            "catalog": "catalog",
            "action": "action",
            "tokenCnfJkt": "token_cnf_jkt",
            "requireProof": "require_proof",
            "liveStatus": "live_status",
            "allowOwnAuthority": "allow_own_authority",
            "ownAuthorityCatalog": "own_authority_catalog",
            "requireLinkOrigin": "require_link_origin",
        }
        return cls(**{names[key]: value for key, value in options.items() if key in names})


@dataclass
class ChainSummary:
    depth: int = 0
    responsible_party: Optional[str] = None
    leaf_invoker: Optional[str] = None
    invocation_target: Optional[str] = None
    allowed_action: List[str] = field(default_factory=list)
    fresh: bool = True
    on_behalf_of: Optional[str] = None
    """Who the chain acts on behalf of, when its links say: the issuer of the first link."""
    started_by: Optional[str] = None
    """What started the chain, when its first link says: a ``user`` (consent) or an ``agent`` (hand-off)."""

    def to_dict(self) -> Dict[str, Any]:
        """The camelCase form the shared fixtures record."""
        out: Dict[str, Any] = {"depth": self.depth}
        if self.responsible_party is not None:
            out["responsibleParty"] = self.responsible_party
        if self.leaf_invoker is not None:
            out["leafInvoker"] = self.leaf_invoker
        if self.invocation_target is not None:
            out["invocationTarget"] = self.invocation_target
        out["allowedAction"] = list(self.allowed_action)
        out["fresh"] = self.fresh
        if self.on_behalf_of is not None:
            out["onBehalfOf"] = self.on_behalf_of
        if self.started_by is not None:
            out["startedBy"] = self.started_by
        return out


@dataclass
class VerifierResult:
    ok: bool
    level: str
    effective_scopes: List[str]
    reasons: List[str]
    messages: List[str]
    chain_summary: ChainSummary
    capabilities: CapabilityCheck
    fresh: bool
    warnings: List[str]
    proof_did: Optional[str] = None
    """The accountable principal, once its proof verified."""
    proof_assurance: Optional[str] = None
    """``L3`` on a full ``cnf`` fusion, ``L3-minus`` without a token ``cnf``; set once the proof verified."""
    agent_did: Optional[str] = None
    """Who the call is for: the proof's DID, or, on a call verified without a proof, the chain's
    leaf delegate (unproven). Set on success."""
    proof_floor: bool = False
    """True when a request proof verified: the section 9.4 proof floor."""

    def to_dict(self) -> Dict[str, Any]:
        """The comparable part of the result, as the shared fixtures record it."""
        return {
            "ok": self.ok,
            "level": self.level,
            "effectiveScopes": list(self.effective_scopes),
            "reasons": list(self.reasons),
            "chainSummary": self.chain_summary.to_dict(),
        }


class _Refusals:
    def __init__(self) -> None:
        self.reasons: List[str] = []
        self.messages: List[str] = []

    def add(self, code: str, message: str) -> None:
        self.reasons.append(code)
        self.messages.append(message)

    @property
    def any(self) -> bool:
        return bool(self.reasons)


def _refused(refusals: _Refusals, summary: ChainSummary, **extra: Any) -> VerifierResult:
    summary = replace(summary, allowed_action=[], fresh=False)
    result = VerifierResult(False, "L1", [], list(refusals.reasons), list(refusals.messages), summary, CapabilityCheck(), False, [])
    for name, value in extra.items():
        setattr(result, name, value)
    return result


def _missing_seams(seams: VerifierSeams, refusals: _Refusals) -> None:
    if not callable(seams.clock):
        refusals.add(ReasonCodes.CLOCK_SEAM_MISSING, "no clock seam: the verifier holds no clock of its own")
    if not callable(seams.resolve_did):
        refusals.add(ReasonCodes.DID_RESOLVER_MISSING, "no resolve_did seam: the signing key cannot be read")
    if not callable(seams.resolve_did_keys):
        refusals.add(ReasonCodes.DID_MEMBERSHIP_UNVERIFIABLE, "no resolve_did_keys seam: the key cannot be shown to belong to the DID")
    if seams.nonce_store is None or not callable(getattr(seams.nonce_store, "insert", None)):
        refusals.add(ReasonCodes.NONCE_SEAM_MISSING, "no nonce_store seam: there is no replay defense to run")


def _revocation_seam(seams: VerifierSeams, options: VerifierOptions) -> Optional[RevocationChecker]:
    """The revocation seam in force: the one given, else one over ``fetch_status_list``, else none."""
    if callable(seams.check_revocation):
        return seams.check_revocation
    return revocation_checker_of(seams.fetch_status_list, options.max_clock_skew_ms) if callable(seams.fetch_status_list) else None


def _card_revocation_verdict(
    card: Mapping[str, Any],
    did: str,
    checker: RevocationChecker,
    resolve_did: Optional[DidResolver],
    context: RevocationContext,
) -> RevocationVerdict:
    """The verdict on a card's own ``revocation`` entry: read as each DID that may
    keep its list (:func:`card_list_issuers`) until one of them signed it. A
    checker that raises reads as revoked (``status_unavailable``)."""
    entry = {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", **card["revocation"]}
    verdict = RevocationVerdict(True, False, ReasonCodes.STATUS_UNAVAILABLE, "the revocation check did not run")
    # One controller is the rule; a document naming several is read for each until one of them signed the list.
    for list_issuer in card_list_issuers(did, resolve_did):
        try:
            verdict = checker({"issuer": list_issuer, "credentialStatus": entry}, context)
        except Exception as exc:  # noqa: BLE001 - a checker that raises fails closed
            verdict = RevocationVerdict(True, False, ReasonCodes.STATUS_UNAVAILABLE, f"the revocation check failed: {exc}")
        if not verdict.revoked or verdict.code != ReasonCodes.STATUS_LIST_MISMATCH:
            break
    return verdict


@dataclass
class _ChainStart:
    refusal: Optional[Tuple[str, str]] = None
    #: The starting agent's verified capabilities; None when a user started the chain.
    scopes: Optional[List[str]] = None
    #: The starting agent's delegation depth limit, when it is an agent and names one.
    max_delegation_depth: Optional[int] = None
    fresh: bool = False


@dataclass
class _SignerLabels:
    """How a refusal names an agent that signed a link: the starting agent, or the one that signed hop ``n``."""

    #: "the starting agent" or "the agent that signed hop 2".
    who: str
    #: "the first link" or "hop 2".
    link: str


@dataclass
class _SigningAgent:
    """An agent that signed a link, as its card shows it: a refusal, or its card and what its base visas verify."""

    refusal: Optional[Tuple[str, str]] = None
    card: Optional[Mapping[str, Any]] = None
    check: CapabilityCheck = field(default_factory=CapabilityCheck)
    fresh: bool = False


_UNREAD: Any = object()
"""The card argument of :func:`_read_signing_agent` when the caller has not read the card yet."""


def _read_signing_agent(
    did: str,
    labels: _SignerLabels,
    seams: VerifierSeams,
    options: VerifierOptions,
    *,
    now_ms: int,
    reads: Dict[str, StatusListRead],
    scopes: Sequence[str],
    card: Any = _UNREAD,
) -> _SigningAgent:
    """An agent that signed a link, read from its card: it publishes one, the card
    is its own and an agent's, it is not revoked, and its base visas
    (attestations) verify. The caller then checks what it needs: the scopes the
    link hands on, the depth limit."""

    def refuse(code: str, message: str) -> _SigningAgent:
        return _SigningAgent(refusal=(code, message))

    value = card
    if value is _UNREAD:
        if not callable(seams.resolve_card):
            return refuse(ReasonCodes.CARD_UNRESOLVABLE, f"no resolve_card seam: whether {labels.link}'s issuer {did} is an agent cannot be read")
        try:
            value = seams.resolve_card(did)
        except Exception as exc:  # noqa: BLE001
            return refuse(ReasonCodes.CARD_UNRESOLVABLE, f"the card of {labels.link}'s issuer {did} could not be read: {exc}")
    if value is None:
        return refuse(ReasonCodes.LINK_ORIGIN_MISMATCH, f"{labels.link} says an agent issued it, but {did} publishes no Entity Card")
    problems = validate_entity_card(value)
    if problems:
        return refuse(ReasonCodes.CARD_MALFORMED, f"{labels.who}'s card: {'; '.join(problems)}")
    agent_card: Mapping[str, Any] = value
    if agent_card["id"] != did:
        return refuse(ReasonCodes.CARD_SUBJECT_MISMATCH, f"{labels.who}'s card is {agent_card['id']}'s, not {did}'s")
    if agent_card.get("entityType") != "agent":
        return refuse(ReasonCodes.LINK_ORIGIN_MISMATCH, f"{labels.link} says an agent issued it, but {did} is a {agent_card.get('entityType')}")
    fresh = True
    if agent_card.get("revocation") is not None:
        checker = _revocation_seam(seams, options)
        if checker is None:
            return refuse(ReasonCodes.STATUS_SEAM_MISSING, f"no fetch_status_list seam: {labels.who}'s revocation entry cannot be read")
        verdict = _card_revocation_verdict(agent_card, did, checker, seams.resolve_did, RevocationContext(now_ms=now_ms, scopes=scopes, reads=reads, live=options.live_status))
        if verdict.revoked:
            return refuse(verdict.code or ReasonCodes.STATUS_REVOKED, f"{labels.who} {did}: {verdict.message or 'revoked'}")
        fresh = verdict.fresh
    assert seams.resolve_did is not None
    capabilities = agent_card.get("capabilities")
    check = check_capabilities(
        capabilities if isinstance(capabilities, list) else [],
        seams.resolve_did,
        subject_did=did,
        now_ms=now_ms,
        trusted_issuers=seams.trusted_issuers,
        max_clock_skew_ms=options.max_clock_skew_ms,
        fetch_status_list=seams.fetch_status_list,
        check_revocation=_revocation_seam(seams, options),
        scopes=scopes,
        reads=reads,
        live_status=options.live_status,
    )
    return _SigningAgent(card=agent_card, check=check, fresh=fresh and check.fresh)


def _check_chain_start(
    root: Mapping[str, Any],
    started_by: str,
    seams: VerifierSeams,
    options: VerifierOptions,
    *,
    now_ms: int,
    reads: Dict[str, StatusListRead],
    scopes: Sequence[str],
) -> _ChainStart:
    """The first link's issuer against what the link says it is (Harish,
    2026-11-28). A ``user`` publishes no agent card. An ``agent`` publishes one,
    is not revoked, and holds every scope the link hands on: a hand-off gives
    nothing the starting agent does not have itself."""
    starter: str = root["issuer"]

    def refuse(code: str, message: str) -> _ChainStart:
        return _ChainStart(refusal=(code, message))

    if not callable(seams.resolve_card):
        # A did:key has no DID document to anchor a card to: with no card seam, a user's did:key is taken as a user.
        if started_by == "user" and starter.startswith("did:key:"):
            return _ChainStart(fresh=True)
        return refuse(ReasonCodes.CARD_UNRESOLVABLE, f"no resolve_card seam: whether the first link's issuer {starter} is {'a user' if started_by == 'user' else 'an agent'} cannot be read")
    try:
        value = seams.resolve_card(starter)
    except Exception as exc:  # noqa: BLE001
        return refuse(ReasonCodes.CARD_UNRESOLVABLE, f"the card of the first link's issuer {starter} could not be read: {exc}")
    if started_by == "user":
        return refuse(ReasonCodes.LINK_ORIGIN_MISMATCH, f"the first link says a user issued it, but {starter} publishes an Entity Card") if value is not None else _ChainStart(fresh=True)
    agent = _read_signing_agent(starter, _SignerLabels("the starting agent", "the first link"), seams, options, now_ms=now_ms, reads=reads, scopes=scopes, card=value)
    if agent.refusal is not None:
        return _ChainStart(refusal=agent.refusal)
    missing = [scope for scope in root["credentialSubject"]["allowedAction"] if scope not in agent.check.verified]
    if missing:
        return refuse(ReasonCodes.STARTING_AGENT_UNAUTHORIZED, f"the starting agent {starter} does not hold {', '.join(missing)}, which its link hands on")
    return _ChainStart(scopes=list(agent.check.verified), max_delegation_depth=agent.check.max_delegation_depth, fresh=agent.fresh)


def _check_delegation_depth(
    hops: Sequence[Mapping[str, Any]],
    start_checked: bool,
    start_limit: Optional[int],
    seams: VerifierSeams,
    options: VerifierOptions,
    *,
    now_ms: int,
    reads: Dict[str, StatusListRead],
    scopes: Sequence[str],
) -> Optional[Tuple[str, str]]:
    """Every agent that signed a link of the chain (a link that says
    ``issuerType: agent``) must allow the links below it (Harish, 2026-11-30):
    the smallest ``maxDelegationDepth`` among its base visas is how many links
    may sit below it. An agent whose limit cannot be read is refused. The
    starting agent's limit is already in hand when ``start_checked``; the
    others are read from their cards."""
    for index, hop in enumerate(hops):
        if hop["credentialSubject"].get("issuerType") != "agent":
            continue
        below = len(hops) - index
        if index == 0 and start_checked:
            limit = start_limit
        else:
            agent = _read_signing_agent(hop["issuer"], _SignerLabels(f"the agent that signed hop {index}", f"hop {index}"), seams, options, now_ms=now_ms, reads=reads, scopes=scopes)
            if agent.refusal is not None:
                return agent.refusal
            limit = agent.check.max_delegation_depth
        if limit is None:
            return (ReasonCodes.DELEGATION_DEPTH_UNKNOWN, f"{hop['issuer']}, which signed hop {index}, names no delegation depth limit in its base visas")
        if below > limit:
            return (ReasonCodes.DELEGATION_DEPTH_EXCEEDED, f"{hop['issuer']} allows {limit} link(s) below it; hop {index} puts {below} below it")
    return None


def card_list_issuers(agent_did: str, resolve_did: Optional[DidResolver]) -> List[str]:
    """Who issued the identity credential behind an agent's card, and so keeps
    the list its ``revocation`` entry names: the top-level ``controller`` of the
    agent's DID document (its account's DID; one DID, or each of several), and
    the agent's own DID when the document names none or cannot be read."""
    if not callable(resolve_did):
        return [agent_did]
    try:
        document = resolve_did(agent_did)
    except Exception:  # noqa: BLE001 - a document that cannot be read names no controller
        return [agent_did]
    controller = document.get("controller") if isinstance(document, Mapping) else None
    named = [did for did in (controller if isinstance(controller, list) else [controller]) if isinstance(did, str) and did.startswith("did:")]
    return list(dict.fromkeys(named)) if named else [agent_did]


def _request_scopes(options: VerifierOptions, allowed_action: Sequence[str]) -> Sequence[str]:
    """The scopes a request touches, which pick the status cache TTL: the invoked action, else what the leaf allows."""
    return list(allowed_action) if options.action is None else [options.action]


def validate_entity_card(value: Any) -> List[str]:
    """Every way ``value`` fails the strict card schema, as ``path: message``; empty when it is a card."""
    return [f"{violation.path}: {violation.message}" for violation in validate_json_schema(ENTITY_CARD_SCHEMA, value)]


def verify(
    proof: Any,
    seams: VerifierSeams,
    options: Union[VerifierOptions, Mapping[str, Any]],
    *,
    chain: Any = None,
    request: Optional[Mapping[str, Any]] = None,
    card: Any = None,
) -> VerifierResult:
    """Verifies the proof, the carried chain and the card with ``seams`` under ``options``; never raises for a bad input."""
    if isinstance(options, Mapping):
        options = VerifierOptions.from_dict(options)
    refusals = _Refusals()

    # 1. Seams and options, before anything is read.
    _missing_seams(seams, refusals)
    max_chain_length = options.max_chain_length
    if isinstance(max_chain_length, bool) or not isinstance(max_chain_length, int) or max_chain_length < 1:
        refusals.add(ReasonCodes.CONFIGURATION_ERROR, "maxChainLength must be a positive integer")
    if not isinstance(options.expected_audience, str) or not options.expected_audience.startswith("did:"):
        refusals.add(ReasonCodes.CONFIGURATION_ERROR, "expectedAudience must be this verifier's DID")
    if refusals.any:
        return _refused(refusals, ChainSummary())
    assert seams.clock is not None
    now = seams.clock()
    skew_seconds = options.skew_seconds

    # 2. The carried chain's length, bounded before any entry is parsed.
    hops: Optional[List[Any]] = None
    if chain is not None:
        if not isinstance(chain, list) or not chain:
            refusals.add(ReasonCodes.CHAIN_INVALID, "the carried chain is not a non-empty array")
            return _refused(refusals, ChainSummary())
        if len(chain) > max_chain_length:
            refusals.add(ReasonCodes.CHAIN_TOO_LONG, f"the carried chain has {len(chain)} hops; at most {max_chain_length} are read")
            return _refused(refusals, ChainSummary(depth=len(chain), fresh=False))
        hops = chain
    depth = len(hops) if hops is not None else 0
    no_chain = ChainSummary(depth=depth, fresh=False)

    # 3. The request proof, in the exact section 11.2 order (story C-C). A call that may go without
    #    one (require_proof=False) and carries a chain is verified on the chain alone, without the
    #    proof floor.
    proof_absent = proof is None
    proved: Dict[str, Any] = {}
    proof_did: Optional[str] = None
    if not proof_absent or options.require_proof or hops is None:
        verdict = verify_request_proof(
            proof,
            request,
            seams,
            RequestProofOptions(
                expected_audience=options.expected_audience,
                skew_seconds=skew_seconds,
                max_ttl_seconds=options.max_ttl_seconds,
                token_cnf_jkt=options.token_cnf_jkt,
            ),
        )
        if not verdict.ok:
            for index, code in enumerate(verdict.reasons):
                refusals.add(code, verdict.messages[index])
            return _refused(refusals, no_chain)
        proof_did = verdict.did
        # Every binding held: from here a refusal names the principal it refused.
        proved = {"proof_did": proof_did, "proof_assurance": verdict.assurance, "warnings": verdict.warnings, "proof_floor": True}

    # Lists read live for this verification: a second credential on the same list stays a live read.
    reads: Dict[str, StatusListRead] = {}

    # 6. The chain: local rules, the leaf join, trusted roots, the action, each hop's proof, each hop's status.
    summary = ChainSummary()
    leaf_allowed_action: List[str] = []
    # The verified capabilities of the agent that started the chain, when an agent did: the scopes are intersected with them.
    starting_agent_scopes: Optional[List[str]] = None
    starting_agent_limit: Optional[int] = None
    chain_fresh = True
    if hops is not None:
        evaluation = evaluate_delegation_chain_rules(
            hops,
            now_ms=now,
            max_chain_length=max_chain_length,
            resource=options.resource,
            resource_owner=options.resource_owner,
            max_clock_skew_ms=options.max_clock_skew_ms,
        )
        summary = ChainSummary(evaluation.depth, evaluation.responsible_party, evaluation.leaf_invoker, evaluation.invocation_target, evaluation.allowed_action, False)
        if not evaluation.ok:
            for code, reason in evaluation.broken:
                refusals.add(code, reason)
            return _refused(refusals, summary, **proved)
        if proof_did is not None and evaluation.leaf_invoker != proof_did:
            refusals.add(ReasonCodes.LEAF_INVOKER_MISMATCH, f"the leaf delegate {evaluation.leaf_invoker} is not the proof's did {proof_did}")
            return _refused(refusals, summary, **proved)
        root = hops[0]
        if options.trusted_root_issuers is not None and root["issuer"] not in options.trusted_root_issuers:
            refusals.add(ReasonCodes.ISSUER_UNTRUSTED, f"root issuer {root['issuer']} is not a trusted root issuer")
            return _refused(refusals, summary, **proved)
        if options.action is not None and options.action not in evaluation.allowed_action:
            refusals.add(ReasonCodes.ACTION_NOT_DELEGATED, f"the leaf does not allow {options.action}")
            return _refused(refusals, summary, **proved)
        assert seams.resolve_did is not None
        for index, hop in enumerate(hops):
            verdict = verify_data_integrity(hop, seams.resolve_did)
            if not verdict.ok:
                refusals.add(ReasonCodes.HOP_PROOF_INVALID, f"hop {index}: {verdict.reason}: {verdict.message}")
                return _refused(refusals, summary, **proved)
        checker = _revocation_seam(seams, options)
        if checker is None:
            refusals.add(ReasonCodes.STATUS_SEAM_MISSING, "no fetch_status_list seam: the hops' status cannot be read")
            return _refused(refusals, summary, **proved)
        # Root to leaf, stopping at the first revoked or unresolvable hop (section 6.5 cascade, story L3-C point 4).
        revocation = check_chain_revocation(hops, checker, RevocationContext(now_ms=now, scopes=_request_scopes(options, evaluation.allowed_action), reads=reads, live=options.live_status))
        if revocation.revoked:
            refusals.add(revocation.code or ReasonCodes.STATUS_REVOKED, f"hop {revocation.index}: {revocation.message or 'revoked'}")
            return _refused(refusals, summary, **proved)
        chain_fresh = revocation.fresh
        summary.fresh = chain_fresh
        leaf_allowed_action = evaluation.allowed_action

        # 6b. Who the chain acts on behalf of (Harish, 2026-11-28): each link's onBehalfOf and issuerType
        #     against the chain itself, then the first link's issuer against what it says it is.
        origin_problems = link_origin_problems(hops, options.require_link_origin is True)
        if origin_problems:
            for problem in origin_problems:
                refusals.add(ReasonCodes.LINK_ORIGIN_MISMATCH, problem)
            return _refused(refusals, summary, **proved)
        started_by = root["credentialSubject"].get("issuerType")
        if started_by is not None:
            summary.on_behalf_of = root["issuer"]
            summary.started_by = started_by
            start = _check_chain_start(root, started_by, seams, options, now_ms=now, reads=reads, scopes=_request_scopes(options, evaluation.allowed_action))
            if start.refusal is not None:
                refusals.add(*start.refusal)
                return _refused(refusals, summary, **proved)
            starting_agent_scopes = start.scopes
            starting_agent_limit = start.max_delegation_depth
            chain_fresh = chain_fresh and start.fresh
            summary.fresh = chain_fresh
        # 6c. The delegation depth limit of every agent that signed a link (Harish, 2026-11-30).
        depth_refusal = _check_delegation_depth(
            hops,
            started_by == "agent",
            starting_agent_limit,
            seams,
            options,
            now_ms=now,
            reads=reads,
            scopes=_request_scopes(options, evaluation.allowed_action),
        )
        if depth_refusal is not None:
            refusals.add(*depth_refusal)
            return _refused(refusals, summary, **proved)

    # 7. The card: its shape, the responsibleParty gate and its attestations. Without a proof the
    #    card is the leaf delegate's, which the chain names but nothing proves.
    agent_did = proof_did if proof_did is not None else summary.leaf_invoker
    assert agent_did is not None
    card_value = card
    if card_value is None and callable(seams.resolve_card):
        try:
            card_value = seams.resolve_card(agent_did)
        except Exception as exc:  # noqa: BLE001
            refusals.add(ReasonCodes.CARD_UNRESOLVABLE, f"the card of {agent_did} could not be read: {exc}")
            return _refused(refusals, summary, **proved)
    entity_card: Optional[Mapping[str, Any]] = None
    if card_value is not None:
        problems = validate_entity_card(card_value)
        if problems:
            refusals.add(ReasonCodes.CARD_MALFORMED, "; ".join(problems))
            return _refused(refusals, summary, **proved)
        entity_card = card_value
        if entity_card["id"] != agent_did:
            refusals.add(ReasonCodes.CARD_SUBJECT_MISMATCH, f"the card is {entity_card['id']}'s, not {agent_did}'s")
            return _refused(refusals, summary, **proved)
        responsible = entity_card.get("responsibleParty")
        if hops is not None and responsible is not None and responsible != summary.responsible_party:
            refusals.add(ReasonCodes.ROOT_NOT_RESPONSIBLE_PARTY, f"the root issuer {summary.responsible_party} is not the card's responsibleParty {responsible}")
            return _refused(refusals, summary, **proved)
    # The card's own revocation entry (SPEC-ENTITY-CARD section 10.3; Cleanup, Harish's pick A): a
    # revoked agent is refused. The entry is the agent's identity credential's, which its account
    # issues (Harish, 2026-11-28): the list is kept by the controller the agent's DID document names,
    # and by the agent's own DID when the document names none. A configured binding
    # (status_list_issuers) still decides first.
    card_fresh = True
    card_revocation = entity_card.get("revocation") if entity_card is not None else None
    if entity_card is not None and card_revocation is not None:
        card_checker = _revocation_seam(seams, options)
        if card_checker is None:
            refusals.add(ReasonCodes.STATUS_SEAM_MISSING, "no fetch_status_list seam: the card's revocation entry cannot be read")
            return _refused(refusals, summary, **proved)
        card_verdict = _card_revocation_verdict(
            entity_card,
            agent_did,
            card_checker,
            seams.resolve_did,
            RevocationContext(now_ms=now, scopes=_request_scopes(options, leaf_allowed_action), reads=reads, live=options.live_status),
        )
        if card_verdict.revoked:
            refusals.add(card_verdict.code or ReasonCodes.STATUS_REVOKED, f"the card's revocation entry: {card_verdict.message or 'revoked'}")
            return _refused(refusals, summary, **proved)
        card_fresh = card_verdict.fresh
    capabilities = CapabilityCheck()
    if entity_card is not None and isinstance(entity_card.get("capabilities"), list) and entity_card["capabilities"]:
        assert seams.resolve_did is not None
        capabilities = check_capabilities(
            entity_card["capabilities"],
            seams.resolve_did,
            subject_did=agent_did,
            now_ms=now,
            trusted_issuers=seams.trusted_issuers,
            max_clock_skew_ms=options.max_clock_skew_ms,
            fetch_status_list=seams.fetch_status_list,
            check_revocation=_revocation_seam(seams, options),
            scopes=_request_scopes(options, leaf_allowed_action),
            reads=reads,
            live_status=options.live_status,
        )

    # 8. Authority and level (story F-1 point 4; section 9.4): the proof floor holds only when a proof verified.
    # Own authority (allow_own_authority): no chain, a proven key and a card that names no responsible party.
    own_authority = options.allow_own_authority and hops is None and proof_did is not None and entity_card is not None and entity_card.get("responsibleParty") is None
    if own_authority:
        offered_scopes = options.own_authority_catalog if options.own_authority_catalog is not None else options.catalog
        offered = list(offered_scopes) if offered_scopes is not None else []
        effective_scopes = derive_effective_scopes(capabilities.verified, offered, offered)
    else:
        catalog = options.catalog if options.catalog is not None else leaf_allowed_action
        effective_scopes = derive_effective_scopes(capabilities.verified, leaf_allowed_action, catalog)
    # A hand-off cannot give more than the agent that started it holds.
    if starting_agent_scopes is not None:
        effective_scopes = [scope for scope in effective_scopes if scope in starting_agent_scopes]
    fresh = chain_fresh and capabilities.fresh and card_fresh
    proof_floor = proof_did is not None
    level = derive_conformance_level({"verified": capabilities.verified, "unverified": capabilities.unverified}, proof_floor, fresh)
    return VerifierResult(
        ok=True,
        level=level,
        effective_scopes=effective_scopes,
        reasons=[],
        messages=[],
        chain_summary=summary,
        capabilities=capabilities,
        fresh=fresh,
        warnings=list(proved.get("warnings", [])),
        proof_did=proof_did,
        proof_assurance=proved.get("proof_assurance"),
        agent_did=agent_did,
        proof_floor=proof_floor,
    )
