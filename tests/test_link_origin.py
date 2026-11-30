# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""Who a chain acts on behalf of (Harish, 2026-11-28): each link's onBehalfOf
and issuerType, the first link's issuer against what it says it is, the
starting-agent check of a hand-off, and the delegation depth limit in base
visas (Harish, 2026-11-30). The same cases as helix-sdk-js's
tests/unit/kyaos/verifier/link-origin.test.ts. Chains are signed here with the
shared fixture keys, so the proof, request and cards are the fixture's own."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

import pytest

from helix_sdk import kyaos
from helix_sdk.credentials import sign_data_integrity, validate_credential, verify_data_integrity
from helix_sdk.verifier import LINK_ISSUER_TYPES, ReasonCodes, RevocationVerdict, VerifierOptions, VerifierResult, link_origin_problems, verify
from helix_sdk.verifier.verify import _check_chain_start

from mcp_proof_helpers import fixture_signer
from verifier_harness import fixture_seams, have_verifier_fixtures, load_cases, load_environment

pytestmark = pytest.mark.skipif(not have_verifier_fixtures(), reason="helix-core fixtures/verifier not found")

ENV: Dict[str, Any] = load_environment() if have_verifier_fixtures() else {}
BASE: Dict[str, Any] = next(case for case in load_cases()["valid"] if case["name"] == "two_hop_chain") if have_verifier_fixtures() else {}
FIXTURE_ROOT, FIXTURE_LEAF = BASE["input"]["chain"] if BASE else ({}, {})
SERVICE: str = BASE["options"]["expectedAudience"] if BASE else ""


def did(name: str) -> str:
    return ENV["keys"][name]["did"]  # type: ignore[no-any-return]


def link(issuer: str, **arguments: Any) -> Dict[str, Any]:
    """A link signed by a fixture key, on that key's own fixture status list."""
    defaults: Dict[str, Any] = {
        "parent_capability": SERVICE,
        "invocation_target": SERVICE,
        "valid_until": "2026-12-01T00:00:00Z",
        "status_entry": (FIXTURE_ROOT if issuer == "owner" else FIXTURE_LEAF)["credentialStatus"],
        "proof_created": "2026-05-01T00:00:00Z",
    }
    return kyaos.build_delegation_hop(fixture_signer(ENV, issuer), **{**defaults, **arguments})


def card_for(name: str, capabilities: List[str], depth: Optional[int] = 3, **extra: Any) -> Dict[str, Any]:
    """The fixture's agent card, re-made for another DID with capabilities the Helix fixture issuer attests. Each
    base visa names a delegation depth limit of ``depth`` plus its index (none when ``depth`` is None)."""
    template = {key: value for key, value in ENV["cards"]["attested"].items() if key != "responsibleParty"}
    vc = {key: value for key, value in template["capabilities"][0]["attestations"][0]["vc"].items() if key != "proof"}
    attested = [
        {
            "name": capability,
            "attestations": [
                {
                    "vc": sign_data_integrity(
                        {
                            **vc,
                            "id": f"urn:uuid:00000000-0000-4000-8000-0000000f9{index}01",
                            "credentialSubject": {"id": did(name), "capability": capability, **({} if depth is None else {"maxDelegationDepth": depth + index})},
                        },
                        fixture_signer(ENV, "helix"),
                        "2026-05-01T00:00:00Z",
                    )
                }
            ],
        }
        for index, capability in enumerate(capabilities)
    ]
    return {**template, "id": did(name), "kid": ENV["keys"][name]["kid"], "capabilities": attested, **extra}


def run(chain: List[Dict[str, Any]], cards: Mapping[str, Any], options: Optional[Mapping[str, Any]] = None, card: Any = None, **seams: Any) -> VerifierResult:
    """Verifies ``chain`` for the fixture's request, with the cards each DID publishes."""
    built = fixture_seams(ENV, BASE["seams"], BASE["now"])
    built.resolve_card = lambda subject: cards.get(subject)
    for name, value in seams.items():
        setattr(built, name, value)
    return verify(BASE["input"]["proof"], built, VerifierOptions.from_dict({**BASE["options"], **(options or {})}), chain=chain, request=BASE["input"]["request"], card=card)


def hand_off_input(allowed_action: List[str]) -> Dict[str, Any]:
    return kyaos.first_link_input(
        {"invoker": did("agent"), "invocation_target": SERVICE, "allowed_action": allowed_action, "valid_until": "2026-12-01T00:00:00Z", "status_entry": FIXTURE_LEAF["credentialStatus"]},
        did("parent"),
    )


class TestLinkOriginProblems:
    def test_passes_links_that_carry_neither_field_unless_they_are_required(self) -> None:
        assert link_origin_problems([FIXTURE_ROOT, FIXTURE_LEAF]) == []
        assert link_origin_problems([FIXTURE_ROOT, FIXTURE_LEAF], True) == ["hop 0: names neither onBehalfOf nor issuerType", "hop 1: names neither onBehalfOf nor issuerType"]
        assert link_origin_problems([]) == []
        assert LINK_ISSUER_TYPES == ("user", "agent")

    def test_names_a_half_stated_link_a_wrong_on_behalf_of_and_a_user_below_the_first_link(self) -> None:
        def with_subject(hop: Mapping[str, Any], **members: Any) -> Dict[str, Any]:
            return {**hop, "credentialSubject": {**hop["credentialSubject"], **members}}

        owner = FIXTURE_ROOT["issuer"]
        assert link_origin_problems([with_subject(FIXTURE_ROOT, onBehalfOf=owner, issuerType="user"), with_subject(FIXTURE_LEAF, onBehalfOf=owner, issuerType="agent")]) == []
        assert link_origin_problems([with_subject(FIXTURE_ROOT, issuerType="user")]) == ["hop 0: carries issuerType without onBehalfOf"]
        assert link_origin_problems([with_subject(FIXTURE_ROOT, onBehalfOf=owner)]) == ["hop 0: carries onBehalfOf without issuerType"]
        assert link_origin_problems([with_subject(FIXTURE_ROOT, onBehalfOf=did("stranger"), issuerType="user")]) == [f"hop 0: onBehalfOf {did('stranger')} is not the first link's issuer {owner}"]
        assert link_origin_problems(
            [with_subject(FIXTURE_ROOT, onBehalfOf=owner, issuerType="user"), with_subject(FIXTURE_LEAF, onBehalfOf=FIXTURE_LEAF["issuer"], issuerType="user")]
        ) == [
            f"hop 1: onBehalfOf {FIXTURE_LEAF['issuer']} is not the first link's issuer {owner}",
            "hop 1: a link under another is issued by an agent, not a user",
        ]


class TestBuildDelegationHop:
    def test_signs_a_link_that_passes_the_link_schema_and_its_own_proof_with_the_two_fields_where_given(self) -> None:
        first = link("parent", **hand_off_input(["read:orders"]))
        assert first["issuer"] == did("parent")
        subject = first["credentialSubject"]
        assert {key: subject[key] for key in ("id", "invoker", "parentCapability", "invocationTarget", "allowedAction", "onBehalfOf", "issuerType")} == {
            "id": first["id"],
            "invoker": did("agent"),
            "parentCapability": SERVICE,
            "invocationTarget": SERVICE,
            "allowedAction": ["read:orders"],
            "onBehalfOf": did("parent"),
            "issuerType": "agent",
        }
        assert first["id"].startswith("urn:zcap:")
        assert first["@context"] == kyaos.DELEGATION_LINK_CONTEXT
        assert validate_credential("hop", first) == []
        assert verify_data_integrity(first, lambda subject_did: ENV["did_documents"].get(subject_did)).ok
        plain = link("owner", invoker=did("parent"), allowed_action=["read:orders"], id="urn:zcap:fixed", valid_from="2026-01-01T00:00:00Z", caveats=[{"type": "ValidUntil", "date": "2026-11-01T00:00:00Z"}])
        assert "onBehalfOf" not in plain["credentialSubject"] and "issuerType" not in plain["credentialSubject"]
        assert (plain["id"], plain["validFrom"], plain["credentialSubject"]["caveats"]) == ("urn:zcap:fixed", "2026-01-01T00:00:00Z", [{"type": "ValidUntil", "date": "2026-11-01T00:00:00Z"}])

    def test_refuses_an_input_the_link_schema_would_refuse(self) -> None:
        ok: Dict[str, Any] = {"invoker": did("agent"), "allowed_action": ["read:orders"]}
        for arguments, pattern in (
            ({"invoker": "agent"}, "invoker must be a DID"),
            ({"parent_capability": ""}, "parent_capability is required"),
            ({"invocation_target": ""}, "invocation_target is required"),
            ({"allowed_action": [""]}, "allowed_action"),
            ({"valid_until": None}, "valid_until is required"),
            ({"on_behalf_of": "someone"}, "on_behalf_of must be a DID"),
            ({"issuer_type": "service"}, "issuer_type must be user or agent"),
            ({"valid_until": "tomorrow"}, "validUntil"),
            ({"status_entry": {"type": "Other"}}, "credentialStatus"),
        ):
            with pytest.raises(ValueError, match=pattern):
                link("owner", **{**ok, **arguments})


class TestAChainAUserStarted:
    """Consent: the first link is the user's."""

    def chain(self) -> List[Dict[str, Any]]:
        root = link("owner", invoker=did("parent"), allowed_action=["read:orders", "write:orders"], valid_until="2027-01-01T00:00:00Z", on_behalf_of=did("owner"), issuer_type="user")
        leaf = link("parent", invoker=did("agent"), parent_capability=root["id"], allowed_action=["read:orders", "write:orders"], on_behalf_of=did("owner"), issuer_type="agent")
        return [root, leaf]

    def test_verifies_when_the_first_links_issuer_publishes_no_card_and_says_who_the_chain_is_for(self) -> None:
        cards = {did("agent"): ENV["cards"]["attested"], did("parent"): card_for("parent", ["read:orders"])}
        result = run(self.chain(), cards)
        assert (result.ok, result.level, result.effective_scopes) == (True, "L3", ["read:orders", "write:orders"])
        summary = result.chain_summary
        assert (summary.on_behalf_of, summary.started_by, summary.responsible_party) == (did("owner"), "user", did("owner"))
        assert {key: summary.to_dict()[key] for key in ("onBehalfOf", "startedBy")} == {"onBehalfOf": did("owner"), "startedBy": "user"}
        # Required: the same chain passes, and the fixture's own links (which name neither field) no longer do.
        assert run(self.chain(), cards, {"requireLinkOrigin": True}).ok
        bare = run([FIXTURE_ROOT, FIXTURE_LEAF], cards, {"requireLinkOrigin": True})
        assert (bare.ok, bare.reasons) == (False, [ReasonCodes.LINK_ORIGIN_MISMATCH, ReasonCodes.LINK_ORIGIN_MISMATCH])
        unstated = run([FIXTURE_ROOT, FIXTURE_LEAF], cards)
        assert unstated.ok and "onBehalfOf" not in unstated.chain_summary.to_dict() and "startedBy" not in unstated.chain_summary.to_dict()

    def test_is_refused_when_that_user_publishes_an_entity_card_when_a_link_disagrees_with_the_chain_and_when_the_card_cannot_be_read(self) -> None:
        links = self.chain()
        as_agent = run(links, {did("agent"): ENV["cards"]["attested"], did("owner"): card_for("owner", ["read:orders"])})
        assert (as_agent.ok, as_agent.reasons, as_agent.messages[0]) == (False, [ReasonCodes.LINK_ORIGIN_MISMATCH], f"the first link says a user issued it, but {did('owner')} publishes an Entity Card")
        # A refusal still says who the chain was for.
        assert (as_agent.chain_summary.on_behalf_of, as_agent.chain_summary.started_by) == (did("owner"), "user")
        stray = link("parent", invoker=did("agent"), parent_capability=links[0]["id"], allowed_action=["read:orders"], on_behalf_of=did("parent"), issuer_type="agent")
        disagreeing = run([links[0], stray], {did("agent"): ENV["cards"]["attested"]})
        assert (disagreeing.reasons, disagreeing.messages[0]) == ([ReasonCodes.LINK_ORIGIN_MISMATCH], f"hop 1: onBehalfOf {did('parent')} is not the first link's issuer {did('owner')}")

        def card_host_down(subject: str) -> Any:
            if subject == did("owner"):
                raise RuntimeError("card host down")
            return ENV["cards"]["attested"]

        down = run(links, {}, resolve_card=card_host_down)
        assert (down.reasons, down.messages[0]) == ([ReasonCodes.CARD_UNRESOLVABLE], f"the card of the first link's issuer {did('owner')} could not be read: card host down")
        # With no card seam a did:key is taken as the user it says it is, but no agent's card can be read: not even
        # that of the agent which signed the second link, whose delegation depth limit the service must see.
        no_seam = run(links, {}, card=BASE["input"]["card"], resolve_card=None)
        assert (no_seam.ok, no_seam.reasons, no_seam.messages[0]) == (False, [ReasonCodes.CARD_UNRESOLVABLE], f"no resolve_card seam: whether hop 1's issuer {did('parent')} is an agent cannot be read")
        started = link("parent", **hand_off_input(["read:orders"]))
        own_card = {key: value for key, value in ENV["cards"]["attested"].items() if key != "responsibleParty"}
        no_seam_agent = run([started], {}, card=own_card, resolve_card=None)
        # The seam is named as Python names it (resolve_card), like every other seam message of this verifier.
        assert (no_seam_agent.reasons, no_seam_agent.messages[0]) == ([ReasonCodes.CARD_UNRESOLVABLE], f"no resolve_card seam: whether the first link's issuer {did('parent')} is an agent cannot be read")


class TestTheDelegationDepthLimitInBaseVisas:
    """Each agent that signed a link allows only so many links below it: the smallest limit among its base visas."""

    def parent_grant(self) -> Dict[str, Any]:
        return link("owner", invoker=did("parent"), allowed_action=["read:orders"], valid_until="2027-01-01T00:00:00Z", on_behalf_of=did("owner"), issuer_type="user")

    def under(self, root: Mapping[str, Any]) -> Dict[str, Any]:
        return link("parent", invoker=did("agent"), parent_capability=root["id"], allowed_action=["read:orders"], on_behalf_of=did("owner"), issuer_type="agent")

    def hand_off(self) -> Dict[str, Any]:
        return link("parent", **hand_off_input(["read:orders"]))

    def caller_card(self) -> Dict[str, Any]:
        return {key: value for key, value in ENV["cards"]["attested"].items() if key != "responsibleParty"}

    def test_takes_the_smallest_limit_among_the_agents_base_visas_and_refuses_links_beyond_it(self) -> None:
        root = self.parent_grant()
        # Base visas of 0 and 1: the smallest, 0, is the limit, and the agent signed a link with one below it.
        strict = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders", "write:orders"], 0)})
        assert (strict.ok, strict.reasons, strict.messages[0]) == (False, [ReasonCodes.DELEGATION_DEPTH_EXCEEDED], f"{did('parent')} allows 0 link(s) below it; hop 1 puts 1 below it")
        assert run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], 1)}).ok
        # A hand-off counts its first link too: an agent with a limit of 0 cannot start one.
        zero = run([self.hand_off()], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], 0)})
        assert (zero.reasons, zero.messages[0]) == ([ReasonCodes.DELEGATION_DEPTH_EXCEEDED], f"{did('parent')} allows 0 link(s) below it; hop 0 puts 1 below it")
        assert run([self.hand_off()], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], 1)}).ok

    def test_refuses_an_agent_that_signed_a_link_and_names_no_limit_or_whose_card_cannot_be_read(self) -> None:
        root = self.parent_grant()
        none = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], None)})
        assert (none.reasons, none.messages[0]) == ([ReasonCodes.DELEGATION_DEPTH_UNKNOWN], f"{did('parent')}, which signed hop 1, names no delegation depth limit in its base visas")
        start_none = run([self.hand_off()], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], None)})
        assert start_none.reasons == [ReasonCodes.DELEGATION_DEPTH_UNKNOWN]
        missing = run([root, self.under(root)], {did("agent"): self.caller_card()})
        assert (missing.reasons, missing.messages[0]) == ([ReasonCodes.LINK_ORIGIN_MISMATCH], f"hop 1 says an agent issued it, but {did('parent')} publishes no Entity Card")

        def card_host_down(subject: str) -> Any:
            if subject == did("parent"):
                raise RuntimeError("card host down")
            return self.caller_card() if subject == did("agent") else None

        down = run([root, self.under(root)], {}, resolve_card=card_host_down)
        assert (down.reasons, down.messages[0]) == ([ReasonCodes.CARD_UNRESOLVABLE], f"the card of hop 1's issuer {did('parent')} could not be read: card host down")
        service = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): card_for("parent", ["read:orders"], entityType="mcp")})
        assert (service.reasons, service.messages[0]) == ([ReasonCodes.LINK_ORIGIN_MISMATCH], f"hop 1 says an agent issued it, but {did('parent')} is a mcp")
        # A base visa whose own signature fails names no limit the service may trust.
        forged = card_for("parent", ["read:orders"], 3)
        forged["capabilities"][0]["attestations"][0]["vc"]["credentialSubject"]["maxDelegationDepth"] = 5
        tampered = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): forged})
        assert tampered.reasons == [ReasonCodes.DELEGATION_DEPTH_UNKNOWN]

    def test_names_the_agent_that_signed_a_later_hop_in_its_card_refusals(self) -> None:
        # The labels a refusal uses for an agent below the first link: its hop, not "the starting agent".
        root = self.parent_grant()
        malformed = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): {"id": did("parent")}})
        assert malformed.reasons == [ReasonCodes.CARD_MALFORMED] and malformed.messages[0].startswith("the agent that signed hop 1's card: ")
        foreign = run([root, self.under(root)], {did("agent"): self.caller_card(), did("parent"): card_for("stranger", ["read:orders"])})
        assert (foreign.reasons, foreign.messages[0]) == ([ReasonCodes.CARD_SUBJECT_MISMATCH], f"the agent that signed hop 1's card is {did('stranger')}'s, not {did('parent')}'s")


class TestAChainAnAgentStarted:
    """Hand-off: the first link is the starting agent's own."""

    def hand_off(self, allowed_action: List[str]) -> Dict[str, Any]:
        return link("parent", **hand_off_input(allowed_action))

    def agent_card(self) -> Dict[str, Any]:
        # As Helix publishes it: an agent's card names no responsible party, so a chain may start at another agent.
        return {key: value for key, value in ENV["cards"]["attested"].items() if key != "responsibleParty"}

    def test_verifies_when_the_starting_agent_holds_every_scope_it_hands_on_and_the_scopes_never_exceed_its_own(self) -> None:
        result = run([self.hand_off(["read:orders", "write:orders"])], {did("agent"): self.agent_card(), did("parent"): card_for("parent", ["read:orders", "write:orders", "read:catalog"])})
        assert (result.reasons, result.messages) == ([], [])
        assert (result.ok, result.level, result.effective_scopes, result.fresh) == (True, "L3", ["read:orders", "write:orders"], True)
        assert (result.chain_summary.on_behalf_of, result.chain_summary.started_by) == (did("parent"), "agent")
        narrow = run([self.hand_off(["read:orders"])], {did("agent"): self.agent_card(), did("parent"): card_for("parent", ["read:orders"])})
        assert (narrow.ok, narrow.effective_scopes) == (True, ["read:orders"])

    def test_is_refused_when_the_starting_agent_does_not_hold_a_scope_its_link_hands_on(self) -> None:
        result = run([self.hand_off(["read:orders", "write:orders"])], {did("agent"): self.agent_card(), did("parent"): card_for("parent", ["read:orders"])})
        assert (result.ok, result.reasons, result.messages[0], result.effective_scopes) == (
            False,
            [ReasonCodes.STARTING_AGENT_UNAUTHORIZED],
            f"the starting agent {did('parent')} does not hold write:orders, which its link hands on",
            [],
        )
        none = run([self.hand_off(["read:orders"])], {did("agent"): self.agent_card(), did("parent"): card_for("parent", [])})
        assert none.reasons == [ReasonCodes.STARTING_AGENT_UNAUTHORIZED]

    def test_is_refused_when_the_starting_agent_is_revoked_or_its_revocation_entry_cannot_be_read(self) -> None:
        revocation = {"statusListCredential": "https://parent.example/status/1", "statusListIndex": "5"}
        cards = {did("agent"): self.agent_card(), did("parent"): card_for("parent", ["read:orders"], revocation=revocation)}

        def is_card(credential: Mapping[str, Any]) -> bool:
            return credential["credentialStatus"].get("statusListIndex") == "5"  # type: ignore[no-any-return]

        def answering(for_card: RevocationVerdict) -> Any:
            return lambda credential, context: for_card if is_card(credential) else RevocationVerdict(False, True)

        chain = [self.hand_off(["read:orders"])]
        revoked = run(chain, cards, check_revocation=answering(RevocationVerdict(True, True, ReasonCodes.STATUS_REVOKED, "bit 5 is set")))
        assert (revoked.ok, revoked.reasons, revoked.messages[0]) == (False, [ReasonCodes.STATUS_REVOKED], f"the starting agent {did('parent')}: bit 5 is set")
        bare = run(chain, cards, check_revocation=answering(RevocationVerdict(True, False)))
        assert (bare.reasons, bare.messages[0]) == ([ReasonCodes.STATUS_REVOKED], f"the starting agent {did('parent')}: revoked")

        def throwing(credential: Mapping[str, Any], context: Any) -> RevocationVerdict:
            if is_card(credential):
                raise RuntimeError("boom")
            return RevocationVerdict(False, True)

        assert run(chain, cards, check_revocation=throwing).reasons == [ReasonCodes.STATUS_UNAVAILABLE]
        # Read from a cache, the starting agent's status is not fresh, and neither is the call.
        cached = run(chain, cards, check_revocation=lambda credential, context: RevocationVerdict(False, not is_card(credential)))
        assert (cached.ok, cached.fresh, cached.chain_summary.fresh) == (True, False, False)
        live = run(chain, cards, {"liveStatus": True}, check_revocation=lambda credential, context: RevocationVerdict(False, context.live is True))
        assert (live.ok, live.fresh) == (True, True)

    def test_is_refused_when_the_agent_publishes_no_card_another_dids_card_a_malformed_one_or_is_not_an_agent(self) -> None:
        chain = [self.hand_off(["read:orders"])]
        no_card = run(chain, {did("agent"): self.agent_card()})
        assert (no_card.reasons, no_card.messages[0]) == ([ReasonCodes.LINK_ORIGIN_MISMATCH], f"the first link says an agent issued it, but {did('parent')} publishes no Entity Card")
        null_card = run(chain, {did("agent"): self.agent_card(), did("parent"): None})
        assert null_card.reasons == [ReasonCodes.LINK_ORIGIN_MISMATCH]
        foreign = run(chain, {did("agent"): self.agent_card(), did("parent"): card_for("stranger", ["read:orders"])})
        assert (foreign.reasons, foreign.messages[0]) == ([ReasonCodes.CARD_SUBJECT_MISMATCH], f"the starting agent's card is {did('stranger')}'s, not {did('parent')}'s")
        malformed = run(chain, {did("agent"): self.agent_card(), did("parent"): {"id": did("parent")}})
        assert malformed.reasons == [ReasonCodes.CARD_MALFORMED] and malformed.messages[0].startswith("the starting agent's card: ")
        service = run(chain, {did("agent"): self.agent_card(), did("parent"): card_for("parent", ["read:orders"], entityType="mcp")})
        assert (service.reasons, service.messages[0]) == ([ReasonCodes.LINK_ORIGIN_MISMATCH], f"the first link says an agent issued it, but {did('parent')} is a mcp")
        # With no status seam the hops' own status is refused first; the starting agent's entry is refused the same way.
        revocation = {"statusListCredential": "https://parent.example/status/1", "statusListIndex": "5"}
        seams = fixture_seams(ENV, BASE["seams"], BASE["now"])
        seams.fetch_status_list = None
        seams.resolve_card = lambda subject: card_for("parent", ["read:orders"], revocation=revocation)
        assert seams.check_revocation is None
        start = _check_chain_start(chain[0], "agent", seams, VerifierOptions.from_dict(BASE["options"]), now_ms=BASE["now"], reads={}, scopes=["read:orders"])
        assert start.refusal == (ReasonCodes.STATUS_SEAM_MISSING, "no fetch_status_list seam: the starting agent's revocation entry cannot be read")
        assert verify(BASE["input"]["proof"], seams, VerifierOptions.from_dict(BASE["options"]), chain=chain, request=BASE["input"]["request"]).reasons == [ReasonCodes.STATUS_SEAM_MISSING]
