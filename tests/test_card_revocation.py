# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""The card's own revocation entry (SPEC-ENTITY-CARD section 10.3; Cleanup, Harish's pick A):
the paths the shared fixtures do not reach, as the JS twin card-revocation.test.ts."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List

import pytest

from helix_sdk.verifier import ReasonCodes, RevocationVerdict, VerifierOptions, card_list_issuers, verify
from verifier_harness import fixture_seams, have_verifier_fixtures, load_cases, load_environment

pytestmark = pytest.mark.skipif(not have_verifier_fixtures(), reason="helix-core verifier fixtures not found")


def _run(with_chain: bool = True, **seams: Any) -> Any:
    env = load_environment()
    case = next(c for c in load_cases()["status"] if c["name"] == "live_card")
    base = fixture_seams(env, case["seams"], case["now"])
    inputs = case["input"]
    return verify(
        inputs.get("proof"),
        dataclasses.replace(base, **seams),
        VerifierOptions.from_dict(case["options"]),
        chain=inputs.get("chain") if with_chain else None,
        request=inputs.get("request"),
        card=inputs.get("card"),
    ), inputs["card"]


def test_is_read_through_the_revocation_seam_and_stays_fresh_when_read_live() -> None:
    seen: List[Dict[str, Any]] = []

    def check(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        seen.append(dict(credential))
        return RevocationVerdict(False, True)

    result, card = _run(check_revocation=check)
    assert (result.ok, result.fresh) == (True, True)
    assert {"issuer": card["id"], "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation", **card["revocation"]}} in seen


def test_refuses_with_no_seam_a_throwing_checker_and_a_verdict_with_no_code() -> None:
    # No chain, so the card's own entry is the first status read.
    result, card = _run(with_chain=False, fetch_status_list=None, check_revocation=None)
    assert (result.reasons[0], result.messages[0]) == (ReasonCodes.STATUS_SEAM_MISSING, "no fetch_status_list seam: the card's revocation entry cannot be read")

    def throwing(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        if credential["issuer"] == card["id"]:
            raise RuntimeError("boom")
        return RevocationVerdict(False, True)

    result, _ = _run(check_revocation=throwing)
    assert (result.ok, result.reasons[0]) == (False, ReasonCodes.STATUS_UNAVAILABLE)

    def bare(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        return RevocationVerdict(True, False) if credential["issuer"] == card["id"] else RevocationVerdict(False, True)

    result, _ = _run(check_revocation=bare)
    assert (result.reasons[0], result.messages[0]) == (ReasonCodes.STATUS_REVOKED, "the card's revocation entry: revoked")


def test_is_read_live_when_the_tool_demands_it() -> None:
    env = load_environment()
    case = next(c for c in load_cases()["status"] if c["name"] == "live_card")
    card = case["input"]["card"]
    contexts: List[Any] = []

    def check(credential: Dict[str, Any], context: Any) -> RevocationVerdict:
        if credential["issuer"] == card["id"]:
            contexts.append(context)
        return RevocationVerdict(False, True)

    options = VerifierOptions.from_dict({**case["options"], "liveStatus": True})
    result = verify(
        case["input"].get("proof"),
        dataclasses.replace(fixture_seams(env, case["seams"], case["now"]), check_revocation=check),
        options,
        chain=case["input"].get("chain"),
        request=case["input"].get("request"),
        card=card,
    )
    assert result.ok and [c.live for c in contexts] == [True]


# Harish, 2026-11-28: the account issues the agent's identity credential, so the list behind the
# card is kept by the controller the agent's DID document names.

ACCOUNT = "did:web:api.example.com:accounts:a1"
OTHER = "did:web:api.example.com:accounts:a2"


def _controlled_by(controller: Any) -> Dict[str, Any]:
    """The fixture's resolver, with ``controller`` set on the card's own DID document."""
    env = load_environment()
    case = next(c for c in load_cases()["status"] if c["name"] == "live_card")
    base = fixture_seams(env, case["seams"], case["now"])
    card_id = case["input"]["card"]["id"]

    def resolve_did(did: str) -> Any:
        assert base.resolve_did is not None
        document = base.resolve_did(did)
        return {**document, "controller": controller} if did == card_id and document else document

    return {"resolve_did": resolve_did}


def test_kept_by_the_controller_reads_the_entry_as_the_controllers_not_the_agents() -> None:
    issuers: List[str] = []

    def check(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        issuers.append(credential["issuer"])
        return RevocationVerdict(False, True)

    result, card = _run(**_controlled_by(ACCOUNT), check_revocation=check)
    assert (result.ok, result.fresh) == (True, True)
    assert ACCOUNT in issuers
    assert card["id"] not in issuers


def test_kept_by_the_controller_with_several_accepts_the_list_one_signed_and_refuses_when_none_did() -> None:
    mismatch = RevocationVerdict(True, False, ReasonCodes.STATUS_LIST_MISMATCH, "signed by someone else")
    asked: List[str] = []

    def second_signed(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        issuer = credential["issuer"]
        if issuer not in (OTHER, ACCOUNT):
            return RevocationVerdict(False, True)
        asked.append(issuer)
        return RevocationVerdict(False, True) if issuer == ACCOUNT else mismatch

    second, _ = _run(**_controlled_by([OTHER, ACCOUNT, ACCOUNT]), check_revocation=second_signed)
    assert second.ok is True
    assert asked == [OTHER, ACCOUNT]

    def none_signed(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        return mismatch if credential["issuer"] in (OTHER, ACCOUNT) else RevocationVerdict(False, True)

    none, _ = _run(**_controlled_by([OTHER, ACCOUNT]), check_revocation=none_signed)
    assert [none.ok, none.reasons[0], none.messages[0]] == [False, ReasonCodes.STATUS_LIST_MISMATCH, "the card's revocation entry: signed by someone else"]

    # A revoked entry on the first controller's list is final: the next controller is not asked.
    stopped: List[str] = []

    def first_revoked(credential: Dict[str, Any], _context: Any) -> RevocationVerdict:
        issuer = credential["issuer"]
        if issuer not in (OTHER, ACCOUNT):
            return RevocationVerdict(False, True)
        stopped.append(issuer)
        return RevocationVerdict(True, True, ReasonCodes.STATUS_REVOKED, "revoked")

    revoked, _ = _run(**_controlled_by([OTHER, ACCOUNT]), check_revocation=first_revoked)
    assert [revoked.ok, revoked.reasons[0], stopped] == [False, ReasonCodes.STATUS_REVOKED, [OTHER]]


def test_card_list_issuers_falls_back_to_the_agents_own_did() -> None:
    agent = "did:web:agent.example.com"

    def unreachable(_did: str) -> Any:
        raise RuntimeError("unreachable")

    assert card_list_issuers(agent, None) == [agent]
    assert card_list_issuers(agent, lambda _did: None) == [agent]
    assert card_list_issuers(agent, lambda _did: {"id": agent}) == [agent]
    assert card_list_issuers(agent, unreachable) == [agent]
    assert card_list_issuers(agent, lambda _did: {"id": agent, "controller": "not-a-did"}) == [agent]
    assert card_list_issuers(agent, lambda _did: {"id": agent, "controller": [42, ""]}) == [agent]
    assert card_list_issuers(agent, lambda _did: {"id": agent, "controller": ACCOUNT}) == [ACCOUNT]
    assert card_list_issuers(agent, lambda _did: {"id": agent, "controller": [ACCOUNT, OTHER, ACCOUNT]}) == [ACCOUNT, OTHER]
