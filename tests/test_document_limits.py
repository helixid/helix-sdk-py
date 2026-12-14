# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The size limit on documents from outside (parity with helix-sdk-js's document-limits tests): cards, credentials,
status lists, JWTs and audit events larger than the limit are refused for their size alone, before they are decoded
or validated. 1 MiB by default, set for the process or per call."""

from __future__ import annotations

import json
from typing import Any, Iterator, List

import pytest

from helix_sdk import entity_card, jwt
from helix_sdk.audit.schema import validate_audit_event
from helix_sdk.credentials import SchemaViolation, validate_credential, validate_json_schema
from helix_sdk.crypto.jws import EnvSigner, JwsReasons, read_jws_header, sign_jws, verify_jws, verify_jws_by_kid
from helix_sdk.document_limits import (
    DEFAULT_MAX_DOCUMENT_BYTES,
    document_bytes,
    document_limit,
    document_too_large_message,
    get_max_document_bytes,
    is_document_too_large,
    set_max_document_bytes,
)
from helix_sdk.errors import InvalidJWSError, InvalidJWTError
from helix_sdk.keys import generate_key_pair, public_key_to_multibase
from helix_sdk.verifier import validate_entity_card
from helix_sdk.verifier.codes import ReasonCodes
from helix_sdk.verifier.resolve import did_key_document
from helix_sdk.verifier.status import decode_status_list_credential
from helix_sdk.verifier.status_list_reader import (
    StatusListError,
    create_status_list_fetcher,
    read_bitstring_status_list,
    read_status_list_2021,
    read_status_list_credential,
)


@pytest.fixture(autouse=True)
def default_limit() -> Iterator[None]:
    set_max_document_bytes(None)
    yield
    set_max_document_bytes(None)


def test_the_limit_is_1_mib_by_default_and_set_for_the_process_or_per_call() -> None:
    assert DEFAULT_MAX_DOCUMENT_BYTES == 1024 * 1024 == get_max_document_bytes() == document_limit()
    set_max_document_bytes(100)
    assert (get_max_document_bytes(), document_limit(), document_limit(7)) == (100, 100, 7)
    set_max_document_bytes(None)
    assert get_max_document_bytes() == DEFAULT_MAX_DOCUMENT_BYTES
    for bad in (0, -1, 1.5, True, "10"):
        with pytest.raises(ValueError, match="positive whole number of bytes"):
            set_max_document_bytes(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="positive whole number of bytes"):
            document_limit(bad)  # type: ignore[arg-type]
    assert document_too_large_message("the card", 10) == "the card is larger than 10 bytes, the most read"


@pytest.mark.parametrize(
    "value",
    [
        {"a": [1, 2.5, None, True, False, "é"], "b": {"c": "x"}, "": []},
        [],
        {},
        ["x", {"y": [None]}],
        "plain",
        42,
    ],
)
def test_documents_are_measured_as_their_compact_json_in_utf8(value: Any) -> None:
    expected = len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) if not isinstance(value, str) else len(value.encode("utf-8"))
    assert document_bytes(value) == expected


def test_measuring_stops_past_the_limit_skips_cycles_and_counts_bytes_as_they_are() -> None:
    three: List[Any] = ["x" * 10] * 3
    assert document_bytes(three) == 40
    # The list's brackets and commas, then one string, and it stops.
    assert document_bytes(three, 5) == 16
    loop: List[Any] = []
    loop.append(loop)
    assert document_bytes(loop) == 2
    assert document_bytes(b"abc") == document_bytes(bytearray(b"abc")) == 3
    assert document_bytes(object()) == 0
    assert is_document_too_large("x" * 11, 10) and not is_document_too_large("x" * 10, 10)


def test_a_jws_or_jwt_over_the_limit_is_refused_before_it_is_decoded() -> None:
    keys = generate_key_pair()
    signer = EnvSigner(did=f"did:key:{public_key_to_multibase(keys.public_key)}", env_var="K", env={"K": keys.private_key})
    jws = sign_jws({"iss": signer.did, "note": "x" * 200}, signer, header={"typ": "t"})
    assert verify_jws_by_kid(jws, did_key_document).payload["note"] == "x" * 200
    set_max_document_bytes(len(jws) - 1)
    for refused_call in (lambda: read_jws_header(jws), lambda: verify_jws_by_kid(jws, did_key_document), lambda: verify_jws(jws, {"kty": "OKP"})):
        with pytest.raises(InvalidJWSError) as refused:
            refused_call()
        assert refused.value.reason == JwsReasons.MALFORMED
        assert str(refused.value) == f"the JWS is larger than {len(jws) - 1} bytes, the most read"
    with pytest.raises(InvalidJWTError, match=f"the JWT is larger than {len(jws) - 1} bytes, the most read"):
        jwt.decode_jwt_unsafe(jws)
    with pytest.raises(InvalidJWTError, match="JWT must be a string"):
        jwt.decode_jwt_unsafe(None)  # type: ignore[arg-type]
    set_max_document_bytes(None)
    assert jwt.decode_jwt_unsafe(jws)["note"] == "x" * 200


def test_a_card_credential_or_audit_event_over_the_limit_is_one_issue_and_nothing_else() -> None:
    big = {"id": "did:web:x", "padding": "x" * 100}
    set_max_document_bytes(64)
    assert validate_credential("hop", big) == [SchemaViolation("$", "the document is larger than 64 bytes, the most read")]
    assert validate_entity_card(big) == ["$: the document is larger than 64 bytes, the most read"]
    assert entity_card.validate_entity_card(big) == [": the card is larger than 64 bytes, the most read"]
    assert validate_audit_event(big) == (False, [{"path": "", "message": "the event is larger than 64 bytes, the most read"}])
    set_max_document_bytes(None)
    # Within the limit, the usual violations; a per-call limit wins over the process-wide one.
    assert len(validate_credential("hop", big)) > 1
    assert validate_json_schema({"type": "object"}, big, max_document_bytes=10) == [SchemaViolation("$", "the document is larger than 10 bytes, the most read")]
    assert validate_json_schema({"type": "object"}, big) == []


def test_a_status_list_over_the_limit_is_malformed() -> None:
    document = {"type": ["VerifiableCredential", "BitstringStatusListCredential"], "credentialSubject": {"type": "BitstringStatusList", "encodedList": "u" + "A" * 64}}
    reads = (
        lambda limit: read_bitstring_status_list(document, did_key_document, max_document_bytes=limit),
        lambda limit: read_status_list_2021(document, did_key_document, max_document_bytes=limit),
        lambda limit: read_status_list_credential(document, did_key_document, max_document_bytes=limit),
        lambda limit: create_status_list_fetcher(lambda url: (200, document), did_key_document, max_document_bytes=limit)("https://lists.example/1"),
    )
    for read in reads:
        with pytest.raises(StatusListError) as refused:
            read(32)
        assert refused.value.code == ReasonCodes.STATUS_LIST_MALFORMED
        assert str(refused.value) == "the status list is larger than 32 bytes, the most read"
    set_max_document_bytes(32)
    with pytest.raises(StatusListError, match="the status list is larger than 32 bytes"):
        read_status_list_credential(document, did_key_document)
    with pytest.raises(ValueError, match="the status list is larger than 32 bytes, the most read"):
        decode_status_list_credential(document)
