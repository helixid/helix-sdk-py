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
    DocumentTooLargeError,
    document_bytes,
    document_limit,
    document_too_large_message,
    get_max_document_bytes,
    is_document_too_large,
    parse_json_document,
    read_document_bytes,
    response_json_document,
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


def padded(value: Any, spaces: int) -> bytes:
    """JSON text of ``spaces`` bytes or more whose parsed value is tiny: the padding is whitespace."""
    return (json.dumps(value) + " " * spaces).encode("utf-8")


class RequestsResponse:
    """A ``requests``-shaped response; ``json()`` must not be needed when there is a raw body."""

    def __init__(self, content: Any = None, headers: Any = None, payload: Any = None) -> None:
        self.status_code, self.ok = 200, True
        if content is not None:
            self.content = content
        if headers is not None:
            self.headers = headers
        self._payload = payload
        self.parsed = 0

    def json(self) -> Any:
        self.parsed += 1
        return self._payload


def test_raw_bodies_are_measured_before_they_are_parsed() -> None:
    # parse_json_document: bytes measured, then parsed; a parsed value (a str is a JSON string) measured as JSON.
    assert parse_json_document(b'{"a": 1}', 100) == {"a": 1}
    assert parse_json_document(bytearray(b"[1]"), 100) == [1]
    with pytest.raises(DocumentTooLargeError, match="the document is larger than the size limit"):
        parse_json_document(padded({"a": 1}, 2000), 1000)
    with pytest.raises(DocumentTooLargeError):
        parse_json_document(("\"" + "\u20ac" * 400 + "\"").encode("utf-8"), 1000)  # 1202 bytes
    assert parse_json_document({"a": 1}, 1000) == {"a": 1}
    assert parse_json_document("not a document", 1000) == "not a document"
    with pytest.raises(DocumentTooLargeError):
        parse_json_document({"filler": "x" * 2000}, 1000)
    with pytest.raises(json.JSONDecodeError):
        parse_json_document(b"not json", 1000)
    set_max_document_bytes(1000)
    with pytest.raises(DocumentTooLargeError):
        parse_json_document(padded({}, 2000))
    set_max_document_bytes(None)

    # read_document_bytes: a declared length over the limit is refused unread; a body is read only up to just past it.
    reads: List[int] = []

    def read(size: int) -> bytes:
        reads.append(size)
        return b" " * min(size, 5000)

    with pytest.raises(DocumentTooLargeError):
        read_document_bytes(read, 1000, declared_length="5000")
    assert reads == []
    with pytest.raises(DocumentTooLargeError):
        read_document_bytes(read, 1000)
    assert reads == [1001]
    assert read_document_bytes(lambda size: b"{}", 1000, declared_length=" 2 ") == b"{}"
    assert read_document_bytes(lambda size: b"{}", 1000, declared_length="unknown") == b"{}"

    # response_json_document: declared length, then the raw content; only json() is measured once parsed.
    declared = RequestsResponse(content=b"{}", headers={"content-length": "5000"})
    with pytest.raises(DocumentTooLargeError):
        response_json_document(declared, 1000)
    raw = RequestsResponse(content=padded({"a": 1}, 2000), headers={})
    with pytest.raises(DocumentTooLargeError):
        response_json_document(raw, 1000)
    assert raw.parsed == 0
    assert response_json_document(RequestsResponse(content=padded({"a": 1}, 10), headers={"content-length": "17"}), 1000) == {"a": 1}
    assert response_json_document(RequestsResponse(payload={"a": 1}), 1000) == {"a": 1}
    with pytest.raises(DocumentTooLargeError):
        response_json_document(RequestsResponse(payload={"filler": "x" * 2000}), 1000)
    assert response_json_document(RequestsResponse(content="text, not bytes", headers=object(), payload=[1]), 1000) == [1]


def test_the_status_list_fetcher_refuses_a_raw_list_over_the_limit_as_malformed_without_parsing_it() -> None:
    document = {"type": ["VerifiableCredential", "BitstringStatusListCredential"], "credentialSubject": {"type": "BitstringStatusList", "encodedList": "H4sIAAAAAAAAA"}}
    fetch = create_status_list_fetcher(lambda url: (200, padded(document, 2000)), did_key_document, max_document_bytes=1000)
    with pytest.raises(StatusListError) as refused:
        fetch("https://lists.example/1")
    assert (refused.value.code, str(refused.value)) == (ReasonCodes.STATUS_LIST_MALFORMED, "the status list is larger than 1000 bytes, the most read")
    set_max_document_bytes(1000)
    with pytest.raises(StatusListError, match="the status list is larger than 1000 bytes, the most read"):
        create_status_list_fetcher(lambda url: (200, padded(document, 2000)), did_key_document)("https://lists.example/1")
    # Under the limit, a raw body is parsed and read as the parsed one is; one that is not JSON is unavailable.
    with pytest.raises(StatusListError) as unread:
        create_status_list_fetcher(lambda url: (200, b"<html>"), did_key_document)("https://lists.example/1")
    assert unread.value.code == ReasonCodes.STATUS_UNAVAILABLE
    with pytest.raises(StatusListError) as parsed:
        create_status_list_fetcher(lambda url: (200, padded(document, 10)), did_key_document)("https://lists.example/1")
    assert parsed.value.code != ReasonCodes.STATUS_UNAVAILABLE


def test_card_and_did_document_fetches_refuse_a_raw_body_over_the_limit_without_parsing_it(monkeypatch: pytest.MonkeyPatch) -> None:
    from helix_sdk import did_resolver
    from helix_sdk.errors import ValidationError
    from helix_sdk.verifier import resolve as verifier_resolve

    set_max_document_bytes(1000)
    card = {"id": "did:web:agents.example", "entityType": "agent", "name": "A"}
    with pytest.raises(entity_card.EntityCardError) as refused:
        entity_card.fetch_entity_card("https://agents.example/card.json", fetch_json=lambda url: padded(card, 2000))
    assert (refused.value.reason, str(refused.value)) == ("card_unavailable", "card at https://agents.example/card.json: the card is larger than 1000 bytes, the most read")
    with pytest.raises(entity_card.EntityCardError) as refused:
        entity_card.resolve_entity_card("did:web:agents.example", fetch_json=lambda url: padded({"id": "did:web:agents.example"}, 2000))
    assert (refused.value.reason, str(refused.value)) == (
        "did_document_unavailable",
        "did_document at https://agents.example/.well-known/did.json: the did document is larger than 1000 bytes, the most read",
    )
    # The SDK's own SafeFetch path hands over the raw body.
    served = entity_card.SafeFetchResponse(ok=True, status=200, url="https://agents.example/card.json", body=padded(card, 2000))
    monkeypatch.setattr(entity_card, "default_outbound_fetch", lambda: lambda url: served)
    with pytest.raises(entity_card.EntityCardError, match="the card is larger than 1000 bytes"):
        entity_card.fetch_entity_card("https://agents.example/card.json")
    set_max_document_bytes(None)
    assert entity_card.fetch_entity_card("https://agents.example/card.json").card == card

    # The verifier's did:web resolver: a document over the limit resolves to None, never parsed.
    set_max_document_bytes(1000)
    resolve = verifier_resolve.create_did_resolver(lambda url: padded({"id": "did:web:agents.example"}, 2000))
    assert resolve("did:web:agents.example") is None
    assert verifier_resolve.create_did_resolver(lambda url: padded({"id": "did:web:agents.example"}, 10))("did:web:agents.example") == {"id": "did:web:agents.example"}
    with pytest.raises(json.JSONDecodeError):
        verifier_resolve.create_did_resolver(lambda url: b"not json")("did:web:agents.example")

    class Opened:
        def __init__(self, body: bytes, length: Any) -> None:
            self.body, self.headers = body, {"content-length": length} if length is not None else {}

        def __enter__(self) -> "Opened":
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

        def read(self, size: int) -> bytes:
            return self.body[:size]

    opened = [Opened(padded({"id": "did:web:agents.example"}, 2000), None), Opened(b"{}", "5000"), Opened(padded({"id": "did:web:agents.example"}, 10), None)]
    monkeypatch.setattr(verifier_resolve, "urlopen", lambda request, timeout: opened.pop(0))
    default = verifier_resolve.create_did_resolver()
    assert default("did:web:agents.example") is None
    assert default("did:web:agents.example") is None
    assert default("did:web:agents.example") == {"id": "did:web:agents.example"}

    # did_resolver's did:web resolution: over the limit is an invalid DID document.
    with pytest.raises(ValidationError, match="the DID document is larger than 1000 bytes, the most read"):
        did_resolver.resolve_did_web("did:web:agents.example", fetch_json=lambda url: padded({"id": "did:web:agents.example"}, 2000))
    import requests

    monkeypatch.setattr(requests, "get", lambda url, headers, timeout: RequestsResponse(content=padded({"id": "did:web:agents.example"}, 2000), headers={}))
    with pytest.raises(ValidationError, match="the DID document is larger than 1000 bytes"):
        did_resolver.resolve_did_web("did:web:agents.example")

