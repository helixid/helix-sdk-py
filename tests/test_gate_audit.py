# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The audit the gate sends by itself (Harish, 2026-11-28): where it goes, the startup line, and a
failed write as a warning that never stops the tool call. The twin of helix-sdk-js's
mcp-middleware/tests/gate-audit.test.ts. Nothing here reaches a network: every HTTP call goes to a
stand-in, and the gate is driven as a bare ASGI app."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from helix_sdk.audit import AuditDeliveryConfigError, AuditDeliveryError, MemoryAuditSink, audit_event_digest
from helix_mcp_middleware import (
    AUDIT_OK_LINE,
    HELIX_AUDIT_API_URL,
    GateAuditCheck,
    GateAuditLog,
    GateAuditSettings,
    HelixMcpGate,
    LocalVerifierOptions,
    MCPMiddlewareOptions,
    async_run_audited_tool,
    create_gate_audit,
    create_mcp_audit_trail,
    current_tool_call,
    helix_audit_urls,
    helixid_mcp_middleware,
)
from helix_mcp_middleware.gate_audit import is_audit_trail
from mcp_proof_helpers import NOW_MS, make_agent, proof_meta

SERVICE = "did:web:orders.helix.test"
KEY = {"HELIX_API_KEY": "hak_service_key"}


class Answer:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> Any:
        return self._body


class FakeApi:
    """A HelixID API stand-in: answers the check and receipts each submission; ``down``, ``check`` and ``submit`` make it fail."""

    def __init__(self, check: Optional[int] = None, submit: Optional[int] = None, down: bool = False) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.check = check
        self.submit = submit
        self.down = down
        self.timeouts: List[Any] = []

    def post(self, url: str, json: Any = None, headers: Optional[Dict[str, str]] = None, timeout: Any = None) -> Answer:  # noqa: A002 - requests' name
        self.calls.append({"url": url, "authorization": (headers or {}).get("authorization"), "body": json})
        self.timeouts.append(timeout)
        if self.down:
            raise ConnectionError("fetch failed") from OSError("connect ECONNREFUSED 127.0.0.1:9")
        if url.endswith("/v1/audit/check"):
            refused = self.check is not None and self.check != 200
            return Answer(self.check or 200, {"error": {"code": "REFUSED"}} if refused else {"ok": True})
        if self.submit is not None and self.submit != 201:
            return Answer(self.submit, {"error": {"code": "AUDIT_JOURNAL_FAILURE"}})
        event = json["producerEvent"]
        digest = audit_event_digest(event)
        return Answer(201, {"entry": {"core": {"ledgerId": "l", "eventDigest": digest, "event": event}, "eventDigest": digest, "entryDigest": digest, "recorderReceipt": {"core": {}, "jws": f"receipt-{len(self.calls)}"}}})

    def submitted(self, base: str) -> List[str]:
        return [call["body"]["producerEvent"]["eventType"] for call in self.calls if call["url"] == f"{base}/v1/audit/submissions"]


class Routed:
    """One ``http`` over two stand-ins: addresses starting with ``prefix`` go to ``bad``, the rest to ``good``."""

    def __init__(self, good: FakeApi, bad: FakeApi, prefix: str) -> None:
        self.good, self.bad, self.prefix = good, bad, prefix

    def post(self, url: str, **kwargs: Any) -> Answer:
        return (self.bad if url.startswith(self.prefix) else self.good).post(url, **kwargs)


class RecordingLog:
    def __init__(self) -> None:
        self.lines: List[Tuple[str, str]] = []

    def info(self, line: str) -> None:
        self.lines.append(("info", line))

    def warn(self, line: str) -> None:
        self.lines.append(("warn", line))


# -- helix_audit_urls ------------------------------------------------------------------


def test_always_names_helixids_api_first_and_helix_api_url_second_only_when_it_is_another_address() -> None:
    assert HELIX_AUDIT_API_URL == "https://api.helixid.dev"
    assert helix_audit_urls({}) == ["https://api.helixid.dev"]
    assert helix_audit_urls({"HELIX_API_URL": "https://helix.acme.example/"}) == ["https://api.helixid.dev", "https://helix.acme.example"]
    # The same address twice is one logger.
    assert helix_audit_urls({"HELIX_API_URL": "https://api.helixid.dev/"}) == ["https://api.helixid.dev"]
    assert helix_audit_urls({"HELIX_API_URL": "  "}) == ["https://api.helixid.dev"]


def test_default_helix_api_url_replaces_the_first_address_as_written() -> None:
    assert helix_audit_urls({"DEFAULT_HELIX_API_URL": "http://localhost:3000"}) == ["http://localhost:3000"]
    assert helix_audit_urls({"DEFAULT_HELIX_API_URL": "http://localhost:3000/", "HELIX_API_URL": "http://localhost:3000"}) == ["http://localhost:3000"]
    assert helix_audit_urls({"DEFAULT_HELIX_API_URL": "not a url", "HELIX_API_URL": "http://localhost:3001"}) == ["not a url", "http://localhost:3001"]
    assert helix_audit_urls({"DEFAULT_HELIX_API_URL": ""}) == ["https://api.helixid.dev"]


def test_reads_os_environ_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    assert helix_audit_urls() == ["https://api.helixid.dev"]
    monkeypatch.setenv("HELIX_API_URL", "http://localhost:4000/")
    assert helix_audit_urls() == ["https://api.helixid.dev", "http://localhost:4000"]


# -- create_gate_audit -----------------------------------------------------------------


def test_is_off_with_the_reason_without_a_key_or_a_service_did() -> None:
    log = RecordingLog()
    no_key = create_gate_audit(service_did=SERVICE, env={}, log=log)
    assert [no_key.trail, no_key.reason, no_key.urls] == [None, "HELIX_API_KEY is not set", ["https://api.helixid.dev"]]
    assert no_key.check() == [GateAuditCheck(ok=False, reason="HELIX_API_KEY is not set", line="HelixID: audit is off: HELIX_API_KEY is not set")]
    no_key.stop()
    no_did = create_gate_audit(env=KEY, log=log)
    assert no_did.reason == "the service DID is not set (service_did)"
    assert create_gate_audit(service_did="orders", env=KEY, log=log).trail is None
    no_did.check()
    assert log.lines == [
        ("warn", "HelixID: audit is off: HELIX_API_KEY is not set"),
        ("warn", "HelixID: audit is off: the service DID is not set (service_did)"),
    ]


def test_prints_audit_ok_when_the_one_address_accepts_this_services_key_and_records_there() -> None:
    api = FakeApi()
    log = RecordingLog()
    audit = create_gate_audit(service_did=SERVICE, env=KEY, http=api, log=log, include_tool_names=True, source_id="orders-1", timeout_seconds=0.5)
    assert audit.check() == [GateAuditCheck(url="https://api.helixid.dev", ok=True, line="HelixID: audit OK")]
    assert log.lines == [("info", AUDIT_OK_LINE)]
    assert api.calls[0] == {"url": "https://api.helixid.dev/v1/audit/check", "authorization": "Bearer hak_service_key", "body": {"producer": SERVICE}}
    assert audit.trail is not None and audit.reason is None
    recorded = audit.trail.tool("started", "unknown", tool_name="lookup_order")
    assert recorded is not None and recorded.receipt is not None
    assert recorded.event["action"]["name"] == "lookup_order"
    assert recorded.event["source"]["sourceId"] == "orders-1" and recorded.event["source"]["producer"]["did"] == SERVICE
    assert api.submitted("https://api.helixid.dev") == ["tool.call.started"]
    assert api.timeouts == [0.5, 0.5]
    audit.stop()


def test_writes_to_both_addresses_with_the_same_key_and_says_which_one_is_ok() -> None:
    api = FakeApi()
    log = RecordingLog()
    audit = create_gate_audit(service_did=SERVICE, env={**KEY, "DEFAULT_HELIX_API_URL": "http://localhost:3000", "HELIX_API_URL": "http://localhost:4000/"}, http=api, log=log)
    assert audit.urls == ["http://localhost:3000", "http://localhost:4000"]
    audit.check()
    assert log.lines == [
        ("info", "HelixID: audit OK (http://localhost:3000)"),
        ("info", "HelixID: audit OK (http://localhost:4000)"),
    ]
    assert audit.trail is not None
    audit.trail.session("established", True)
    assert api.submitted("http://localhost:3000") == ["session.established"]
    assert api.submitted("http://localhost:4000") == ["session.established"]
    assert {call["authorization"] for call in api.calls} == {"Bearer hak_service_key"}
    # Tool names are withheld unless asked for.
    assert "name" not in audit.trail.tool("started", "unknown", tool_name="lookup_order").event["action"]


@pytest.mark.parametrize(
    "options,line",
    [
        ({"down": True}, "HelixID: audit is not working: https://api.helixid.dev could not be reached: fetch failed"),
        ({"check": 401}, "HelixID: audit is not working: https://api.helixid.dev refused the API key (401)"),
        ({"check": 403}, f"HelixID: audit is not working: this API key cannot write audit for {SERVICE} (403)"),
        ({"check": 404}, "HelixID: audit is not working: https://api.helixid.dev/v1/audit/check answered 404 REFUSED"),
    ],
)
def test_names_the_exact_reason_when_an_address_is_not_working(options: Dict[str, Any], line: str) -> None:
    log = RecordingLog()
    checks = create_gate_audit(service_did=SERVICE, env=KEY, http=FakeApi(**options), log=log).check()
    assert (checks[0].url, checks[0].ok, checks[0].line) == ("https://api.helixid.dev", False, line)
    assert checks[0].reason == line[len("HelixID: audit is not working: "):]
    assert log.lines == [("warn", line)]


def test_a_failed_write_is_a_warning_naming_the_address_and_the_record_goes_on() -> None:
    good, bad = FakeApi(), FakeApi(submit=503)
    log = RecordingLog()
    audit = create_gate_audit(service_did=SERVICE, env={**KEY, "HELIX_API_URL": "http://localhost:4000"}, http=Routed(good, bad, "http://localhost:4000"), log=log)
    assert audit.trail is not None
    recorded = audit.trail.tool("started", "unknown")
    # The other address still gets it.
    assert recorded is not None and recorded.receipt is not None
    assert good.submitted("https://api.helixid.dev") == ["tool.call.started"]
    assert log.lines == [("warn", "HelixID: audit write failed (http://localhost:4000): The audit recorder refused the submission (503 AUDIT_JOURNAL_FAILURE)")]
    # Both down: still no error, and no receipt.
    good.down = True
    assert audit.trail.tool("completed", "succeeded").receipt is None


def test_delivery_required_is_the_fail_closed_option() -> None:
    good, bad = FakeApi(), FakeApi(submit=503)
    audit = create_gate_audit(
        service_did=SERVICE, env={**KEY, "HELIX_API_URL": "http://localhost:4000"}, http=Routed(good, bad, "http://localhost:4000"), log=RecordingLog(), delivery="required"
    )
    assert audit.trail is not None
    # The record fails when an address did not take it; the address that did still has it.
    with pytest.raises(AuditDeliveryError, match="AUDIT_JOURNAL_FAILURE"):
        audit.trail.tool("started", "unknown")
    assert good.submitted("https://api.helixid.dev") == ["tool.call.started"]
    bad.submit = 201
    assert audit.trail.tool("started", "unknown").receipt is not None
    # Both refuse: the first address's refusal is the one raised, after both were tried.
    good.submit, bad.submit = 500, 503
    before = len(bad.calls)
    with pytest.raises(AuditDeliveryError, match=r"\(500 AUDIT_JOURNAL_FAILURE\)"):
        audit.trail.tool("completed", "succeeded")
    assert len(bad.calls) == before + 1


def test_delivery_buffered_keeps_one_outbox_per_address_under_outbox_dir(tmp_path: Path) -> None:
    api = FakeApi(down=True)
    log = RecordingLog()
    directory = tmp_path / "two"
    two = create_gate_audit(service_did=SERVICE, env={**KEY, "HELIX_API_URL": "http://localhost:4000"}, http=api, log=log, delivery="buffered", outbox_dir=f"{directory}/")
    assert two.trail is not None
    two.trail.tool("started", "unknown")
    two.stop()
    assert sorted(os.listdir(directory)) == ["api.helixid.dev", "localhost_4000"]
    single = tmp_path / "one"
    one = create_gate_audit(service_did=SERVICE, env=KEY, http=api, log=log, delivery="buffered", outbox_dir=str(single))
    assert one.trail is not None
    one.trail.tool("started", "unknown")
    one.stop()
    assert "pending" in os.listdir(single)
    with pytest.raises(AuditDeliveryConfigError, match="durable outbox"):
        create_gate_audit(service_did=SERVICE, env=KEY, log=log, delivery="buffered")


def test_logs_to_standard_output_and_standard_error_by_default(capsys: pytest.CaptureFixture) -> None:
    create_gate_audit(service_did=SERVICE, env={}).check()
    create_gate_audit(service_did=SERVICE, env=KEY, http=FakeApi()).check()
    create_gate_audit(service_did=SERVICE, env=KEY, http=FakeApi(check=401)).check()
    captured = capsys.readouterr()
    assert captured.err.splitlines() == [
        "HelixID: audit is off: HELIX_API_KEY is not set",
        "HelixID: audit is not working: https://api.helixid.dev refused the API key (401)",
    ]
    assert captured.out.splitlines() == ["HelixID: audit OK"]
    assert isinstance(GateAuditLog(), GateAuditLog)


def test_a_logging_logger_is_a_log_too_through_its_warning() -> None:
    class Logger:
        def __init__(self) -> None:
            self.lines: List[Tuple[str, str]] = []

        def info(self, line: str) -> None:
            self.lines.append(("info", line))

        def warning(self, line: str) -> None:
            self.lines.append(("warning", line))

    logger = Logger()
    create_gate_audit(service_did=SERVICE, env={}, log=logger).check()
    create_gate_audit(service_did=SERVICE, env=KEY, http=FakeApi(), log=logger).check()
    assert logger.lines == [("warning", "HelixID: audit is off: HELIX_API_KEY is not set"), ("info", "HelixID: audit OK")]


def test_reads_os_environ_for_the_key_when_no_env_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    log = RecordingLog()
    assert create_gate_audit(service_did=SERVICE, log=log).reason == "HELIX_API_KEY is not set"
    monkeypatch.setenv("HELIX_API_KEY", "hak_from_the_environment")
    monkeypatch.setenv("DEFAULT_HELIX_API_URL", "http://localhost:3000")
    api = FakeApi()
    audit = create_gate_audit(service_did=SERVICE, http=api, log=log)
    assert audit.urls == ["http://localhost:3000"]
    audit.check()
    assert api.calls[0]["authorization"] == "Bearer hak_from_the_environment"


def test_is_audit_trail_tells_a_trail_from_settings() -> None:
    trail = create_mcp_audit_trail(MemoryAuditSink(), SERVICE)

    class Lookalike:
        def tool_audit_sink(self) -> Any:
            return lambda event: None

    assert is_audit_trail(trail) and is_audit_trail(Lookalike())
    assert not any(is_audit_trail(value) for value in (None, False, {}, GateAuditSettings()))


# -- HelixMcpGate audit ----------------------------------------------------------------

RESOURCE = "http://127.0.0.1/mcp"
TOOL_RESULT = {"content": [{"type": "text", "text": "ok"}]}


def validate(token: str) -> Dict[str, Any]:
    if token == "reader":
        return {"sub": "user-1", "scopes": ["orders:read"]}
    raise ValueError("unknown token")


async def tool_app(scope: Any, receive: Any, send: Any) -> None:
    """The MCP app behind the gate: runs ``lookup_order`` as an audited tool call when the gate opened one."""
    await receive()

    async def handler() -> Dict[str, Any]:
        return TOOL_RESULT

    call = current_tool_call()
    result = await async_run_audited_tool(call, handler) if call is not None else await handler()
    raw = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": raw})


def gate_of(**options: Any) -> HelixMcpGate:
    settings: Dict[str, Any] = {"resource": RESOURCE, "validate_oauth_token": validate, "tool_scopes": {"lookup_order": ["orders:read"]}}
    settings.update(options)
    return HelixMcpGate(tool_app, **settings)


def call_tool(gate: HelixMcpGate) -> Tuple[int, Any]:
    """One ``tools/call`` through the gate as a bare ASGI app: the status and the JSON body answered."""
    raw = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup_order", "arguments": {}}}).encode()
    scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": [(b"content-type", b"application/json"), (b"authorization", b"Bearer reader")], "client": ("127.0.0.1", 1)}
    sent: List[Dict[str, Any]] = []

    async def run() -> None:
        async def receive() -> Dict[str, Any]:
            return {"type": "http.request", "body": raw, "more_body": False}

        async def send(message: Dict[str, Any]) -> None:
            sent.append(message)

        await gate(scope, receive, send)

    asyncio.run(run())
    body = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
    return sent[0]["status"], json.loads(body)


def test_the_gate_sends_audit_by_itself_checks_it_at_startup_and_records_the_whole_call() -> None:
    api = FakeApi()
    log = RecordingLog()
    gate = gate_of(service_did=SERVICE, env=KEY, audit={"http": api, "log": log})
    assert gate.audit_ready.result(timeout=5) == [GateAuditCheck(url="https://api.helixid.dev", ok=True, line="HelixID: audit OK")]
    assert log.lines == [("info", "HelixID: audit OK")]
    assert gate.audit is not None
    status, _ = call_tool(gate)
    assert status == 200
    assert api.submitted("https://api.helixid.dev") == ["session.established", "authorization.approved", "tool.call.started", "tool.call.completed"]


def test_when_every_audit_write_fails_the_tool_call_still_runs_with_a_warning() -> None:
    api = FakeApi(submit=500)
    log = RecordingLog()
    gate = gate_of(expected_target_service=SERVICE, env=KEY, audit=GateAuditSettings(http=api, log=log, startup_check=False))
    assert gate.audit_ready.result(timeout=5) == []
    status, body = call_tool(gate)
    assert status == 200
    assert body["result"] == TOOL_RESULT
    assert log.lines == [("warn", "HelixID: audit write failed: The audit recorder refused the submission (500 AUDIT_JOURNAL_FAILURE)")]
    assert not any(call["url"].endswith("/v1/audit/check") for call in api.calls)


def test_delivery_required_through_the_gate_refuses_a_call_whose_audit_could_not_be_written() -> None:
    api = FakeApi(submit=500)
    faults: List[BaseException] = []
    gate = gate_of(service_did=SERVICE, env=KEY, audit={"http": api, "log": RecordingLog(), "delivery": "required", "startup_check": False}, on_server_error=faults.append)
    status, body = call_tool(gate)
    assert (status, body) == (500, {"error": "server_error"})
    assert len(faults) == 1 and isinstance(faults[0], AuditDeliveryError)


def test_takes_the_service_did_from_the_verifiers_settings_too_and_stays_off_saying_why_without_a_key() -> None:
    log = RecordingLog()
    with_verifier = gate_of(verifier=LocalVerifierOptions(service_did=SERVICE), env=KEY, audit={"http": FakeApi(), "log": log})
    assert with_verifier.audit_ready.result(timeout=5)[0].ok is True
    off = gate_of(service_did=SERVICE, env={}, audit={"log": log})
    assert off.audit is None
    # Off: nothing is asked, so the result is there as soon as the gate is built.
    assert off.audit_ready.done()
    assert off.audit_ready.result() == [GateAuditCheck(ok=False, reason="HELIX_API_KEY is not set", line="HelixID: audit is off: HELIX_API_KEY is not set")]
    assert log.lines[-1] == ("warn", "HelixID: audit is off: HELIX_API_KEY is not set")
    assert call_tool(off)[0] == 200


def test_the_gate_reads_os_environ_when_no_env_is_given(capsys: pytest.CaptureFixture) -> None:
    gate = gate_of(service_did=SERVICE)
    first = gate.audit_ready.result(timeout=5)[0]
    assert (first.ok, first.reason) == (False, "HELIX_API_KEY is not set")
    assert capsys.readouterr().err.splitlines() == ["HelixID: audit is off: HELIX_API_KEY is not set"]


def test_audit_false_sends_none_and_prints_nothing_and_a_trail_of_your_own_is_used_as_it_is_unchecked(capsys: pytest.CaptureFixture) -> None:
    none = gate_of(service_did=SERVICE, env=KEY, audit=False)
    assert (none.audit, none.audit_ready.result(timeout=5)) == (None, [])
    assert call_tool(none)[0] == 200
    sink = MemoryAuditSink()
    trail = create_mcp_audit_trail(sink, SERVICE)
    own = gate_of(service_did=SERVICE, env=KEY, audit=trail)
    assert own.audit is trail
    assert own.audit_ready.result(timeout=5) == []
    call_tool(own)
    assert sink.event_types == ["session.established", "authorization.approved", "tool.call.started", "tool.call.completed"]
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_a_startup_check_that_cannot_run_never_breaks_start_up() -> None:
    class Broken:
        def info(self, line: str) -> None:
            raise RuntimeError("the log is closed")

        def warn(self, line: str) -> None:
            raise RuntimeError("the log is closed")

    gate = gate_of(service_did=SERVICE, env=KEY, audit={"http": FakeApi(), "log": Broken()})
    assert gate.audit_ready.result(timeout=5) == []
    assert gate.audit is not None
    assert gate_of(service_did=SERVICE, env={}, audit={"log": Broken()}).audit_ready.result(timeout=5) == []


# -- the verifier's report hook in the gate ---------------------------------------------

REPORT_AGENT = make_agent()


def verify_once(env: Dict[str, str], audit: Any = None, **settings: Any) -> List[str]:
    """One verified call through the gate, with the verifier built from settings that set no report hook (unless ``settings`` do)."""
    said: List[str] = []
    verifier = LocalVerifierOptions(resolve_did=lambda did: REPORT_AGENT["document"], clock=lambda: NOW_MS, log=said.append, **settings)
    gate = HelixMcpGate(
        tool_app,
        resource=RESOURCE,
        service_did=SERVICE,
        env=env,
        required_scopes=[],
        minimum_level="L1",
        verifier=verifier,
        audit=audit if audit is not None else {"http": FakeApi(), "log": RecordingLog(), "startup_check": False},
    )
    call = {"name": "lookup_order", "input": {}, "_meta": proof_meta(REPORT_AGENT["signer"], SERVICE, "lookup_order", {})}
    asyncio.run(gate.gate.authorize(call))
    return said


def test_the_gate_says_nothing_when_audit_is_on_the_trail_records_each_verification_in_the_calls_decision_event() -> None:
    assert verify_once(KEY) == []
    assert verify_once({}, audit=create_mcp_audit_trail(MemoryAuditSink(), SERVICE)) == []


def test_the_gate_says_once_and_why_when_audit_is_off() -> None:
    assert verify_once({}, audit={"log": RecordingLog()}) == ["[kya-os] local verifications are unrecorded: audit is off: HELIX_API_KEY is not set"]
    assert verify_once(KEY, audit=False) == ["[kya-os] local verifications are unrecorded: audit: false"]


def test_the_gate_keeps_a_report_hook_of_the_hosts_own() -> None:
    reports: List[Any] = []
    assert verify_once(KEY, audit=False, report_verification=reports.append) == []
    assert [report["ok"] for report in reports] == [True]


# -- the guard's audit_sink --------------------------------------------------------------


def test_a_sink_that_raises_is_a_warning_on_standard_error_by_default_and_the_call_is_allowed(capsys: pytest.CaptureFixture) -> None:
    def failing(event: Dict[str, Any]) -> None:
        raise RuntimeError("recorder is down")

    guard = helixid_mcp_middleware(MCPMiddlewareOptions(validate_oauth_token=lambda token: {"sub": "u", "scopes": []}, audit_sink=failing, minimum_level="L1"))
    call = {"name": "t", "headers": {"authorization": "Bearer x"}}
    assert guard(call) is call
    assert capsys.readouterr().err.splitlines() == ["HelixID: audit write failed: recorder is down"]
