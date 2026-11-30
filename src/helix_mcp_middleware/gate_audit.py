# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""The audit the gate sends by itself (Harish, 2026-11-28), the Python twin of
helix-sdk-js ``mcp-middleware/src/gate-audit.ts``. A service behind
``HelixMcpGate`` sets ``HELIX_API_KEY`` and nothing else: every decision and
every tool call is recorded, to up to two places.

1. HelixID's own API, always: ``https://api.helixid.dev``.
   ``DEFAULT_HELIX_API_URL`` replaces that address for local testing and
   development; it is used as written, with no validation.
2. ``HELIX_API_URL``, when it is set and is a different address: a
   self-hosted Helix server. When both are the same address there is one
   logger only.

Both use ``HELIX_API_KEY``. A write that fails is a warning on standard error
and the tool call runs (``delivery="required"`` is the fail-closed mode).
``check()`` asks each place whether this key may write audit for this service
and prints ``HelixID: audit OK``, or the exact reason it is not."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional, Sequence

from helix_sdk.audit import (
    AuditDeliverySink,
    AuditTrailEntry,
    DurableOutbox,
    HttpAuditRecorderClient,
    audit_failure_reason,
    audit_failure_warner,
    create_audit_delivery,
)

from .audit import McpAuditTrail, create_mcp_audit_trail

HELIX_AUDIT_API_URL = "https://api.helixid.dev"
"""Where the gate's audit always goes, unless ``DEFAULT_HELIX_API_URL`` names another address."""

AUDIT_OK_LINE = "HelixID: audit OK"
"""The startup line when every place accepts this service's audit."""


def _trimmed(url: str) -> str:
    return url.rstrip("/")


def _set(value: Optional[str]) -> Optional[str]:
    """A variable's value, or None when it is unset or blank."""
    return None if value is None or value.strip() == "" else value.strip()


def helix_audit_urls(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The addresses the gate's audit is sent to, in order: HelixID's API (or
    ``DEFAULT_HELIX_API_URL``), then ``HELIX_API_URL`` when it is set and
    differs. ``env`` defaults to ``os.environ``."""
    env = os.environ if env is None else env
    first = _trimmed(_set(env.get("DEFAULT_HELIX_API_URL")) or HELIX_AUDIT_API_URL)
    second = _set(env.get("HELIX_API_URL"))
    return [first, _trimmed(second)] if second is not None and _trimmed(second) != first else [first]


class GateAuditLog:
    """Where the startup lines and warnings go: any object with
    ``info(line)`` and ``warn(line)`` (a ``logging.Logger``'s ``warning`` is
    used when it has no ``warn``). This default writes ``info`` to standard
    output and ``warn`` to standard error."""

    def info(self, line: str) -> None:
        print(line, flush=True)

    def warn(self, line: str) -> None:
        print(line, file=sys.stderr, flush=True)


def _warn_of(log: Any) -> Callable[[str], None]:
    warn = getattr(log, "warn", None)
    return warn if callable(warn) else log.warning  # type: ignore[no-any-return]


@dataclass
class GateAuditSettings:
    """The gate's ``audit`` option, when it is not a trail of your own. Every
    member is optional; a dict with the same keys is accepted too."""

    include_tool_names: Optional[bool] = None
    """Record tool names (``action.name``). Default False: a tool name is often sensitive in itself."""
    delivery: Optional[str] = None
    """``best-effort`` (default): a failed write warns and the tool call runs.
    ``required``: the call is refused when its audit could not be written.
    ``buffered``: writes wait in ``outbox_dir`` and are delivered in order."""
    outbox_dir: Optional[str] = None
    """``buffered``: the durable outbox directory; each address gets its own folder inside it."""
    source_id: Optional[str] = None
    """Names this producer source; default ``mcp-middleware:<service_did>``."""
    timeout_seconds: Optional[float] = None
    startup_check: bool = True
    """Ask each address at startup and print the result; default True."""
    log: Any = None
    """A ``GateAuditLog``; default standard output (``info``) and standard error (``warn``)."""
    http: Any = None
    """Injectable for tests: an object with ``post(url, json=, headers=, timeout=)`` (default ``requests``)."""


@dataclass
class GateAuditCheck:
    """One line of the startup check."""

    ok: bool
    line: str
    """The line printed."""
    url: Optional[str] = None
    """The address asked; None when audit is off and nothing was asked."""
    reason: Optional[str] = None
    """Why not, exactly."""


class _FanOutAuditSink:
    """Every entry to every sink; returns the first receipt, and raises (after all were tried) when a sink did."""

    def __init__(self, sinks: Sequence[Any]) -> None:
        self._sinks = list(sinks)

    def append(self, entry: AuditTrailEntry) -> Any:
        receipt: Any = None
        failure: Optional[BaseException] = None
        for sink in self._sinks:
            try:
                result = sink.append(entry)
            except Exception as error:  # noqa: BLE001 - the other addresses still get the entry
                if failure is None:
                    failure = error
                continue
            if receipt is None and result is not None:
                receipt = result
        if failure is not None:
            raise failure
        return receipt


def _folder_of(url: str) -> str:
    """A folder name for an address, for its own outbox under ``outbox_dir``."""
    return re.sub(r"[^A-Za-z0-9.-]+", "_", re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE))


class GateAudit:
    """What ``create_gate_audit`` returns.

    - ``trail``: the ``McpAuditTrail`` the gate records through; None when audit is off (``reason`` says why).
    - ``urls``: the addresses written to, in order.
    - ``reason``: why audit is off, when it is.
    - ``check()``: asks each address whether this key may write audit for this service, and prints one line each.
    - ``stop()``: stops the buffered flush threads, if any."""

    def __init__(
        self,
        trail: Optional[McpAuditTrail],
        urls: List[str],
        reason: Optional[str],
        log: Any,
        service_did: Optional[str] = None,
        recorders: Sequence[HttpAuditRecorderClient] = (),
        sinks: Sequence[AuditDeliverySink] = (),
    ) -> None:
        self.trail = trail
        self.urls = urls
        self.reason = reason
        self._log = log
        self._service_did = service_did
        self._recorders = list(recorders)
        self._sinks = list(sinks)

    def check(self) -> List[GateAuditCheck]:
        warn = _warn_of(self._log)
        if self.trail is None:
            line = f"HelixID: audit is off: {self.reason}"
            warn(line)
            return [GateAuditCheck(ok=False, reason=self.reason, line=line)]
        several = len(self.urls) > 1
        checks: List[GateAuditCheck] = []
        for url, recorder in zip(self.urls, self._recorders):
            try:
                recorder.check(self._service_did or "")
            except Exception as error:  # noqa: BLE001 - the reason is the line
                reason = audit_failure_reason(error)
                checks.append(GateAuditCheck(url=url, ok=False, reason=reason, line=f"HelixID: audit is not working: {reason}"))
                continue
            checks.append(GateAuditCheck(url=url, ok=True, line=f"{AUDIT_OK_LINE} ({url})" if several else AUDIT_OK_LINE))
        for check in checks:
            if check.ok:
                self._log.info(check.line)
            else:
                warn(check.line)
        return checks

    def stop(self) -> None:
        for sink in self._sinks:
            sink.stop()


def create_gate_audit(
    service_did: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    include_tool_names: Optional[bool] = None,
    delivery: Optional[str] = None,
    outbox_dir: Optional[str] = None,
    source_id: Optional[str] = None,
    timeout_seconds: Optional[float] = None,
    startup_check: bool = True,
    log: Any = None,
    http: Any = None,
) -> GateAudit:
    """The audit a gate sends by itself: a trail over one delivery per address
    (``helix_audit_urls``), all with ``HELIX_API_KEY``. Audit is off, with the
    reason, when there is no key or no service DID; ``check()`` then prints
    why.

    ``service_did`` is this server's DID, the producer of every event.
    ``env`` is where ``HELIX_API_KEY``, ``DEFAULT_HELIX_API_URL`` and
    ``HELIX_API_URL`` are read; default ``os.environ``. The rest are
    ``GateAuditSettings``' members (``startup_check`` is read by the gate,
    which runs ``check()`` itself)."""
    env = os.environ if env is None else env
    log = log if log is not None else GateAuditLog()
    urls = helix_audit_urls(env)
    api_key = _set(env.get("HELIX_API_KEY"))
    if api_key is None:
        return GateAudit(None, urls, "HELIX_API_KEY is not set", log)
    if service_did is None or not service_did.startswith("did:"):
        return GateAudit(None, urls, "the service DID is not set (service_did)", log)

    several = len(urls) > 1
    recorders = [
        HttpAuditRecorderClient(base_url, api_key, http=http, **({"timeout_seconds": timeout_seconds} if timeout_seconds is not None else {}))
        for base_url in urls
    ]
    mode = delivery if delivery is not None else "best-effort"
    warn = _warn_of(log)
    sinks: List[AuditDeliverySink] = []
    for url, recorder in zip(urls, recorders):
        warner = audit_failure_warner(warn=warn, label=url if several else None)
        outbox = None
        if mode == "buffered" and outbox_dir is not None:
            outbox = DurableOutbox(f"{_trimmed(outbox_dir)}/{_folder_of(url)}" if several else outbox_dir)
        sink = create_audit_delivery(recorder, delivery=mode, outbox=outbox, on_delivery_failure=lambda error, _event, warner=warner: warner(error))
        sink.start()
        sinks.append(sink)
    trail = create_mcp_audit_trail(
        sinks[0] if len(sinks) == 1 else _FanOutAuditSink(sinks),
        service_did=service_did,
        source_id=source_id,
        include_tool_names=bool(include_tool_names),
    )
    return GateAudit(trail, urls, None, log, service_did=service_did, recorders=recorders, sinks=sinks)


def is_audit_trail(value: Any) -> bool:
    """Whether a gate's ``audit`` option is a trail of the host's own (rather than settings for the built-in one)."""
    return isinstance(value, McpAuditTrail) or callable(getattr(value, "tool_audit_sink", None))


__all__ = [
    "AUDIT_OK_LINE",
    "HELIX_AUDIT_API_URL",
    "GateAudit",
    "GateAuditCheck",
    "GateAuditLog",
    "GateAuditSettings",
    "create_gate_audit",
    "helix_audit_urls",
    "is_audit_trail",
]
