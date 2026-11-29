# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""Producer delivery modes (story A-2 point 3; AUDITABILITY.md, Delivery
semantics), the Python twin of helix-sdk-js ``src/audit/delivery.ts``, as the
``AuditSink`` behind an ``AuditTrail``:

- ``best-effort`` (default; Harish, 2026-11-28): an append is attempted; a
  write the recorder did not accept is logged as a warning and the caller
  goes on (AAP-1 only).
- ``required``: the fail-closed mode. The recorder's signed receipt is
  obtained before the record returns; a failure raises, so a tool call whose
  audit could not be written does not run (AAP-2).
- ``buffered``: the item is acknowledged by a durable outbox and delivered by
  ``flush()`` / ``start()``; an ephemeral outbox is refused at construction
  (AAP-2, pending until delivered).

The producer never sets time, sequence, epoch or signature: it submits the
frozen event and checks that the receipt binds it."""

from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Set

from .outbox import audit_outbox_item_key, AuditOutboxItem
from .recorder import AuditRecorderClient, AuditRecorderSubmission, SignedAuditEntry, assert_entry_binds_submission
from .types import AuditProducerEvent, AuditTrailEntry

AUDIT_DELIVERY_MODES = ("required", "buffered", "best-effort")
#: The mode a sink runs in when none is named: warn and go on.
DEFAULT_AUDIT_DELIVERY = "best-effort"

#: At most one warning per sink in this many milliseconds; the ones held back are counted in the next.
AUDIT_WARNING_INTERVAL_MS = 30_000


class AuditDeliveryConfigError(ValueError):
    """Misconfigured delivery, refused at startup."""


@dataclass
class AuditFlushResult:
    delivered: int
    failed: int


def _now_ms() -> int:
    return int(time.time() * 1000)


def audit_failure_reason(error: Any) -> str:
    """Why a delivery failed, in one line: the error's message and, when it has one, its cause's."""
    message = str(error)
    cause = getattr(error, "__cause__", None) if isinstance(error, BaseException) else None
    detail = str(cause) if isinstance(cause, BaseException) else None
    return f"{message}: {detail}" if detail is not None and detail != "" and detail not in message else message


def _warn_on_stderr(line: str) -> None:
    print(line, file=sys.stderr)


def audit_failure_warner(
    warn: Optional[Callable[[str], None]] = None,
    clock: Optional[Callable[[], int]] = None,
    label: Optional[str] = None,
) -> Callable[[Any], None]:
    """The default ``on_delivery_failure``: ``HelixID: audit write failed: <reason>``
    on ``warn`` (default: standard error), at most once per
    ``AUDIT_WARNING_INTERVAL_MS``. ``clock`` answers in milliseconds."""
    write = warn or _warn_on_stderr
    now_ms = clock or _now_ms
    state: Dict[str, Any] = {"last": None, "held": 0}
    lock = threading.Lock()

    def warner(error: Any) -> None:
        with lock:
            now = now_ms()
            if state["last"] is not None and now - state["last"] < AUDIT_WARNING_INTERVAL_MS:
                state["held"] += 1
                return
            more = f" ({state['held']} more since the last warning)" if state["held"] > 0 else ""
            state["last"] = now
            state["held"] = 0
        write(f"HelixID: audit write failed{f' ({label})' if label is not None else ''}: {audit_failure_reason(error)}{more}")

    return warner


class AuditDeliverySink:
    """Delivers each recorded event to the authoritative recorder under the
    configured mode. In ``best-effort`` mode (the default) ``append`` returns
    either way and a failure is a warning; in ``required`` mode it returns the
    signed entry and raises when it could not be obtained; in ``buffered``
    mode it returns once the outbox holds the item (``flush()`` / ``start()``
    deliver it).

    ``on_delivery_failure`` is called when a delivery failed (every mode; in
    ``required`` the record also raises). Default in ``best-effort``: a
    warning on standard error (``audit_failure_warner``)."""

    def __init__(
        self,
        recorder: AuditRecorderClient,
        delivery: Optional[str] = None,
        outbox: Any = None,
        ledger_id: Optional[str] = None,
        expected_ledger_epoch_id: Optional[str] = None,
        clock: Optional[Callable[[], int]] = None,
        on_delivery_failure: Optional[Callable[[BaseException, AuditProducerEvent], None]] = None,
        on_acknowledgement_failure: Optional[Callable[[BaseException, AuditProducerEvent], None]] = None,
    ) -> None:
        if delivery is None:
            delivery = DEFAULT_AUDIT_DELIVERY
        if delivery not in AUDIT_DELIVERY_MODES:
            raise AuditDeliveryConfigError(f"Unknown audit delivery mode {delivery!r}; use required, buffered or best-effort")
        if delivery == "buffered" and getattr(outbox, "durability", None) != "durable":
            raise AuditDeliveryConfigError("Buffered audit delivery requires a durable outbox; an ephemeral outbox is refused")
        self.delivery = delivery
        self.profile = "AAP-1" if delivery == "best-effort" else "AAP-2"
        self._recorder = recorder
        self._outbox = outbox
        self._ledger_id = ledger_id
        self._expected_epoch = expected_ledger_epoch_id
        self._clock = clock or _now_ms
        self._on_delivery_failure: Optional[Callable[[Any, AuditProducerEvent], None]] = on_delivery_failure
        if on_delivery_failure is None and delivery == "best-effort":
            warner = audit_failure_warner()
            self._on_delivery_failure = lambda error, _event: warner(error)
        self._on_ack_failure = on_acknowledgement_failure
        self._flush_lock = threading.Lock()
        self._timer: Optional[threading.Event] = None
        self._thread: Optional[threading.Thread] = None

    def append(self, entry: AuditTrailEntry) -> Optional[SignedAuditEntry]:
        event = entry.event
        if self.delivery == "buffered":
            # Never epoch-pinned: an item may be delivered after a rollover, where
            # logical-ledger idempotency carries the retry guarantee.
            self._outbox.enqueue(
                AuditOutboxItem(
                    event_id=event["eventId"],
                    submission=AuditRecorderSubmission(producer_event=event, ledger_id=self._ledger_id),
                    enqueued_at=self._clock(),
                )
            )
            return None
        submission = AuditRecorderSubmission(producer_event=event, ledger_id=self._ledger_id, expected_ledger_epoch_id=self._expected_epoch)
        try:
            return self._submit(submission)
        except Exception as error:  # noqa: BLE001 - reported, then raised in required mode
            if self._on_delivery_failure is not None:
                self._on_delivery_failure(error, event)
            if self.delivery == "required":
                raise
            return None

    def flush(self, limit: Optional[int] = None) -> AuditFlushResult:
        """Delivers pending outbox items in order; a failure blocks the rest of
        its source for this pass. Once the recorder committed an item, an
        acknowledgement failure never turns it into a delivery failure."""
        if self.delivery != "buffered":
            return AuditFlushResult(0, 0)
        with self._flush_lock:
            delivered = failed = 0
            blocked: Set[str] = set()
            outbox = self._outbox
            for item in list(outbox.pending(limit)):
                source_id = item.submission.producer_event["source"]["sourceId"]
                if source_id in blocked:
                    continue
                key = audit_outbox_item_key(item) if getattr(outbox, "keyed_by_source", False) else item.event_id
                try:
                    self._submit(item.submission)
                except Exception as error:  # noqa: BLE001 - counted on the item
                    outbox.mark_failed(key, error)
                    if self._on_delivery_failure is not None:
                        self._on_delivery_failure(error, item.submission.producer_event)
                    blocked.add(source_id)
                    failed += 1
                    continue
                delivered += 1
                try:
                    outbox.mark_delivered(key)
                except Exception as error:  # noqa: BLE001 - the commit stands; the item redelivers to the same receipt
                    if self._on_ack_failure is not None:
                        self._on_ack_failure(error, item.submission.producer_event)
            return AuditFlushResult(delivered, failed)

    def start(self, interval_seconds: float = 1.0) -> None:
        """Flushes on a daemon thread every ``interval_seconds`` until ``stop()``."""
        if self.delivery != "buffered" or self._thread is not None:
            return
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(interval_seconds):
                try:
                    self.flush()
                except Exception:  # noqa: BLE001 - the next pass retries
                    pass

        self._timer = stop
        self._thread = threading.Thread(target=loop, name="helix-audit-outbox", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._timer is not None:
            self._timer.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._timer = None
        self._thread = None

    def _submit(self, submission: AuditRecorderSubmission) -> SignedAuditEntry:
        entry = self._recorder.submit(submission)
        assert_entry_binds_submission(entry, submission)
        return entry


def create_audit_delivery(recorder: AuditRecorderClient, **options: Any) -> AuditDeliverySink:
    """``AuditDeliverySink(recorder, **options)``."""
    return AuditDeliverySink(recorder, **options)
