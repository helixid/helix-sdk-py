# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
A size limit on documents that come from outside (Entity Cards, credentials
and delegation hops, status lists, JWTs and compact JWS, audit events),
checked before any of it is validated, so a huge document is refused for its
size alone and never reaches a schema validator. The Python twin of
helix-sdk-js's ``document-limits``.

The default is generous: 1 MiB, where a hosted card is about 3 KB and a
status list about 1 KB. Change it for the whole process with
:func:`set_max_document_bytes`; the status list reader and the JSON Schema
validator also take a per-call ``max_document_bytes``.
"""

from __future__ import annotations

from typing import Any, List, Optional, Set

#: The default limit: 1 MiB.
DEFAULT_MAX_DOCUMENT_BYTES = 1024 * 1024

_max_bytes = DEFAULT_MAX_DOCUMENT_BYTES


def _check_limit(limit: Any) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("The document size limit must be a positive whole number of bytes")
    return limit


def set_max_document_bytes(limit: Optional[int]) -> None:
    """Sets the process-wide limit, in bytes; ``None`` restores the default (1 MiB)."""
    global _max_bytes
    _max_bytes = DEFAULT_MAX_DOCUMENT_BYTES if limit is None else _check_limit(limit)


def get_max_document_bytes() -> int:
    """The process-wide limit, in bytes."""
    return _max_bytes


def document_limit(override: Optional[int] = None) -> int:
    """The limit a call uses: its own, when it gives one, else the process-wide one."""
    return _max_bytes if override is None else _check_limit(override)


def _utf8_length(text: str) -> int:
    return len(text.encode("utf-8", errors="surrogatepass"))


def document_bytes(value: Any, limit: Optional[int] = None) -> int:
    """The size of ``value`` as JSON text, in UTF-8 bytes, counted without serializing it, and only up to just past
    ``limit`` (it stops there). A string counts as its own bytes (a compact JWT is measured as the token itself);
    bytes as their length."""
    if isinstance(value, str):
        return _utf8_length(value)
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    cap = limit if limit is not None else float("inf")
    total = 0
    stack: List[Any] = [value]
    seen: Set[int] = set()
    while stack and total <= cap:
        item = stack.pop()
        if isinstance(item, str):
            total += _utf8_length(item) + 2
        elif item is None:
            total += 4
        elif isinstance(item, bool):
            total += 4 if item else 5
        elif isinstance(item, (int, float)):
            total += len(str(item))
        elif isinstance(item, (dict, list, tuple)):
            # A cycle cannot come from JSON; it is counted once and not walked again.
            if id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, dict):
                total += 2 + max(0, len(item) - 1)
                for key, member in item.items():
                    total += _utf8_length(str(key)) + 3
                    stack.append(member)
            else:
                total += 2 + max(0, len(item) - 1)
                stack.extend(item)
    return total


def is_document_too_large(value: Any, override: Optional[int] = None) -> bool:
    """Whether ``value`` is over the limit (the call's own, else the process-wide one)."""
    limit = document_limit(override)
    return document_bytes(value, limit) > limit


def document_too_large_message(what: str, override: Optional[int] = None) -> str:
    """What a refusal for size says."""
    return f"{what} is larger than {document_limit(override)} bytes, the most read"


__all__ = [
    "DEFAULT_MAX_DOCUMENT_BYTES", "document_bytes", "document_limit", "document_too_large_message", "get_max_document_bytes",
    "is_document_too_large", "set_max_document_bytes",
]
