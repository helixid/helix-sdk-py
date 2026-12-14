# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
A transport for the official MCP client that signs every tool call, the
Python twin of helix-sdk-js's ``helixTransport``. An agent written in code
connects through it and writes nothing else for HelixID:

    from mcp import Client
    from helix_sdk import helix_transport

    async with Client(helix_transport("https://orders.example/mcp")) as client:
        result = await client.call_tool("lookup_order", {"orderId": "o-1"})

It is an MCP client ``Transport``: an async context manager that yields the
read and write streams, like the MCP SDK's own ``streamable_http_client``, so
it also works with a ``ClientSession`` directly:

    async with helix_transport(url) as (read, write), ClientSession(read, write) as session:
        await session.initialize()

- **Who the agent is** comes from the environment: ``HELIX_AGENT_DID`` with
  ``HELIX_SIGNING_KEY`` (its own key) or ``HELIX_API_KEY`` (a key Helix holds).
- **Which service** it talks to is read from the service's
  ``/.well-known/mcp``: the DID every proof is addressed to. No
  ``TARGET_SERVICE`` to set.
- **The service's answers** are checked when the service says it signs them
  (``capabilities.proofs``): an answer whose signature does not hold is an
  error, never handed to the client.
- **A user's consent** is handled inside. When the service asks for it, the
  call returns a normal tool result telling the user to approve at the link and
  then ask again; a chat agent's model shows it. The next call picks up the
  grant. Grants live in memory, per user and service, and are read back from
  Helix after a restart.

Frameworks that only take a URL cannot use it (they never hand over a
transport).

It speaks MCP's Streamable HTTP: one POST per message, answered with JSON or
with an event stream, and the server's session id carried on. The HTTP side is
synchronous (``requests``, or any object shaped like it); each message runs on
a worker thread, so calls made at the same time do not wait for each other.
The streams need the ``mcp`` package (``pip install 'helixid-sdk-py[mcp-middleware]'``);
the rest of this module does not.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Dict, List, Mapping, Optional, Tuple

from .consent import ConsentGrants, ConsentPrompt, app_user_label, call_with_consent
from .crypto.jws import EnvSigner, Signer
from .discovery import fetch_well_known_mcp, well_known_mcp_url
from .needs_authorization import is_needs_authorization
from .response_proof import DidResolver, verify_response_proof

TRANSPORT_ERROR_CODE = -32603
"""The JSON-RPC error code the transport hands the client: the service's answer was not what it claims, or HelixID could not act."""

Http = Any
"""``requests``-shaped: ``post(url, json=…, headers=…, timeout=…)`` and ``get(url, headers=…, timeout=…)``
returning a response with ``status_code``, ``headers``, ``text`` and ``json()``. A ``requests.Session`` will do."""

_EVENT_SPLIT = re.compile(r"\r?\n\r?\n")
_LINE_SPLIT = re.compile(r"\r?\n")


class TransportError(Exception):
    """HelixID could not carry a message: the service answered with no JSON-RPC answer, or with one that is not JSON."""


class _RefusedCall(Exception):
    """A refusal of a tool call, with its HTTP status, so the consent loop can tell a refused grant. A JSON-RPC error
    from the service carries no status: it is the tool's own answer, not a refused grant."""

    def __init__(self, status: Optional[int], answer: Optional[Dict[str, Any]]) -> None:
        error = answer.get("error") if answer is not None else None
        message = error.get("message") if isinstance(error, dict) else None
        super().__init__(message if isinstance(message, str) else f"the service answered {status}")
        self.status = status
        self.answer = answer


def _flatten(value: Any) -> List[Dict[str, Any]]:
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def read_answer(content_type: Optional[str], body: str) -> List[Dict[str, Any]]:
    """The JSON-RPC messages of an answer: a JSON body (one message or a batch) or an event stream of ``data:``
    lines. Raises ValueError when a body or an event is not JSON."""
    if body.strip() == "":
        return []
    if "text/event-stream" in (content_type or ""):
        messages: List[Dict[str, Any]] = []
        for event in _EVENT_SPLIT.split(body):
            data = "\n".join(line[5:][1:] if line[5:].startswith(" ") else line[5:] for line in _LINE_SPLIT.split(event) if line.startswith("data:"))
            if data != "":
                messages.extend(_flatten(json.loads(data)))
        return messages
    return _flatten(json.loads(body))


def authorization_required_result(prompt: ConsentPrompt) -> Dict[str, Any]:
    """The tool result a call returns when the user must approve first: plain text a model can show, and the link
    in structured form. The same words as helix-sdk-js's ``authorizationRequiredResult``."""
    what = "this" if not prompt.scopes else ", ".join(prompt.scopes)
    return {
        "content": [
            {
                "type": "text",
                "text": f"The user must allow {what} first. Ask them to open {prompt.authorization_url}, approve, and then ask again.",
            }
        ],
        "structuredContent": {
            "authorizationRequired": True,
            "authorizationUrl": prompt.authorization_url,
            "scopes": list(prompt.scopes),
            "expiresAt": prompt.expires_at,
        },
        "isError": False,
    }


def _signer_from_env(env: Mapping[str, str], resolve_did: DidResolver) -> Signer:
    """The Signer the environment names: own key first, else the key Helix holds."""
    if (env.get("HELIX_SIGNING_KEY") or "").strip():
        return EnvSigner.from_env(env=env, resolve_did=resolve_did)
    if (env.get("HELIX_API_KEY") or "").strip():
        from .custody import HelixCustodialSigner  # custody pulls in the HTTP client; only an agent with a Helix-held key needs it

        return HelixCustodialSigner(env=env)
    raise ValueError(
        "helix_transport: set HELIX_AGENT_DID with HELIX_SIGNING_KEY (own key) or HELIX_API_KEY (key Helix holds), or pass signer"
    )


def _lower(headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
    return {name.lower(): value for name, value in (headers or {}).items()}


class HelixTransport:
    """The transport (see the module docstring). As an async context manager it yields the MCP client's read and
    write streams. Underneath, :meth:`start` reads the service's discovery document and the agent's identity, and
    :meth:`send` posts one JSON-RPC message (signing tool calls) and returns the answers to hand the client.

    Options, by keyword:

    - ``signer``: the agent's Signer. Default from the environment (``HELIX_AGENT_DID`` with ``HELIX_SIGNING_KEY``
      or ``HELIX_API_KEY``).
    - ``service_did``: the service's DID, when known already; default read from the service's ``/.well-known/mcp``.
    - ``app_user_id``: your app's own id for the user the agent acts for: the grant is filed and found under it.
      Calls the service accepts without consent need none; once it asks for user consent, a call without one fails
      (``for_user_required``). ``user`` is its earlier name and still works; both given, they must be the same.
    - ``grants``: where grants are kept; default one store per Signer.
    - ``on_authorization_required``: called with the consent link, besides the tool result that carries it.
    - ``require_signed_answers``: whether the service's answers must carry a signature that holds. Default: when
      the service's ``/.well-known/mcp`` says it signs them.
    - ``resolve_did``: resolves DID documents (the service's, the agent's). Default the built-in did:key and
      did:web resolver.
    - ``env``: where the environment is read. Default ``os.environ``.
    - ``headers``: extra headers on every request (an OAuth bearer token, say).
    - ``http``: the HTTP client (``requests``-shaped). Default a ``requests.Session``.
    - ``on_error``: called with each failure, besides the JSON-RPC error the client gets.
    - ``clock``: seconds since the epoch (default ``time.time``).
    - ``timeout``: seconds to wait for each HTTP answer (default 30).
    """

    def __init__(
        self,
        url: str,
        *,
        signer: Optional[Signer] = None,
        service_did: Optional[str] = None,
        app_user_id: Optional[str] = None,
        user: Optional[str] = None,
        grants: Optional[ConsentGrants] = None,
        on_authorization_required: Optional[Callable[[ConsentPrompt], Any]] = None,
        require_signed_answers: Optional[bool] = None,
        resolve_did: Optional[DidResolver] = None,
        env: Optional[Mapping[str, str]] = None,
        headers: Optional[Mapping[str, str]] = None,
        http: Optional[Http] = None,
        on_error: Optional[Callable[[BaseException], Any]] = None,
        clock: Optional[Callable[[], float]] = None,
        timeout: float = 30.0,
    ) -> None:
        self.url = url
        self.session_id: Optional[str] = None
        self.protocol_version: Optional[str] = None
        self.on_error = on_error
        self._signer = signer
        self._service_did_option = service_did
        self._service_did: Optional[str] = None
        self._user = app_user_label(app_user_id, user=user)
        self._grants = grants
        self._on_authorization_required = on_authorization_required
        self._require_signed_option = require_signed_answers
        self._require_signed = False
        self._skew_seconds: Optional[int] = None
        if resolve_did is None:
            from .verifier.resolve import create_did_resolver

            resolve_did = create_did_resolver()
        self._resolve_did = resolve_did
        self._env = env
        self._headers = _lower(headers)
        if http is None:
            import requests

            http = requests.Session()
        self._http = http
        self._clock = clock
        self._timeout = timeout
        self._started = False
        self._closed = False
        self._lock = threading.Lock()
        self._connection: Any = None

    @property
    def service_did(self) -> Optional[str]:
        """The service's DID, once started."""
        return self._service_did

    def _now(self) -> float:
        return self._clock() if self._clock is not None else time.time()

    def start(self) -> None:
        """Reads the service's discovery document (unless both the DID and whether answers are signed were given)
        and the agent's identity. Runs once; later calls return at once."""
        with self._lock:
            if self._started:
                return
            discovery: Optional[Dict[str, Any]] = None
            if self._service_did_option is None or self._require_signed_option is None:
                discovery = fetch_well_known_mcp(self.url, get=self._http.get, timeout=self._timeout)
            if discovery is not None and self._service_did_option is not None and discovery["serverDid"] != self._service_did_option:
                raise ValueError(f"helix_transport: {well_known_mcp_url(self.url)} names {discovery['serverDid']}, not {self._service_did_option}")
            self._service_did = self._service_did_option if self._service_did_option is not None else discovery["serverDid"]  # type: ignore[index]
            if self._require_signed_option is not None:
                self._require_signed = self._require_signed_option
            else:
                self._require_signed = (discovery or {}).get("capabilities", {}).get("proofs") is True
            self._skew_seconds = discovery.get("clockSkewSeconds") if discovery is not None else None
            if self._signer is None:
                self._signer = _signer_from_env(self._env if self._env is not None else os.environ, self._resolve_did)
            self._started = True

    def close(self) -> None:
        """No more messages are sent."""
        self._closed = True

    def _post(self, message: Mapping[str, Any], extra: Optional[Mapping[str, str]]) -> Tuple[int, List[Dict[str, Any]]]:
        """POSTs one message; returns the HTTP status and the answer's messages."""
        headers: Dict[str, str] = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
        if self.session_id is not None:
            headers["mcp-session-id"] = self.session_id
        if self.protocol_version is not None:
            headers["mcp-protocol-version"] = self.protocol_version
        headers.update(_lower(extra))
        headers.update(self._headers)
        response = self._http.post(self.url, json=dict(message), headers=headers, timeout=self._timeout)
        session = response.headers.get("mcp-session-id")
        if session is not None:
            self.session_id = session
        try:
            messages = read_answer(response.headers.get("content-type"), response.text)
        except ValueError:
            raise TransportError(f"the service answered {response.status_code} with a body that is not JSON-RPC") from None
        return response.status_code, messages

    def send(self, message: Mapping[str, Any], headers: Optional[Mapping[str, str]] = None) -> List[Dict[str, Any]]:
        """Sends one JSON-RPC message and returns the JSON-RPC messages to hand the client. A tool call is signed,
        runs the consent loop and has its answer checked. A failure comes back as a JSON-RPC error for the request
        (and goes to ``on_error``). ``headers`` are this message's own (the MCP client's per-message headers)."""
        if self._closed:
            raise RuntimeError("helix_transport: closed")
        extra = _lower(headers)
        if message.get("method") == "initialize":
            # The handshake negotiates the version: a version stamped on an earlier probe does not carry over.
            self.protocol_version = None
        elif "mcp-protocol-version" in extra:
            self.protocol_version = extra["mcp-protocol-version"]
        try:
            self.start()
            if message.get("method") == "tools/call" and "id" in message:
                return [self._tool_call(message, extra)]
            status, answers = self._post(message, extra)
            answers = [answer for answer in answers if answer.get("jsonrpc") == "2.0"]
            if "id" in message and status >= 400 and not any(answer.get("id") == message["id"] for answer in answers):
                raise TransportError(f"the service answered {status}")
            return answers
        except Exception as error:  # noqa: BLE001 - every failure reaches the client as an error answer
            if self.on_error is not None:
                self.on_error(error)
            if "id" not in message:
                return []
            return [{"jsonrpc": "2.0", "id": message["id"], "error": {"code": TRANSPORT_ERROR_CODE, "message": str(error)}}]

    def _tool_call(self, message: Mapping[str, Any], extra: Mapping[str, str]) -> Dict[str, Any]:
        """One tool call: signed, with the consent loop inside, its answer checked."""
        call_id = message["id"]
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        service_did = self._service_did
        assert service_did is not None and self._signer is not None

        def send(request: Dict[str, Any]) -> Any:
            status, answers = self._post({"jsonrpc": "2.0", "id": call_id, **request}, extra)
            answer = next((candidate for candidate in answers if candidate.get("id") == call_id), None)
            if status in (401, 403):
                raise _RefusedCall(status, answer)
            if answer is None:
                raise TransportError(f"the service answered {status} without an answer to the call")
            if answer.get("error") is not None:
                raise _RefusedCall(None, answer)
            result = answer.get("result")
            # A consent challenge is checked by the loop itself; any other answer here.
            if self._require_signed and not is_needs_authorization(result):
                skew = {} if self._skew_seconds is None else {"skew_seconds": self._skew_seconds}
                verify_response_proof(result, service_did, self._resolve_did, request=request, now=self._now(), **skew)
            return result

        try:
            outcome = call_with_consent(
                params,
                signer=self._signer,
                service_did=service_did,
                send=send,
                resolve_did=self._resolve_did,
                grants=self._grants,
                app_user_id=self._user,
                on_authorization_required=self._on_authorization_required,
                wait_for_user=False,
                http=self._http,
                clock=self._clock,
            )
        except _RefusedCall as error:
            # The service's own refusal goes to the client as it came.
            if error.answer is not None and isinstance(error.answer.get("error"), dict):
                return {"jsonrpc": "2.0", "id": call_id, "error": error.answer["error"]}
            raise
        if outcome.status == "ok":
            return {"jsonrpc": "2.0", "id": call_id, "result": outcome.response}
        return {"jsonrpc": "2.0", "id": call_id, "result": authorization_required_result(outcome)}  # type: ignore[arg-type]

    # -- the MCP client's streams ----------------------------------------------------------------

    async def __aenter__(self) -> Any:
        if self._connection is not None:
            raise RuntimeError("helix_transport: already connected")
        self._connection = self._streams()
        return await self._connection.__aenter__()

    async def __aexit__(self, *exc: Any) -> Optional[bool]:
        connection, self._connection = self._connection, None
        return await connection.__aexit__(*exc)  # type: ignore[no-any-return]

    @asynccontextmanager
    async def _streams(self) -> AsyncIterator[Tuple[Any, Any]]:
        """The read and write streams the MCP client talks through: each message the client writes is sent on a
        worker thread, and its answers are read back as the client's own message type."""
        try:
            import anyio
            from mcp.shared.message import ClientMessageMetadata, SessionMessage
            from mcp.types import jsonrpc_message_adapter
        except ImportError as error:  # pragma: no cover - installed with the mcp-middleware extra
            raise ImportError("helix_transport needs the MCP Python SDK: pip install 'helixid-sdk-py[mcp-middleware]'") from error

        await anyio.to_thread.run_sync(self.start)
        read_writer, read_stream = anyio.create_memory_object_stream(0)
        write_stream, write_reader = anyio.create_memory_object_stream(0)

        async def handle(session_message: Any) -> None:
            metadata = session_message.metadata if isinstance(session_message.metadata, ClientMessageMetadata) else None
            message = session_message.message.model_dump(by_alias=True, mode="json", exclude_unset=True)
            answers = await anyio.to_thread.run_sync(lambda: self.send(message, metadata.headers if metadata is not None else None), abandon_on_cancel=True)
            for answer in answers:
                try:
                    parsed = jsonrpc_message_adapter.validate_python(answer)
                except ValueError as error:
                    # Not a message the client can read: the request it answers fails, and nothing else is handed on.
                    if self.on_error is not None:
                        self.on_error(error)
                    if "id" not in message:
                        continue
                    failure = {"code": TRANSPORT_ERROR_CODE, "message": "the service answered with a message that is not JSON-RPC"}
                    parsed = jsonrpc_message_adapter.validate_python({"jsonrpc": "2.0", "id": message["id"], "error": failure})
                await read_writer.send(SessionMessage(parsed))

        async def pump() -> None:
            async with write_reader, anyio.create_task_group() as handlers:
                async for session_message in write_reader:
                    handlers.start_soon(handle, session_message)

        async with read_writer, read_stream, write_stream, anyio.create_task_group() as tasks:
            tasks.start_soon(pump)
            try:
                yield read_stream, write_stream
            finally:
                self.close()
                tasks.cancel_scope.cancel()


def helix_transport(url: str, **options: Any) -> HelixTransport:
    """The transport for ``mcp.Client(...)`` (or ``ClientSession``): every tool call to ``url`` signed, as
    :class:`HelixTransport` describes. ``options`` are :class:`HelixTransport`'s."""
    return HelixTransport(url, **options)


__all__ = [
    "TRANSPORT_ERROR_CODE", "HelixTransport", "TransportError", "authorization_required_result", "helix_transport", "read_answer",
]
