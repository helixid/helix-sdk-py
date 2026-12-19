# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""This service's consent page, where consent starts (parity with the JS sample's consent-login.ts): the
challenge's link lands on ``GET /consent?start=<id>``. Signed out, the user sees this service's login (demo users
from KYAOS_CONSENT_USERS); signed in, the service creates the consent request at Helix for that user and redirects
there with a pass it signed (or, when the user's live grant already answered the request, says it is already allowed). Helix runs no login of its own and opens its page only with that pass. A real service
uses its own sign-in here instead of the demo users.

The same page serves HelixID OAuth sign-in (``/oauth/login?helix_authorization=<id>``): there ``start`` signs the
login assertion for the authorization and answers Helix's URL to send the browser back to."""

from __future__ import annotations

import html
import secrets
from typing import Any, Awaitable, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs

#: The service's own sign-in cookie: which of its users is logged in on this browser.
CONSENT_SESSION_COOKIE = "order_session"


def _cookie(scope: Mapping[str, Any], name: str) -> Optional[str]:
    for key, value in scope.get("headers") or []:
        if key.lower() != b"cookie":
            continue
        for part in value.decode("latin-1").split(";"):
            at = part.find("=")
            if at != -1 and part[:at].strip() == name:
                return part[at + 1 :].strip()
    return None


async def _form(receive: Callable[[], Awaitable[Dict[str, Any]]]) -> Dict[str, str]:
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body") or len(body) > 8192:
            break
    return {key: values[0] for key, values in parse_qs(body.decode("utf-8", "replace")).items()}


class ConsentLogin:
    """Answers the page (GET ``path``, default ``/consent``) and its form (POST ``post_path``, default
    ``<path>/login``); ``handle`` is False for any other request. ``start``: after the login, the Helix URL to send
    the user to for the id in the ``param`` query parameter (default ``start``), or None when the user's live grant
    already answered the request; raises for a spent or unknown id. ``cookie`` is the sign-in cookie (default
    CONSENT_SESSION_COOKIE) and ``intro`` the line above the form."""

    def __init__(
        self,
        users: Mapping[str, str],
        start: Callable[[str, str], Optional[str]],
        service_name: Optional[str] = None,
        *,
        path: str = "/consent",
        post_path: Optional[str] = None,
        param: str = "start",
        cookie: str = CONSENT_SESSION_COOKIE,
        intro: str = "Sign in to review what the agent asks to do.",
    ) -> None:
        self._users = dict(users)
        self._start = start
        self._name = service_name or "Order Management"
        self._sessions: Dict[str, str] = {}
        self._path = path
        self._post_path = post_path or f"{path}/login"
        self._param = param
        self._cookie = cookie
        self._intro = intro

    @property
    def paths(self) -> Tuple[str, ...]:
        """The paths it answers."""
        return tuple(dict.fromkeys((self._path, self._post_path)))

    async def _send(self, send: Any, status: int, headers: List[Tuple[bytes, bytes]], body: bytes = b"") -> None:
        await send({"type": "http.response.start", "status": status, "headers": [(b"cache-control", b"no-store"), *headers]})
        await send({"type": "http.response.body", "body": body})

    async def _page(self, send: Any, status: int, title: str, body: str, headers: Optional[List[Tuple[bytes, bytes]]] = None) -> None:
        content = (
            f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title></head>'
            f"<body><h1>{html.escape(self._name)}</h1>{body}</body></html>"
        ).encode()
        await self._send(send, status, [(b"content-type", b"text/html; charset=utf-8"), *(headers or [])], content)

    async def _login_form(self, send: Any, start_id: str, status: int = 200, error: Optional[str] = None) -> None:
        notice = "" if error is None else f'<p data-testid="sp-login-error">{html.escape(error)}</p>'
        await self._page(
            send,
            status,
            f"Sign in to {self._name}",
            f"<p>{html.escape(self._intro)}</p>{notice}"
            f'<form method="post" action="{html.escape(self._post_path)}" data-testid="sp-login-form"><input type="hidden" name="start" value="{html.escape(start_id)}">'
            '<label>Username <input name="username" autocomplete="username" required></label>'
            '<label>Password <input name="password" type="password" autocomplete="current-password" required></label>'
            '<button type="submit" data-testid="sp-login-submit">Sign in</button></form>',
        )

    async def _to_helix(self, send: Any, start_id: str, username: str, headers: Optional[List[Tuple[bytes, bytes]]] = None) -> None:
        try:
            url = self._start(start_id, username)
        except Exception as error:  # noqa: BLE001 - a spent or unknown start, or Helix refused the request
            await self._page(send, 410, "Consent link expired", f'<p data-testid="sp-consent-expired">{html.escape(str(error))}</p>', headers)
            return
        if url is None:
            # The user already allowed this agent: nothing to ask, the agent picks the grant up by itself.
            await self._page(send, 200, "Already allowed", '<p data-testid="sp-consent-reused">You already allowed this. You can go back to the agent.</p>', headers)
            return
        await self._send(send, 303, [(b"location", url.encode()), (b"referrer-policy", b"no-referrer"), *(headers or [])])

    async def handle(self, scope: Mapping[str, Any], receive: Any, send: Any) -> bool:
        path, method = scope.get("path"), scope.get("method")
        if path == self._path and method == "GET":
            query = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
            start_id = (query.get(self._param) or [""])[0]
            token = _cookie(scope, self._cookie)
            username = self._sessions.get(token) if token is not None else None
            if username is None:
                await self._login_form(send, start_id)
            else:
                await self._to_helix(send, start_id, username)
            return True
        if path == self._post_path and method == "POST":
            form = await _form(receive)
            start_id, username = form.get("start", ""), form.get("username", "")
            if username not in self._users or self._users[username] != form.get("password"):
                await self._login_form(send, start_id, 401, "Wrong username or password")
                return True
            token = secrets.token_urlsafe(24)
            self._sessions[token] = username
            cookie = f"{self._cookie}={token}; Path=/; HttpOnly; SameSite=Lax".encode()
            await self._to_helix(send, start_id, username, [(b"set-cookie", cookie)])
            return True
        return False


__all__ = ["CONSENT_SESSION_COOKIE", "ConsentLogin"]
