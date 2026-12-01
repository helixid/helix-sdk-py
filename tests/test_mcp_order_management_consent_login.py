# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""The sample's consent page (parity with the JS sample's consent-login tests): its own login, then Helix's page with
the pass the service signed."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, List, Optional, Tuple

import pytest

pytest.importorskip("mcp")
pytest.importorskip("starlette")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from starlette.testclient import TestClient  # noqa: E402

from helix_mcp_middleware import MCPMiddlewareOptions  # noqa: E402
from mcp_order_management.app import create_order_app  # noqa: E402
from mcp_order_management.consent_login import CONSENT_SESSION_COOKIE, ConsentLogin  # noqa: E402


def login_app(start: Any) -> TestClient:
    login = ConsentLogin({"ada": "pw-a"}, start, "Orders <&>")
    app = create_order_app("http://testserver/mcp", MCPMiddlewareOptions(validate_oauth_token=lambda token: {"sub": "x", "scopes": []}), consent_login=login)
    return TestClient(app, follow_redirects=False)


def test_shows_the_login_when_signed_out_then_sends_the_logged_in_user_to_helix() -> None:
    started: List[Tuple[str, str]] = []

    def start(start_id: str, username: str) -> str:
        started.append((start_id, username))
        return f"https://helix.example/consent/r?pass={start_id}"

    with login_app(start) as http:
        form = http.get("/consent?start=s1")
        assert form.status_code == 200
        assert 'data-testid="sp-login-form"' in form.text
        assert 'name="start" value="s1"' in form.text
        assert "Orders &lt;&amp;&gt;" in form.text
        assert started == []

        wrong = http.post("/consent/login", data={"start": "s1", "username": "ada", "password": "nope"})
        assert wrong.status_code == 401
        assert 'data-testid="sp-login-error"' in wrong.text
        assert http.post("/consent/login", data={"start": "s1", "username": "mallory", "password": "pw-a"}).status_code == 401

        signed_in = http.post("/consent/login", data={"start": "s1", "username": "ada", "password": "pw-a"})
        assert signed_in.status_code == 303
        assert signed_in.headers["location"] == "https://helix.example/consent/r?pass=s1"
        cookie = signed_in.headers["set-cookie"]
        assert cookie.startswith(f"{CONSENT_SESSION_COOKIE}=") and cookie.endswith("; Path=/; HttpOnly; SameSite=Lax")
        assert started == [("s1", "ada")]

        # Signed in already (the client keeps the cookie): the next consent link goes straight to Helix.
        again = http.get("/consent?start=s2")
        assert again.status_code == 303
        assert started[-1] == ("s2", "ada")
        http.cookies.set(CONSENT_SESSION_COOKIE, "forged")
        assert http.get("/consent?start=s3").status_code == 200


def test_says_the_link_expired_when_the_start_is_spent_and_answers_nothing_else() -> None:
    def start(start_id: str, username: str) -> Optional[str]:
        if start_id == "reused":
            return None
        raise ValueError("This consent link is no longer valid: go back to the agent and try again")

    with login_app(start) as http:
        spent = http.post("/consent/login", data={"start": "used", "username": "ada", "password": "pw-a"})
        assert spent.status_code == 410
        assert "no longer valid" in spent.text
        # The user's live grant already answered the request: no redirect, just "go back to the agent".
        reused = http.post("/consent/login", data={"start": "reused", "username": "ada", "password": "pw-a"})
        assert reused.status_code == 200
        assert 'data-testid="sp-consent-reused"' in reused.text
        assert http.get("/consent/login").status_code == 404
        assert http.post("/consent/login", data={}).status_code == 401
        assert http.get("/other").status_code == 404
