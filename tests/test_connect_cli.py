# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0
"""``helix connect`` and ``helix connections list|disconnect`` (parity with helix-sdk-js's CLI): the link or
"already connected", the wait, one read-only GitHub call with the token, the refusal with its fix link, and never
the token itself. Against the stand-in Helix of test_connections."""

from __future__ import annotations

import argparse
import io
import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from helix_sdk import custody
from helix_sdk.connect_cli import _github_get, connector_id, connector_name, describe_refusal, parse_timeout_seconds, run_connect, run_connection_command, signer_from_env
from helix_sdk.connections import ConnectionsClient
from helix_sdk.custody import HelixCustodialSigner
from helix_sdk.crypto.jws import EnvSigner
from helix_sdk.errors import ConnectionFlowError

from test_connections import HELIX, NOW, SIGNER, FakeHelix, Reply, connection, form_of, signed

TOKEN = "ghs_secret_never_printed"
SCOPE = "repo:read:acme/api"


class GitHub:
    def __init__(self, status: int = 200, body: Any = None) -> None:
        self.status = status
        self.body = body if body is not None else {"full_name": "acme/api"}
        self.seen: List[Tuple[str, Mapping[str, str]]] = []

    def __call__(self, url: str, headers: Mapping[str, str]) -> Tuple[int, Any]:
        self.seen.append((url, headers))
        return self.status, self.body


def run(argv: List[str], replies: List[Reply], github: Optional[GitHub] = None) -> Tuple[int, str, str, FakeHelix]:
    helix = FakeHelix(replies)
    client = ConnectionsClient(HELIX, SIGNER, http=helix, clock=lambda: NOW, sleep=lambda seconds: None)
    out, err = io.StringIO(), io.StringIO()
    code = run_connection_command(custody._parser().parse_args(argv), out, err, client=client, github_get=github or GitHub())
    return code, out.getvalue(), err.getvalue(), helix


def token_reply(scope: str = SCOPE) -> Reply:
    return Reply(200, {"access_token": TOKEN, "scope": scope, "expires_in": 3600})


def already(**overrides: Any) -> Reply:
    return Reply(200, {"outcome": "already_connected", "connection": connection(**overrides)})


def test_connect_prints_the_link_waits_gets_a_token_and_makes_one_read_only_github_call() -> None:
    github = GitHub()
    started = {"outcome": "link_created", "connection": connection(status="pending", account=None), "authorizationUrl": "https://helix/consent?t=x", "expiresAt": "2026-12-14T10:10:00Z"}
    code, out, err, helix = run(
        ["connect", "github", "--repo", "acme/api", "--access", "read", "--app-user-id", "u_42"],
        [Reply(201, started), Reply(200, connection(status="pending")), Reply(200, connection()), token_reply()],
        github,
    )
    assert (code, err) == (0, "")
    assert out == (
        "Ask the user to open this link to let this agent read acme/api (it expires at 2026-12-14T10:10:00Z):\n"
        "  https://helix/consent?t=x\n"
        "Waiting for the user to approve on Helix and sign in at GitHub...\n"
        "Connected: octocat.\n"
        f"✓ The connection works: GitHub answered for acme/api with a read-only token Helix minted for octocat ({SCOPE}).\n"
    )
    assert TOKEN not in out + err
    # github means github-app; the repository and access make the scope; the token asked is narrowed to it.
    claims = signed(json.loads(helix.calls[0]["data"])["request"])["claims"]
    assert (claims["connector"], claims["scopes"], claims["appUserId"]) == ("github-app", [SCOPE], "u_42")
    assert form_of(helix.calls[3])["scope"] == SCOPE
    [(url, headers)] = github.seen
    assert url == "https://api.github.com/repos/acme/api"
    assert headers["authorization"] == f"Bearer {TOKEN}" and headers["user-agent"] == "helix-cli"


def test_connect_already_connected_needs_no_link_or_wait_and_a_reused_link_says_so() -> None:
    code, out, _, helix = run(
        ["connect", "github", "--repo", "acme/api", "--access", "write", "--app-user-id", "u_42", "--label", "work", "--return-url", "https://app.example/back"],
        [already(), token_reply("repo:write:acme/api")],
    )
    assert code == 0
    assert out == (
        "Already connected: u_42 already lets this agent read and write acme/api. No link needed.\n"
        "✓ The connection works: GitHub answered for acme/api with a read-only token Helix minted for octocat (repo:read:acme/api).\n"
    )
    claims = signed(json.loads(helix.calls[0]["data"])["request"])["claims"]
    assert (claims["scopes"], claims["label"], claims["returnUrl"]) == (["repo:write:acme/api"], "work", "https://app.example/back")
    # Write is asked of Helix, but the one GET is made with a read-only token.
    assert form_of(helix.calls[1])["scope"] == "repo:read:acme/api"
    # Already connected: no status poll, straight to the token.
    assert [call["url"] for call in helix.calls] == [f"{HELIX}/v1/connections", f"{HELIX}/v1/token"]

    reused = {"outcome": "link_reused", "connection": connection(status="pending", account=None), "authorizationUrl": "https://same", "expiresAt": "soon"}
    code, out, _, _ = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"], [Reply(200, reused), Reply(200, connection(account=None)), token_reply()], GitHub(200, {}))
    assert code == 0
    assert out.startswith("The link from before is still waiting to let this agent read acme/api (it expires at soon):\n  https://same\n")
    assert "Connected: the GitHub account.\n" in out
    assert "GitHub answered for acme/api with a read-only token Helix minted for the GitHub account" in out


def test_connect_reports_githubs_refusal() -> None:
    code, out, err, _ = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"], [already(), token_reply()], GitHub(404, {"message": "Not Found"}))
    assert (code, err) == (1, "GitHub refused the token for acme/api: HTTP 404 Not Found\n")
    assert TOKEN not in out + err
    code, _, err, _ = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"], [already(), token_reply()], GitHub(500, "oops"))
    assert (code, err) == (1, "GitHub refused the token for acme/api: HTTP 500\n")


def test_connect_prints_helixs_refusal_with_its_fix_link_and_exits_1() -> None:
    refusal = {"error": {"code": "capability_missing", "message": "The agent has no github:repo:write", "fixUrl": "https://app.helixid.dev/agents/x/connectors?connector=github-app"}}
    code, out, err, _ = run(["connect", "github", "--repo", "acme/api", "--access", "write", "--app-user-id", "u"], [Reply(403, refusal)])
    assert (code, out) == (1, "")
    assert err == "Helix refused: The agent has no github:repo:write (capability_missing)\nFix it here: https://app.helixid.dev/agents/x/connectors?connector=github-app\n"
    code, _, err, _ = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"], [Reply(201, {"outcome": "link_created", "connection": connection(status="pending"), "authorizationUrl": "u", "expiresAt": "e"}), Reply(200, connection(status="denied"))])
    assert (code, err) == (1, "Helix refused: The connection is denied (denied)\n")
    code, _, err, _ = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"], [Reply(throws=OSError("down"))])
    assert (code, err) == (1, "Helix refused: Helix could not be reached: down (connection_unreachable)\n")


def test_connect_checks_github_only_with_read_or_write_on_one_repository() -> None:
    code, _, err, helix = run(["connect", "slack", "--repo", "acme/api", "--app-user-id", "u"], [])
    assert (code, err) == (1, 'helix connect checks GitHub only: use "helix connect github", not "slack"\n')
    code, _, err, _ = run(["connect", "GitHub", "--repo", "acme/api", "--access", "admin", "--app-user-id", "u"], [])
    assert (code, err) == (1, '--access is read or write, not "admin"\n')
    code, _, err, _ = run(["connect", "github-app", "--repo", "not-a-repo", "--app-user-id", "u"], [])
    assert (code, err) == (1, "Helix refused: Not an owner/repo name: not-a-repo (invalid_scope)\n")
    assert helix.calls == []


def test_connect_refuses_a_timeout_that_is_not_a_whole_number_of_seconds_above_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert parse_timeout_seconds("30") == 30
    assert parse_timeout_seconds(" 600 ") == 600
    for bad in ("abc", "", "0", "-5", "1.5", "1e3", "30s", "99999999999999999999", "\u0663"):
        with pytest.raises(argparse.ArgumentTypeError, match=f'--timeout is a whole number of seconds above 0, not "{bad}"'):
            parse_timeout_seconds(bad)
    # On the command line: argparse refuses it, and nothing runs.
    for bad in ("abc", "0", "-5"):
        with pytest.raises(SystemExit) as stopped:
            custody._parser().parse_args(["connect", "github", "--repo", "acme/api", "--app-user-id", "u", f"--timeout={bad}"])
        assert stopped.value.code == 2
        assert f'--timeout is a whole number of seconds above 0, not "{bad}"' in capsys.readouterr().err
    assert custody._parser().parse_args(["connect", "github", "--repo", "acme/api", "--app-user-id", "u"]).timeout == 600
    # run_connect checks it too, before asking Helix anything.
    helix = FakeHelix([])
    client = ConnectionsClient(HELIX, SIGNER, http=helix, clock=lambda: NOW)
    for bad in (0, -1, 1.5, "abc", True, None):
        args = argparse.Namespace(connector="github", repo="acme/api", access="read", app_user_id="u", label=None, return_url=None, timeout=bad)
        with pytest.raises(ValueError, match="--timeout is a whole number of seconds above 0"):
            run_connect(args, client, GitHub(), lambda line: None)
    assert helix.calls == []


def test_connections_list_prints_a_line_per_connection() -> None:
    found = [connection(), connection(id="conn_2", connector="slack", label="work", account={"id": "U1", "login": None}, scopes=[], status="pending"), connection(id="conn_3", account={"id": None, "login": None}, scopes=None)]
    code, out, _, helix = run(["connections", "list", "--app-user-id", "u_42", "--connector", "github"], [Reply(200, {"connections": found})])
    assert code == 0
    assert out == (
        "conn_1  GitHub  default  octocat  active  repo:read:o/r\n"
        "conn_2  slack  work  U1  pending  \n"
        "conn_3  GitHub  default  (not signed in yet)  active  \n"
    )
    claims = signed(helix.calls[0]["headers"]["x-helix-request"])["claims"]
    assert (claims["appUserId"], claims["connector"]) == ("u_42", "github-app")
    code, out, _, helix = run(["connections", "list", "--app-user-id", "u_42"], [Reply(200, {"connections": []})])
    assert out == "No connections for u_42.\n"
    assert "connector" not in signed(helix.calls[0]["headers"]["x-helix-request"])["claims"]


def test_connections_disconnect_by_connector_or_by_id() -> None:
    revoked = {"connection": connection(status="revoked"), "connections": [connection(status="revoked"), connection(id="conn_2", status="revoked", account=None)], "upstreamRevoked": True}
    code, out, _, helix = run(["connections", "disconnect", "--app-user-id", "u_42", "--connector", "github", "--label", "work"], [Reply(200, revoked)])
    assert code == 0 and out == "Disconnected conn_1 (GitHub, octocat).\nDisconnected conn_2 (GitHub, no account).\nThe upstream tokens were revoked too.\n"
    claims = signed(helix.calls[0]["headers"]["x-helix-request"])["claims"]
    assert (claims["connector"], claims["appUserId"], claims["label"]) == ("github-app", "u_42", "work")
    code, out, _, helix = run(["connections", "disconnect", "--connection", "conn_1"], [Reply(200, {"connection": connection(status="revoked"), "upstreamRevoked": False})])
    assert code == 0 and out == "Disconnected conn_1 (GitHub, octocat).\nThe upstream did not confirm it revoked its tokens.\n"
    assert helix.calls[0]["url"] == f"{HELIX}/v1/connections/conn_1"
    for argv in (["connections", "disconnect"], ["connections", "disconnect", "--app-user-id", "u"], ["connections", "disconnect", "--connector", "github"]):
        code, _, err, _ = run(argv, [])
        assert (code, err) == (1, "Name what to disconnect: --connection <id>, or --app-user-id with --connector\n")


def test_the_helix_command_runs_them_with_the_agent_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HELIX_AGENT_DID", raising=False)
    err = io.StringIO()
    assert custody.main(["connections", "list", "--app-user-id", "u"], out=io.StringIO(), err=err) == 1
    assert err.getvalue() == "Set HELIX_AGENT_DID to the agent's DID (from the console)\n"


def test_the_signer_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    did = SIGNER.did
    assert isinstance(signer_from_env({"HELIX_AGENT_DID": did, "HELIX_API_KEY": "k"}), HelixCustodialSigner)
    with pytest.raises(ValueError, match="Set HELIX_AGENT_DID to the agent's DID"):
        signer_from_env({"HELIX_AGENT_DID": " "})
    with pytest.raises(ValueError, match="Set HELIX_API_KEY to the agent's API key .from the console., or HELIX_SIGNING_KEY"):
        signer_from_env({"HELIX_AGENT_DID": did})
    seen: Dict[str, Any] = {}

    def from_env(**kwargs: Any) -> EnvSigner:
        seen.update(kwargs)
        return SIGNER

    monkeypatch.setattr(EnvSigner, "from_env", staticmethod(from_env))
    assert signer_from_env({"HELIX_AGENT_DID": did, "HELIX_SIGNING_KEY": "abc"}) is SIGNER
    assert seen["env"]["HELIX_SIGNING_KEY"] == "abc" and callable(seen["resolve_did"])


def test_the_default_client_is_built_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import helix_sdk.connect_cli as cli

    built: Dict[str, Any] = {}

    def fake_signer(env: Any) -> EnvSigner:
        built["env"] = env
        return SIGNER

    monkeypatch.setattr(cli, "signer_from_env", fake_signer)
    helix = FakeHelix([Reply(200, {"connections": []})])
    monkeypatch.setattr(cli, "ConnectionsClient", lambda url, signer: ConnectionsClient(url, signer, http=helix))
    args = custody._parser().parse_args(["connections", "list", "--app-user-id", "u", "--api-url", "https://h.example"])
    assert run_connection_command(args, io.StringIO(), io.StringIO(), env={"A": "1"}) == 0
    assert built["env"] == {"A": "1"} and helix.calls[0]["url"] == "https://h.example/v1/connections"


def test_names_refusals_and_the_default_github_call(monkeypatch: pytest.MonkeyPatch) -> None:
    assert (connector_id(" GitHub "), connector_id("github-app"), connector_id("slack")) == ("github-app", "github-app", "slack")
    assert (connector_name("github-app"), connector_name("slack")) == ("GitHub", "slack")
    assert describe_refusal(ConnectionFlowError("connection_timeout", "late")) == "Helix refused: late (connection_timeout)"
    assert describe_refusal(RuntimeError("other")) == "other"
    import requests

    seen: Dict[str, Any] = {}

    class Answer:
        def __init__(self, status: int, body: Any) -> None:
            self.status_code = status
            self._body = body

        def json(self) -> Any:
            if self._body is None:
                raise ValueError("not json")
            return self._body

    answers = [Answer(200, {"full_name": "acme/api"}), Answer(502, None)]

    def fake_get(url: str, headers: Dict[str, str], timeout: float) -> Answer:
        seen.update(url=url, headers=headers)
        return answers.pop(0)

    monkeypatch.setattr(requests, "get", fake_get)
    assert _github_get("https://api.github.com/repos/acme/api", {"authorization": f"Bearer {TOKEN}"}) == (200, {"full_name": "acme/api"})
    assert seen["headers"]["authorization"] == f"Bearer {TOKEN}"
    assert _github_get("https://api.github.com/repos/acme/api", {}) == (502, None)


def test_connect_with_extras_asks_for_them_in_the_same_repository_and_says_when_the_link_replaces_the_old_connection() -> None:
    started = {
        "outcome": "link_created",
        "connection": connection(id="conn_2", status="pending", account=None),
        "authorizationUrl": "https://helix/consent?t=y",
        "expiresAt": "2026-12-17T10:10:00Z",
        "missingScopes": ["pulls:write:acme/api", "checks:read:acme/api"],
        "replaces": "conn_1",
    }
    code, out, err, helix = run(
        ["connect", "github", "--repo", "acme/api", "--access", "write", "--with", "pulls, checks,pulls", "--app-user-id", "u_42"],
        [Reply(201, started), Reply(200, connection(id="conn_2")), token_reply()],
    )
    assert (code, err) == (0, "")
    assert out.startswith(
        "Your current connection does not cover: open and update pull requests in acme/api; see CI results (checks and commit "
        "statuses) in acme/api; approve the new link (it replaces the old connection)\n"
        "Ask the user to open this link to let this agent read and write acme/api and open pull requests, see CI results there "
        "(it expires at 2026-12-17T10:10:00Z):\n"
        "  https://helix/consent?t=y\n"
    )
    assert TOKEN not in out + err
    claims = signed(json.loads(helix.calls[0]["data"])["request"])["claims"]
    assert claims["scopes"] == ["repo:write:acme/api", "pulls:write:acme/api", "checks:read:acme/api"]
    # The check after connecting is still one GET with a read-only token.
    assert form_of(helix.calls[2])["scope"] == SCOPE

    code, out, _, helix = run(["connect", "github", "--repo", "acme/api", "--access", "write", "--with", "ISSUES,workflows", "--app-user-id", "u"], [already(), token_reply()])
    assert code == 0 and out.startswith("Already connected: u already lets this agent read and write acme/api and work on issues, change workflow files there.")
    assert signed(json.loads(helix.calls[0]["data"])["request"])["claims"]["scopes"] == ["repo:write:acme/api", "issues:write:acme/api", "workflows:write:acme/api"]
    _, _, _, helix = run(["connect", "github", "--repo", "acme/api", "--with", "issues:read", "--app-user-id", "u"], [already(), token_reply()])
    assert signed(json.loads(helix.calls[0]["data"])["request"])["claims"]["scopes"] == ["repo:read:acme/api", "issues:read:acme/api"]


def test_connect_refuses_a_with_list_it_does_not_take_before_anything_is_sent() -> None:
    refused = [
        (["--with", "workflows"], "--with workflows needs --access write: workflow files are pushed as code"),
        (["--access", "read", "--with", "checks,workflows"], "--with workflows needs --access write: workflow files are pushed as code"),
        (["--with", "issues,issues:read"], "--with takes issues (read and write) or issues:read, not both"),
        (["--with", "pulls,admin"], '--with takes pulls, issues, issues:read, checks, workflows (comma-separated), not "admin"'),
        (["--with", " , "], '--with takes pulls, issues, issues:read, checks, workflows (comma-separated), not " , "'),
    ]
    for extra, message in refused:
        code, out, err, helix = run(["connect", "github", "--repo", "acme/api", "--app-user-id", "u", *extra], [])
        assert (code, out, err) == (1, "", message + "\n")
        assert helix.calls == []
