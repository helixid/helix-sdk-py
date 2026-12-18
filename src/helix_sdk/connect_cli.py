# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
``helix connect`` and ``helix connections list|disconnect``: a no-code check
of a connection, as the agent, the same commands as helix-sdk-js's CLI.

    helix connect github --repo acme/api --access read --app-user-id u_42
    helix connect github --repo acme/api --access write --with pulls,checks --app-user-id u_42
    helix connections list --app-user-id u_42
    helix connections disconnect --app-user-id u_42 --connector github

The agent comes from the environment: ``HELIX_AGENT_DID`` with
``HELIX_API_KEY`` (Helix holds the key), or with ``HELIX_SIGNING_KEY`` (a key
you hold). Helix is ``--api-url``, else ``HELIX_API_URL``, else
``https://api.helixid.dev``.

``connect`` asks for the code access (``--access``) and the extras ``--with``
names (``pulls``, ``issues``, ``issues:read``, ``checks``, ``workflows``),
prints the consent link (or "already connected"), waits for the user, gets a
read-only token (also for ``--access write``) and makes one GitHub call with
it (the repository's metadata), then prints success, or the exact refusal
with its fix link. The token is used once and never printed.
"""

from __future__ import annotations

import argparse
import os
from typing import Any, Callable, Dict, List, Mapping, Optional, TextIO, Tuple

from .connections import ConnectionsClient, ConnectOutcomes, GitHubScopeKind, GitHubScopeLevel, _scopes_in_words, github_scope, repo_scope
from .crypto.jws import EnvSigner, Signer
from .errors import ConnectionFlowError

#: Helix's hosted API, used when neither ``--api-url`` nor ``HELIX_API_URL`` says otherwise.
DEFAULT_CONNECT_API_URL = "https://api.helixid.dev"

#: The names the CLI takes for a connector, and the connector they mean. GitHub is Helix's GitHub App.
CONNECTORS: Mapping[str, str] = {"github": "github-app", "github-app": "github-app"}
DISPLAY_NAMES: Mapping[str, str] = {"github-app": "GitHub"}

#: What ``--with`` takes, the scope kind and level each asks for, and how the CLI says it.
WITH_EXTRAS: Mapping[str, Tuple[GitHubScopeKind, GitHubScopeLevel, str]] = {
    "pulls": ("pulls", "write", "open pull requests"),
    "issues": ("issues", "write", "work on issues"),
    "issues:read": ("issues", "read", "read issues"),
    "checks": ("checks", "read", "see CI results"),
    "workflows": ("workflows", "write", "change workflow files"),
}


def parse_with(value: Optional[str], access: str) -> List[Tuple[GitHubScopeKind, GitHubScopeLevel, str]]:
    """``--with pulls,checks``: the extras, de-duplicated in the order given. Refused before anything is sent: a name
    it does not take, ``issues`` with ``issues:read``, and ``workflows`` without ``--access write``."""
    if value is None:
        return []
    names = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [name for name in names if name not in WITH_EXTRAS]
    if not names or unknown:
        raise ValueError(f'--with takes {", ".join(WITH_EXTRAS)} (comma-separated), not "{unknown[0] if unknown else value}"')
    if "issues" in names and "issues:read" in names:
        raise ValueError("--with takes issues (read and write) or issues:read, not both")
    if "workflows" in names and access != "write":
        raise ValueError("--with workflows needs --access write: workflow files are pushed as code")
    extras: List[Tuple[GitHubScopeKind, GitHubScopeLevel, str]] = []
    for name in names:
        if WITH_EXTRAS[name] not in extras:
            extras.append(WITH_EXTRAS[name])
    return extras


#: ``(url, headers) -> (status, body)``: one GET to GitHub. Default ``requests``.
GitHubGet = Callable[[str, Mapping[str, str]], Tuple[int, Any]]


def connector_id(name: str) -> str:
    """The connector Helix runs for what a person typed (``github`` is ``github-app``)."""
    return CONNECTORS.get(name.strip().lower(), name.strip())


def connector_name(connector: str) -> str:
    """How the CLI names a connector to a person (``github-app`` is GitHub)."""
    return DISPLAY_NAMES.get(connector, connector)


def signer_from_env(env: Mapping[str, str]) -> Signer:
    """The agent's Signer from the environment: its own key when ``HELIX_SIGNING_KEY`` is set, else Helix holds it
    (``HELIX_API_KEY``)."""
    if not (env.get("HELIX_AGENT_DID") or "").strip():
        raise ValueError("Set HELIX_AGENT_DID to the agent's DID (from the console)")
    if (env.get("HELIX_SIGNING_KEY") or "").strip():
        from .verifier.resolve import create_did_resolver

        return EnvSigner.from_env(env=env, resolve_did=create_did_resolver())
    if not (env.get("HELIX_API_KEY") or "").strip():
        raise ValueError("Set HELIX_API_KEY to the agent's API key (from the console), or HELIX_SIGNING_KEY when the agent holds its own key")
    from .custody import HelixCustodialSigner

    return HelixCustodialSigner(env=env)


def _github_get(url: str, headers: Mapping[str, str]) -> Tuple[int, Any]:
    import requests

    response = requests.get(url, headers=dict(headers), timeout=30)
    try:
        body = response.json()
    except ValueError:
        body = None
    return response.status_code, body


def parse_timeout_seconds(value: str) -> int:
    """``--timeout``: a whole number of seconds above 0; anything else (``abc``, ``-5``, ``1.5``) is refused."""
    text = value.strip() if isinstance(value, str) else ""
    seconds = int(text) if text.isascii() and text.isdigit() else 0
    if seconds < 1 or seconds > 9_007_199_254_740_991:
        raise argparse.ArgumentTypeError(f'--timeout is a whole number of seconds above 0, not "{value}"')
    return seconds


def describe_refusal(error: BaseException) -> str:
    """A refusal as the user reads it: Helix's message and code, and the console page that fixes it."""
    if isinstance(error, ConnectionFlowError):
        lines = [f"Helix refused: {error.message} ({error.helix_code or error.reason})"]
        if error.fix_url:
            lines.append(f"Fix it here: {error.fix_url}")
        return "\n".join(lines)
    return str(error)


def _account(connection: Mapping[str, Any], fallback: str) -> str:
    account = connection.get("account")
    if isinstance(account, Mapping):
        for member in ("login", "id"):
            if account.get(member) is not None:
                return str(account[member])
    return fallback


def add_connection_commands(sub: Any) -> None:
    """Adds ``connect`` and ``connections list|disconnect`` to the ``helix`` parser's subcommands."""
    api_url = os.environ.get("HELIX_API_URL") or DEFAULT_CONNECT_API_URL

    connect = sub.add_parser(
        "connect",
        help='check a GitHub connection end to end: print the consent link (or "already connected"), wait for the user, '
        "then make one GitHub call with a read-only token (never printed)",
    )
    connect.add_argument("connector", help="github (Helix's GitHub App)")
    connect.add_argument("--repo", required=True, metavar="OWNER/REPO", help="the repository to ask for")
    connect.add_argument("--access", default="read", help="read, or write (read and write)")
    connect.add_argument(
        "--with",
        dest="with_extras",
        metavar="LIST",
        help="more permissions in the repository, comma-separated: pulls, issues (read and write), issues:read, checks, "
        "workflows (needs --access write)",
    )
    connect.add_argument("--app-user-id", required=True, help="your app's own id for the person (Helix creates no account for them)")
    connect.add_argument("--label", help="which of the person's GitHub accounts, when they link several")
    connect.add_argument("--return-url", help="where Helix sends the person afterwards: one of the agent's allowed return URLs")
    connect.add_argument("--api-url", default=api_url, help="Helix API base URL")
    connect.add_argument("--timeout", type=parse_timeout_seconds, default=600, help="how long to wait for the person, in whole seconds (default 600)")

    connections = sub.add_parser("connections", help="a person's connections held by this agent")
    connections_sub = connections.add_subparsers(dest="connections_command", required=True)
    listing = connections_sub.add_parser("list", help="list the person's connections (active, or still being linked)")
    listing.add_argument("--app-user-id", required=True, help="your app's own id for the person")
    listing.add_argument("--connector", help="only this connector, e.g. github")
    listing.add_argument("--api-url", default=api_url, help="Helix API base URL")
    disconnect = connections_sub.add_parser("disconnect", help="disconnect: Helix revokes the person's grants and the upstream tokens")
    disconnect.add_argument("--app-user-id", help="your app's own id for the person")
    disconnect.add_argument("--connector", help="the connector, e.g. github")
    disconnect.add_argument("--label", help="which account, when the person linked several")
    disconnect.add_argument("--connection", help="one connection by id, in place of --app-user-id and --connector")
    disconnect.add_argument("--api-url", default=api_url, help="Helix API base URL")


def run_connect(args: argparse.Namespace, client: ConnectionsClient, github_get: GitHubGet, log: Callable[[str], None]) -> Dict[str, Any]:
    """``helix connect github --repo acme/api --access read --app-user-id u_42`` (``--with pulls,checks`` for more
    permissions in the repository): asks Helix for the connection,
    prints the consent link (or "already connected"), waits for the user, gets a read-only token (also for
    ``--access write``) and makes one GitHub call with it (the repository's metadata). Prints success; raises with the exact refusal. Never prints the
    token. Returns ``{outcome, connection, github: {status, repository}}``."""
    connector = connector_id(args.connector)
    if connector != "github-app":
        raise ValueError(f'helix connect checks GitHub only: use "helix connect github", not "{args.connector}"')
    if args.access not in ("read", "write"):
        raise ValueError(f'--access is read or write, not "{args.access}"')
    extras = parse_with(getattr(args, "with_extras", None), args.access)
    scopes = [repo_scope(args.access, args.repo)] + [github_scope(kind, level, args.repo) for kind, level, _ in extras]
    # The check is one GET: a read-only token is enough, whatever access the connection has.
    read_scope = repo_scope("read", args.repo)
    timeout = args.timeout
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
        raise ValueError(f'--timeout is a whole number of seconds above 0, not "{timeout}"')
    what = f"read and write {args.repo}" if args.access == "write" else f"read {args.repo}"
    if extras:
        what += f" and {', '.join(words for _, _, words in extras)} there"

    started = client.connect(connector, scopes, app_user_id=args.app_user_id, label=args.label, return_url=args.return_url)
    if started["outcome"] == ConnectOutcomes.ALREADY_CONNECTED:
        log(f"Already connected: {args.app_user_id} already lets this agent {what}. No link needed.")
    else:
        if started.get("replaces"):
            missing = _scopes_in_words(started.get("missing_scopes") or [])
            log(f"Your current connection does not cover: {missing}; approve the new link (it replaces the old connection)")
        lead = "The link from before is still waiting" if started["outcome"] == ConnectOutcomes.LINK_REUSED else "Ask the user to open this link"
        log(f"{lead} to let this agent {what} (it expires at {started.get('expiresAt')}):")
        log(f"  {started.get('authorizationUrl')}")
        log("Waiting for the user to approve on Helix and sign in at GitHub...")
    connection = client.wait_until_active(started, timeout_seconds=timeout)
    account = _account(connection, "the GitHub account")
    if started["outcome"] != ConnectOutcomes.ALREADY_CONNECTED:
        log(f"Connected: {account}.")

    # One read-only token for one GET, never printed or kept.
    token = client.get_token(connection=str(connection["id"]), scope=[read_scope])
    status, body = github_get(
        f"https://api.github.com/repos/{args.repo}",
        {
            "authorization": f"Bearer {token.access_token}",
            "accept": "application/vnd.github+json",
            "x-github-api-version": "2022-11-28",
            "user-agent": "helix-cli",
        },
    )
    if not 200 <= status < 300:
        message = body.get("message") if isinstance(body, Mapping) and isinstance(body.get("message"), str) else None
        raise RuntimeError(f"GitHub refused the token for {args.repo}: HTTP {status}{f' {message}' if message else ''}")
    name = body["full_name"] if isinstance(body, Mapping) and isinstance(body.get("full_name"), str) else args.repo
    log(f"✓ The connection works: GitHub answered for {name} with a read-only token Helix minted for {account} ({read_scope}).")
    return {"outcome": started["outcome"], "connection": connection, "github": {"status": status, "repository": name}}


def run_connections_list(args: argparse.Namespace, client: ConnectionsClient, log: Callable[[str], None]) -> List[Dict[str, Any]]:
    """``helix connections list --app-user-id u_42``: the person's connections held by this agent, one per line."""
    found = client.list(args.app_user_id, connector=None if args.connector is None else connector_id(args.connector))
    if not found:
        log(f"No connections for {args.app_user_id}.")
        return found
    for connection in found:
        scopes = connection.get("scopes") if isinstance(connection.get("scopes"), list) else []
        log(
            f"{connection.get('id')}  {connector_name(str(connection.get('connector')))}  {connection.get('label')}  "
            f"{_account(connection, '(not signed in yet)')}  {connection.get('status')}  {' '.join(map(str, scopes))}"
        )
    return found


def run_connections_disconnect(args: argparse.Namespace, client: ConnectionsClient, log: Callable[[str], None]) -> Dict[str, Any]:
    """``helix connections disconnect --app-user-id u_42 --connector github`` (or ``--connection <id>``): Helix revokes
    the grants and the upstream tokens."""
    if args.connection is not None:
        result = client.disconnect(connection=args.connection)
    elif args.app_user_id is not None and args.connector is not None:
        result = client.disconnect(connector=connector_id(args.connector), app_user_id=args.app_user_id, label=args.label)
    else:
        raise ValueError("Name what to disconnect: --connection <id>, or --app-user-id with --connector")
    for connection in result.get("connections") or [result.get("connection") or {}]:
        log(f"Disconnected {connection.get('id')} ({connector_name(str(connection.get('connector')))}, {_account(connection, 'no account')}).")
    log("The upstream tokens were revoked too." if result.get("upstreamRevoked") else "The upstream did not confirm it revoked its tokens.")
    return result


def run_connection_command(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    *,
    env: Optional[Mapping[str, str]] = None,
    client: Optional[ConnectionsClient] = None,
    github_get: Optional[GitHubGet] = None,
) -> int:
    """Runs ``connect`` or ``connections list|disconnect``. Exit 0 when it worked; 1 with the refusal (and its fix
    link, when Helix sent one) on stderr."""

    def log(line: str) -> None:
        out.write(line + "\n")
        out.flush()

    try:
        if client is None:
            client = ConnectionsClient(args.api_url, signer_from_env(env if env is not None else os.environ))
        if args.command == "connect":
            run_connect(args, client, github_get or _github_get, log)
        elif args.connections_command == "list":
            run_connections_list(args, client, log)
        else:
            run_connections_disconnect(args, client, log)
    except Exception as error:  # noqa: BLE001 - the command line reports every failure the same way
        err.write(describe_refusal(error) + "\n")
        return 1
    return 0
