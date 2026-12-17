# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
Connections, agent side: link a user's upstream account (GitHub first) through
Helix, then get that user's upstream token whenever the agent needs it. The
Python twin of helix-sdk-js's ``kyaos.connections``.

    from helix_sdk import HelixCustodialSigner, kyaos

    connections = kyaos.connections.create_connections_client("https://api.helixid.dev", HelixCustodialSigner())
    scope = kyaos.connections.repo_scope("read", "octo-org/website")
    started = connections.connect("github-app", [scope], app_user_id="user-42")
    if started["outcome"] != "already_connected":
        print(f"Open {started['authorizationUrl']} to connect your GitHub")
    connections.wait_until_active(started)  # at once when already connected
    token = connections.get_token(connector="github-app", app_user_id="user-42", scope=[scope])
    env = {**os.environ, **kyaos.connections.git_env(token)}
    subprocess.run(["git", "clone", "https://github.com/octo-org/website"], env=env, check=True)

``app_user_id`` is your app's own id for the person. Helix doesn't create an
account for them, it only remembers which GitHub account they linked.
``user_ref`` is its earlier name and still works; both given, they must be the
same.

``connect`` answers with an ``outcome``: ``link_created`` (a new link for the
user), ``link_reused`` (the same request is still waiting: the same link
again) or ``already_connected`` (an active connection already covers
everything asked: no link, nothing for the user to do).

:func:`tools` gives ``list_connections``, ``disconnect_connection`` and
``request_connection`` as chat tools for the agent's model, so a user can say
"connect my GitHub" or "disconnect my GitHub" without the developer writing
that path. Nothing here is connector-specific: every
connector Helix runs works the same way. GitHub is the ``github-app``
connector (Helix's GitHub App): per-repository scopes from
:func:`github_scope` (code, pull requests, issues, CI results, workflow
files) or :func:`repo_scope` (code), and every token GitHub narrows to the
asked repositories and permissions.

Every call is a request the agent signs with its DID key (a compact EdDSA JWS
with a typ per kind, the route's URL as audience and a single-use jti). The
token call is an RFC 8693 token exchange whose subject token is that signed
request. The agent never holds Helix's client secret, and it never stores the
user's upstream token: ask again for each use.

Self-custody invariant: every request carries a JWS, never key material;
signing goes through the Signer.
"""

from __future__ import annotations

import base64
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Sequence, Union
from urllib.parse import quote, urlencode

from .crypto.jws import Signer, sign_jws
from .custody import CustodyApiError
from .errors import ConnectionFlowError

CONNECTION_REQUEST_TYP = "helix-connection-request+jwt"
CONNECTION_READ_TYP = "helix-connection-read+jwt"
CONNECTION_REVOCATION_TYP = "helix-connection-revocation+jwt"
TOKEN_EXCHANGE_TYP = "helix-token-exchange+jwt"
TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
SIGNED_REQUEST_TOKEN_TYPE = "urn:helixid:params:oauth:token-type:signed-request"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
#: Header carrying the signed request on reads and revocations.
SIGNED_REQUEST_HEADER = "x-helix-request"

#: The ``resource`` each built-in connector's tokens are for. GitHub is ``github-app`` (Helix's GitHub App).
CONNECTOR_RESOURCES: Mapping[str, str] = MappingProxyType({"github-app": "https://api.github.com"})

ConnectionStatus = Literal["pending", "authorizing", "active", "denied", "expired", "revoked"]
ConnectOutcome = Literal["link_created", "link_reused", "already_connected"]


class ConnectOutcomes:
    """What :meth:`ConnectionsClient.connect` did."""

    #: A new link for the user.
    LINK_CREATED = "link_created"
    #: A link for the same request (connector, user, label, scopes and return URL) is still waiting: the same link.
    LINK_REUSED = "link_reused"
    #: An active connection already covers everything asked: no link, nothing for the user to do.
    ALREADY_CONNECTED = "already_connected"


class ConnectionReasons:
    #: Helix refused the request; ``helix_code`` says why, and ``fix_url`` links to the fix when there is one.
    REFUSED = "connection_refused"
    #: The user declined, the link expired, or the connection was revoked while waiting.
    NOT_ACTIVE = "connection_not_active"
    TIMEOUT = "connection_timeout"
    #: Helix could not be reached.
    UNREACHABLE = "connection_unreachable"
    #: A ``connector`` + ``app_user_id`` token target names a connector with no known resource and none was given.
    RESOURCE_REQUIRED = "connection_resource_required"
    #: A token request named no scope: every token names its scope. Nothing was sent.
    SCOPE_REQUIRED = "scope_required"
    #: The agent's signer could not sign the request (its key, or, for a Helix-held key, Helix's signing call
    #: failed for a reason other than a refusal). Nothing was sent to the connections API.
    SIGNING_FAILED = "signing_failed"


_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")

#: What a ``github-app`` scope asks for in one repository: ``repo`` (code: contents), ``pulls`` (pull requests),
#: ``issues``, ``checks`` (CI results: checks and commit statuses) or ``workflows`` (GitHub Actions workflow files).
GitHubScopeKind = Literal["repo", "pulls", "issues", "checks", "workflows"]
#: How much of it: ``read``, or ``write`` (which also covers read).
GitHubScopeLevel = Literal["read", "write"]

#: The levels each kind takes: ``checks`` is read only, ``workflows`` write only.
GITHUB_SCOPE_LEVELS: Mapping[str, Sequence[str]] = MappingProxyType({
    "repo": ("read", "write"),
    "pulls": ("read", "write"),
    "issues": ("read", "write"),
    "checks": ("read",),
    "workflows": ("write",),
})


def _invalid_scope(message: str) -> ConnectionFlowError:
    return ConnectionFlowError(ConnectionReasons.REFUSED, message, 400, "invalid_scope")


def github_scope(kind: GitHubScopeKind, level: GitHubScopeLevel, repository: str) -> str:
    """A ``github-app`` scope, ``<kind>:<level>:<owner>/<repo>``, for one repository:

    - ``repo``: ``read`` (clone, fetch) or ``write`` (also push);
    - ``pulls``: ``read``, or ``write`` (open and update pull requests);
    - ``issues``: ``read``, or ``write`` (open, edit and comment on issues);
    - ``checks``: ``read`` only (CI results: checks and commit statuses);
    - ``workflows``: ``write`` only (change GitHub Actions workflow files; push them with ``repo`` write).

    Helix mints each token from its GitHub App narrowed to exactly the repositories and permissions asked, so GitHub
    itself refuses anything else. Write also covers read of the same kind; one kind never covers another. Any other
    kind or level is refused before anything is sent (ConnectionFlowError, ``helix_code`` ``invalid_scope``)."""
    levels = GITHUB_SCOPE_LEVELS.get(kind) if isinstance(kind, str) else None
    if levels is None:
        raise _invalid_scope(f"Not a GitHub permission: {kind} (repo, pulls, issues, checks or workflows)")
    if level not in levels:
        allowed = " or ".join(levels) if len(levels) > 1 else f"{levels[0]} only"
        raise _invalid_scope(f"{kind} is {allowed}, not {level}")
    if not isinstance(repository, str) or not _REPOSITORY.match(repository):
        raise _invalid_scope(f"Not an owner/repo name: {repository}")
    return f"{kind}:{level}:{repository}"


def repo_scope(access: Literal["read", "write"], repository: str) -> str:
    """A ``github-app`` code scope: one repository, ``read`` (clone, fetch) or ``write`` (also push). The same as
    ``github_scope("repo", access, repository)``. Read and write also covers read."""
    if access not in ("read", "write"):
        raise _invalid_scope(f"Access is read or write, not {access}")
    return github_scope("repo", access, repository)


# How the consent page names each scope, so the model and the CLI say the same.
_SCOPE_WORDS: Mapping[str, str] = MappingProxyType({
    "repo:read": "Read code in {repository} (clone and fetch, no push)",
    "repo:write": "Read and push code in {repository}",
    "pulls:read": "Read pull requests in {repository}",
    "pulls:write": "Open and update pull requests in {repository}",
    "issues:read": "Read issues in {repository}",
    "issues:write": "Open, edit and comment on issues in {repository}",
    "checks:read": "See CI results (checks and commit statuses) in {repository}",
    "workflows:write": "Change GitHub Actions workflow files in {repository}",
})


def _scope_words(scope: str) -> str:
    """A scope in plain words, as the consent page shows it; a scope it does not know, as it is."""
    kind, _, rest = scope.partition(":")
    level, _, repository = rest.partition(":")
    words = _SCOPE_WORDS.get(f"{kind}:{level}")
    return words.format(repository=repository) if words and repository else scope


def _scopes_in_words(scopes: Sequence[str]) -> str:
    """Scopes in plain words for the middle of a sentence: ``open and update pull requests in acme/api; …``."""
    words = [_scope_words(scope) for scope in scopes]
    return "; ".join(word[:1].lower() + word[1:] if word != scope else word for word, scope in zip(words, scopes))


@dataclass(frozen=True)
class UpstreamToken:
    """The user's upstream token for one call. Ask again for each use; never store it. Its ``repr`` leaves the
    token out, so logging the object leaks nothing."""

    access_token: str = field(repr=False)
    token_type: str = "Bearer"
    #: Seconds until it expires, when the upstream says.
    expires_in: Optional[int] = None
    scopes: List[str] = field(default_factory=list)


#: The git config key :func:`git_env` sets: an extra HTTP header for https://github.com only.
GIT_EXTRAHEADER_KEY = "http.https://github.com/.extraheader"


def git_env(token: Union[UpstreamToken, str]) -> Dict[str, str]:
    """The environment for one ``git`` or ``gh`` command with a GitHub token from :meth:`ConnectionsClient.get_token`
    (the :class:`UpstreamToken`, or its ``access_token``):

    - ``git``: the token goes in a per-command HTTP header for https://github.com (``GIT_CONFIG_COUNT``,
      ``GIT_CONFIG_KEY_0``, ``GIT_CONFIG_VALUE_0``), never in the remote URL or ``.git/config``, so nothing is left
      on disk; ``GIT_TERMINAL_PROMPT=0`` makes a refused token fail instead of prompting.
    - ``gh``: ``GH_TOKEN``.

    Merge it over your own environment and pass it to the command::

        subprocess.run(["git", "clone", url], env={**os.environ, **git_env(token)}, check=True)

    One ``get_token`` per action: the token is short-lived, so don't keep it. The token does only what its scopes
    allow: ``gh pr create`` needs ``pulls:write`` for the repository, plus ``repo:write`` to push the branch first.

    It sets ``GIT_CONFIG_COUNT``, ``GIT_CONFIG_KEY_0`` and ``GIT_CONFIG_VALUE_0``, so merged over an environment that
    already passes git config through those variables, it replaces them."""
    value = token.access_token if isinstance(token, UpstreamToken) else token
    if not isinstance(value, str) or value == "" or re.search(r"\s", value):
        raise ValueError("git_env needs the access token from get_token: a non-empty string with no spaces or line breaks")
    basic = base64.b64encode(f"x-access-token:{value}".encode("utf-8")).decode("ascii")
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": GIT_EXTRAHEADER_KEY,
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
        "GIT_TERMINAL_PROMPT": "0",
        "GH_TOKEN": value,
    }


Http = Any
"""``requests``-shaped: ``request(method, url, headers=…, data=…, timeout=…)`` returning a response with
``status_code`` and ``json()``. ``requests`` itself and a ``requests.Session`` both are."""


def app_user_of(app_user_id: Optional[str] = None, user_ref: Optional[str] = None) -> str:
    """The app's id for the person: ``app_user_id``, or ``user_ref`` (its earlier name). Both given, they must be the
    same. Refused before anything is sent (ConnectionFlowError ``connection_refused``, ``helix_code``
    ``invalid_request``) when they differ, or when neither names one."""
    if app_user_id is not None and user_ref is not None and app_user_id != user_ref:
        raise ConnectionFlowError(ConnectionReasons.REFUSED, "app_user_id and user_ref (its earlier name) differ: give app_user_id only", 400, "invalid_request")
    value = app_user_id if app_user_id is not None else user_ref
    if not isinstance(value, str) or value == "":
        raise ConnectionFlowError(ConnectionReasons.REFUSED, "Name the user with app_user_id: your app's own id for the person", 400, "invalid_request")
    return value


def _person_claims(app_user_id: str) -> Dict[str, str]:
    """The signed claims naming the person: ``appUserId``, and ``userRef`` with the same value, its earlier name, so a
    Helix from before ``appUserId`` reads it too."""
    return {"appUserId": app_user_id, "userRef": app_user_id}


def _refusal(status: int, body: Any) -> ConnectionFlowError:
    # Connection routes answer {error: {code, message, fixUrl?}}; the token endpoint answers RFC 6749
    # {error, error_description, error_uri?}.
    error = body.get("error") if isinstance(body, Mapping) else None
    code: Optional[str] = None
    message: Optional[str] = None
    fix_url: Optional[str] = None
    if isinstance(error, str):
        code = error
    elif isinstance(error, Mapping):
        code = error.get("code") if isinstance(error.get("code"), str) else None
        message = error.get("message") if isinstance(error.get("message"), str) else None
        fix_url = error.get("fixUrl") if isinstance(error.get("fixUrl"), str) and error.get("fixUrl") else None
    if isinstance(body, Mapping):
        if isinstance(body.get("error_description"), str):
            message = body["error_description"]
        if isinstance(body.get("error_uri"), str) and body.get("error_uri"):
            fix_url = body["error_uri"]
    return ConnectionFlowError(ConnectionReasons.REFUSED, message or f"Helix answered HTTP {status}", status, code, fix_url)


class ConnectionsClient:
    """The agent's connections at one Helix (see the module docstring). ``helix_url`` is the Helix API base URL,
    e.g. ``https://api.helixid.dev``; ``signer`` the agent's Signer (``HelixCustodialSigner`` or ``EnvSigner``).

    ``http`` is the HTTP client (``requests``-shaped; default ``requests``), ``clock`` seconds since the epoch,
    ``sleep`` how to wait between polls, ``timeout`` seconds to wait for each HTTP answer."""

    def __init__(
        self,
        helix_url: str,
        signer: Signer,
        *,
        http: Optional[Http] = None,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        timeout: float = 30.0,
    ) -> None:
        if not isinstance(helix_url, str) or not helix_url:
            raise ValueError("ConnectionsClient: helix_url is the Helix API base URL")
        self.helix_url = helix_url.rstrip("/")
        self.signer = signer
        if http is None:
            import requests

            http = requests
        self._http = http
        self._clock = clock if clock is not None else time.time
        self._sleep = sleep if sleep is not None else time.sleep
        self._timeout = timeout

    # -- plumbing ----------------------------------------------------------------------------------------

    @property
    def _collection_url(self) -> str:
        return f"{self.helix_url}/v1/connections"

    def _connection_url(self, connection_id: str) -> str:
        return f"{self.helix_url}/v1/connections/{quote(connection_id, safe='')}"

    def _sign(self, body: Mapping[str, Any], typ: str, audience: str) -> str:
        claims = {**body, "iss": self.signer.did, "aud": audience, "iat": int(self._clock()), "jti": f"urn:uuid:{uuid.uuid4()}"}
        try:
            return sign_jws(claims, self.signer, header={"typ": typ})
        except CustodyApiError as error:  # a Helix-held key: Helix refused to sign (a wrong API key, say)
            raise ConnectionFlowError(ConnectionReasons.REFUSED, f"Helix would not sign for the agent: {error}", error.status, error.code) from error
        except Exception as error:  # noqa: BLE001 - the signer failed: Helix unreachable, or a broken key
            raise ConnectionFlowError(ConnectionReasons.SIGNING_FAILED, f"The agent's request could not be signed: {error}", 503) from error

    def _call(self, method: str, url: str, headers: Mapping[str, str], data: Optional[str] = None) -> Any:
        try:
            response = self._http.request(method, url, headers=dict(headers), data=data, timeout=self._timeout)
        except Exception as error:  # no answer at all: an outage, never a refusal
            raise ConnectionFlowError(ConnectionReasons.UNREACHABLE, f"Helix could not be reached: {error}", 503) from error
        try:
            body = response.json()
        except Exception:  # noqa: BLE001 - a body that is not JSON reads as none
            body = None
        if not 200 <= response.status_code < 300:
            raise _refusal(response.status_code, body)
        return body

    def _signed_header(self, claims: Mapping[str, Any], typ: str, url: str) -> Dict[str, str]:
        return {SIGNED_REQUEST_HEADER: self._sign(claims, typ, url)}

    # -- the calls ---------------------------------------------------------------------------------------

    def connect(
        self,
        connector: str,
        scopes: Sequence[str],
        app_user_id: Optional[str] = None,
        *,
        label: Optional[str] = None,
        return_url: Optional[str] = None,
        user_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        """``POST /v1/connections``: asks to link the user's account at ``connector`` (``github-app`` for GitHub)
        for ``scopes``. Returns ``{outcome, connection, authorizationUrl?, expiresAt?, missing_scopes?, replaces?}``:

        - ``link_created``: show ``authorizationUrl`` to the user (Helix's consent page, then the upstream's own
          sign-in). An unused link expires after 10 minutes; any upstream token it picked up is revoked.
        - ``link_reused``: the same request is still waiting; the same link again.
        - ``already_connected``: an active connection already covers everything asked. No link.

        When the user already has an active connection here (same connector, user and label) that does not cover
        everything asked, the link answer also has ``replaces`` (that connection's id) and ``missing_scopes`` (the
        asked scopes it does not cover); Helix sends them as ``replaces`` and ``missingScopes``, both kept. The link
        asks the user for the old scopes and the new ones together; when they approve, the new connection replaces the
        old one, which Helix revokes. Declined or expired, the old one stays as it was.

        ``label`` tells apart several accounts of one user at one connector (default ``default``). ``return_url``
        is where Helix sends the user after they approve or decline, with ``?connection=<id>&status=active|denied``;
        it must be one of the agent's allowed return URLs (the agent's page in the console). Confirm with
        :meth:`status`, never trust the query string."""
        person = app_user_of(app_user_id, user_ref)
        claims: Dict[str, Any] = {"connector": connector, "scopes": list(scopes), **_person_claims(person)}
        if label is not None:
            claims["label"] = label
        if return_url is not None:
            claims["returnUrl"] = return_url
        request = self._sign(claims, CONNECTION_REQUEST_TYP, self._collection_url)
        answer = self._call("POST", self._collection_url, {"content-type": "application/json"}, json.dumps({"request": request}))
        result = dict(answer) if isinstance(answer, Mapping) else {}
        # A Helix from before connect outcomes answers a new link with no outcome.
        if result.get("outcome") is None:
            result["outcome"] = ConnectOutcomes.LINK_CREATED
        # The existing connection does not cover everything asked: the link replaces it when approved.
        if result["outcome"] in (ConnectOutcomes.LINK_CREATED, ConnectOutcomes.LINK_REUSED):
            missing = result.get("missingScopes")
            if isinstance(missing, list):
                result["missing_scopes"] = [scope for scope in missing if isinstance(scope, str)]
            replaces = result.get("replaces")
            if isinstance(replaces, str) and replaces:
                result["replaces"] = replaces
            else:
                result.pop("replaces", None)
        return result

    def status(self, connection_id: str) -> Dict[str, Any]:
        """``GET /v1/connections/:id``: the connection as Helix has it now."""
        url = self._connection_url(connection_id)
        return dict(self._call("GET", url, self._signed_header({}, CONNECTION_READ_TYP, url)))

    def list(self, app_user_id: Optional[str] = None, *, connector: Optional[str] = None, user_ref: Optional[str] = None) -> List[Dict[str, Any]]:
        """``GET /v1/connections``: the user's live connections held by this agent (active, or still being linked),
        newest first; with ``connector``, only that connector's."""
        claims: Dict[str, Any] = _person_claims(app_user_of(app_user_id, user_ref))
        if connector is not None:
            claims["connector"] = connector
        body = self._call("GET", self._collection_url, self._signed_header(claims, CONNECTION_READ_TYP, self._collection_url))
        found = body.get("connections") if isinstance(body, Mapping) else None
        return [dict(connection) for connection in found] if isinstance(found, list) else []

    def wait_until_active(
        self, connection: Union[str, Mapping[str, Any]], *, timeout_seconds: float = 600.0, interval_seconds: float = 2.0
    ) -> Dict[str, Any]:
        """Polls :meth:`status` until the user finished (``active``). Pass :meth:`connect`'s result to return at once
        when it was ``already_connected``, or a connection id. Raises ConnectionFlowError ``connection_not_active``
        when they declined, the link expired or the connection was revoked, and ``connection_timeout`` when
        ``timeout_seconds`` passed."""
        if isinstance(connection, Mapping):
            if connection.get("outcome") == ConnectOutcomes.ALREADY_CONNECTED:
                return dict(connection["connection"])
            connection_id = str(connection["connection"]["id"])
        else:
            connection_id = connection
        deadline = self._clock() + timeout_seconds
        while True:
            current = self.status(connection_id)
            state = current.get("status")
            if state == "active":
                return current
            if state not in ("pending", "authorizing"):
                raise ConnectionFlowError(ConnectionReasons.NOT_ACTIVE, f"The connection is {state}", 409, state if isinstance(state, str) else None)
            if self._clock() >= deadline:
                raise ConnectionFlowError(ConnectionReasons.TIMEOUT, "The user did not finish connecting in time", 408)
            self._sleep(interval_seconds)

    def get_token(
        self,
        *,
        connection: Optional[str] = None,
        connector: Optional[str] = None,
        app_user_id: Optional[str] = None,
        label: Optional[str] = None,
        resource: Optional[str] = None,
        scope: Optional[Sequence[str]] = None,
        grant: Optional[str] = None,
        user_ref: Optional[str] = None,
    ) -> UpstreamToken:
        """``POST /v1/token``: the user's upstream token for one call, for ``scope`` (required), by ``connection``
        id, or by ``connector`` and ``app_user_id`` (+ ``label``). By connector, Helix uses the newest of the user's connections whose
        grant covers ``scope`` (a read grant and a later write grant can both be live; a write grant also
        serves a read, with a read-only token).

        ``resource``: the API the token is for. Given, it is signed into the request and sent, and Helix refuses
        it unless it is exactly the connection's connector's. Left out by connector, the connector's entry in
        :data:`CONNECTOR_RESOURCES` is used (a connector not listed raises ``connection_resource_required``). Left
        out by ``connection``, none is sent and Helix uses the connection's connector's own.

        ``scope`` is the scopes the token is for, some or all of the connection's, e.g.
        ``[repo_scope("read", "acme/api")]`` or ``[github_scope("pulls", "write", "acme/api")]``. Required: a token always names its scope, and Helix refuses a request
        without one. Left out or empty, ConnectionFlowError ``scope_required`` is raised and nothing is sent. ``grant`` is the grant VC id the agent acts
        under (``connection["grant"]["id"]``); Helix refuses the exchange if it is not the connection's."""
        if (connection is None) == (connector is None):
            raise ValueError("get_token: name the connection, or the connector and app_user_id")
        # A token always names its scope; Helix refuses a request without one, so none is sent.
        if not isinstance(scope, (list, tuple)) or not scope or not all(isinstance(entry, str) and entry.strip() for entry in scope):
            raise ConnectionFlowError(ConnectionReasons.SCOPE_REQUIRED, "Name the scope, e.g. repo:read:owner/repo", 400)
        claims: Dict[str, Any]
        if connection is not None:
            claims = {"connection": connection}
        else:
            claims = {"connector": connector, **_person_claims(app_user_of(app_user_id, user_ref))}
            if label is not None:
                claims["label"] = label
            resource = resource if resource is not None else CONNECTOR_RESOURCES.get(connector)  # type: ignore[arg-type]
            if not resource:
                raise ConnectionFlowError(ConnectionReasons.RESOURCE_REQUIRED, "Name the resource the token is for", 400)
        # The resource is signed too, so a captured request cannot be spent on another API.
        if resource:
            claims["resource"] = resource
        if grant is not None:
            claims["grant"] = grant
        audience = f"{self.helix_url}/v1/token"
        form: Dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": self._sign(claims, TOKEN_EXCHANGE_TYP, audience),
            "subject_token_type": SIGNED_REQUEST_TOKEN_TYPE,
            "requested_token_type": ACCESS_TOKEN_TYPE,
        }
        if resource:
            form["resource"] = resource
        form["scope"] = " ".join(scope)
        body = self._call("POST", audience, {"content-type": "application/x-www-form-urlencoded", "accept": "application/json"}, urlencode(form))
        body = body if isinstance(body, Mapping) else {}
        access_token = body.get("access_token")
        if not isinstance(access_token, str) or access_token == "":
            raise ConnectionFlowError(ConnectionReasons.REFUSED, "Helix answered the token request without an access token", 502)
        expires_in = body.get("expires_in")
        granted = body.get("scope")
        return UpstreamToken(
            access_token=access_token,
            token_type="Bearer",
            expires_in=expires_in if isinstance(expires_in, int) and not isinstance(expires_in, bool) else None,
            scopes=[part for part in granted.split(" ") if part] if isinstance(granted, str) else [],
        )

    def revoke(self, connection_id: str) -> Dict[str, Any]:
        """``DELETE /v1/connections/:id``: Helix revokes the grant and the upstream tokens. Returns
        ``{connection, upstreamRevoked}``."""
        url = self._connection_url(connection_id)
        return dict(self._call("DELETE", url, self._signed_header({}, CONNECTION_REVOCATION_TYP, url)))

    def disconnect(
        self,
        *,
        connection: Optional[str] = None,
        connector: Optional[str] = None,
        app_user_id: Optional[str] = None,
        label: Optional[str] = None,
        user_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Revokes connections named like a token target: one by ``connection`` id, or every active connection of
        ``connector`` + ``app_user_id`` (+ ``label``): each a grant VC the user gave this agent there. Helix revokes
        the grants and the upstream tokens. Returns ``{connection, connections?, upstreamRevoked}``; raises
        ConnectionFlowError (``helix_code`` ``connection_not_found``) when nothing active matches."""
        if (connection is None) == (connector is None):
            raise ValueError("disconnect: name the connection, or the connector and app_user_id")
        if connection is not None:
            return self.revoke(connection)
        claims: Dict[str, Any] = {"connector": connector, **_person_claims(app_user_of(app_user_id, user_ref))}
        if label is not None:
            claims["label"] = label
        url = self._collection_url
        return dict(self._call("DELETE", url, self._signed_header(claims, CONNECTION_REVOCATION_TYP, url)))


def create_connections_client(helix_url: str, signer: Signer, **options: Any) -> ConnectionsClient:
    """A :class:`ConnectionsClient`; ``options`` are its keyword options."""
    return ConnectionsClient(helix_url, signer, **options)


# -- chat tools ----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ConnectionTool:
    """A chat tool for the agent's model: a name, what it does, a JSON Schema for its input, and ``execute``. It maps
    directly onto an MCP tool (``inputSchema``), an Anthropic tool (``input_schema``), an OpenAI function
    (``parameters``) or a LangChain ``StructuredTool``. ``execute`` never raises for something Helix refused, or a request the signer could not sign: it
    returns ``{"ok": False, "error", "message"}`` so the model can tell the user or ask which one."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    execute: Callable[[Mapping[str, Any]], Dict[str, Any]] = field(repr=False)

    def __call__(self, **arguments: Any) -> Dict[str, Any]:
        return self.execute(arguments)

    def to_dict(self) -> Dict[str, Any]:
        """``{name, description, input_schema}``: an Anthropic tool definition."""
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


def _tool_connection(connection: Mapping[str, Any]) -> Dict[str, Any]:
    account = connection.get("account") if isinstance(connection.get("account"), Mapping) else None
    return {
        "connector": connection.get("connector"),
        "label": connection.get("label"),
        "account": None if account is None else account.get("login") if account.get("login") is not None else account.get("id"),
        "status": connection.get("status"),
        "scopes": connection.get("scopes"),
    }


def _optional_text(arguments: Mapping[str, Any], key: str) -> Optional[str]:
    value = arguments.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _refused(error: ConnectionFlowError) -> Dict[str, Any]:
    answer: Dict[str, Any] = {"ok": False, "error": error.helix_code or error.reason, "message": error.message}
    if error.fix_url is not None:
        answer["fixUrl"] = error.fix_url
    return answer


def disconnect_only_connection(
    client: ConnectionsClient, app_user_id: str, *, connector: Optional[str] = None, label: Optional[str] = None
) -> Dict[str, Any]:
    """Disconnects the user's account at ``connector`` (+ ``label``). With no connector named, it is unambiguous
    only when the user has exactly one connected account (one connector + label; a read and a later write grant
    there are the same account and go together): that one is disconnected. With several, nothing is revoked and
    the answer lists them, so the caller can ask which one. Returns what ``disconnect_connection`` returns."""
    if connector is None:
        active = [connection for connection in client.list(app_user_id) if connection.get("status") == "active"]
        accounts: Dict[Any, Mapping[str, Any]] = {}
        for connection in active:
            accounts.setdefault((connection.get("connector"), connection.get("label")), connection)
        if not accounts:
            return {"ok": False, "error": "connection_not_found", "message": "The user has nothing connected to disconnect"}
        if len(accounts) > 1:
            return {
                "ok": False,
                "error": "connector_required",
                "message": "The user has several connected accounts: ask which one to disconnect",
                "connections": [_tool_connection(connection) for connection in active],
            }
        only = next(iter(accounts.values()))
        connector, label = only.get("connector"), only.get("label")
    result = client.disconnect(connector=connector, app_user_id=app_user_id, label=label)
    revoked = result.get("connections") or [result.get("connection")]
    return {"ok": True, "disconnected": [_tool_connection(connection) for connection in revoked if isinstance(connection, Mapping)], "upstreamRevoked": result.get("upstreamRevoked")}


#: ``request_connection``'s ``extras``: what the model can ask for beside the code, and the scope kind and level each is.
_TOOL_EXTRAS: Mapping[str, "tuple[GitHubScopeKind, GitHubScopeLevel]"] = MappingProxyType({
    "pulls": ("pulls", "write"),
    "issues:read": ("issues", "read"),
    "issues:write": ("issues", "write"),
    "checks": ("checks", "read"),
    "workflows": ("workflows", "write"),
})
_EXTRAS_LIST = ", ".join(f'"{name}"' for name in _TOOL_EXTRAS)


def _tool_extras(extras: Any, access: str) -> Union["List[tuple[GitHubScopeKind, GitHubScopeLevel]]", Dict[str, Any]]:
    """``request_connection``'s ``extras`` as (kind, level) pairs, de-duplicated in the order asked; or the refusal
    for the model."""
    if extras is None:
        return []
    names = [entry.strip() if isinstance(entry, str) else entry for entry in extras] if isinstance(extras, list) else [extras]
    unknown = [name for name in names if not isinstance(name, str) or name not in _TOOL_EXTRAS]
    if not isinstance(extras, list) or unknown:
        shown = json.dumps(extras if not isinstance(extras, list) else unknown[0], default=str)
        return {"ok": False, "error": "invalid_request", "message": f"extras is a list of {_EXTRAS_LIST}, not {shown}"}
    if "issues:read" in names and "issues:write" in names:
        return {"ok": False, "error": "invalid_request", "message": 'Ask for "issues:read" or "issues:write", not both'}
    if "workflows" in names and access != "write":
        return {"ok": False, "error": "invalid_request", "message": '"workflows" needs access "write": workflow files are pushed as code'}
    pairs: "List[tuple[GitHubScopeKind, GitHubScopeLevel]]" = []
    for name in names:
        if _TOOL_EXTRAS[name] not in pairs:
            pairs.append(_TOOL_EXTRAS[name])
    return pairs


def _request_connection(
    client: ConnectionsClient, app_user_id: str, *, repository: Any = None, access: Any = None, extras: Any = None
) -> Dict[str, Any]:
    """Connects the user's GitHub (``github-app``) for one ``repository`` (``owner/repo``), ``access`` ``read`` or
    ``write``, plus ``extras`` (``pulls``, ``issues:read``, ``issues:write``, ``checks``, ``workflows``: the scopes
    ``pulls:write``, ``issues:read``, ``issues:write``, ``checks:read``, ``workflows:write`` in that repository), and
    says what the user has to do. Returns ``{ok: True, status: "link", authorizationUrl, expiresAt, connectionId}``
    (a new link, or the one still waiting for the same request), or ``{ok: True, status: "already_connected",
    connectionId}``. When the link replaces a connection that does not cover everything asked, the answer adds
    ``missingScopes`` and a ``message`` saying so. Never a token. Refused before anything is sent: ``{ok: False, error:
    "invalid_request"}`` for another access or extra (both issues levels, or ``workflows`` without write),
    ``invalid_scope`` for a repository that is not ``owner/repo``."""
    if access not in ("read", "write"):
        return {"ok": False, "error": "invalid_request", "message": 'access is "read" or "write"'}
    pairs = _tool_extras(extras, access)
    if isinstance(pairs, dict):
        return pairs
    name = repository if isinstance(repository, str) else ""
    scopes = [repo_scope(access, name)] + [github_scope(kind, level, name) for kind, level in pairs]
    started = client.connect("github-app", scopes, app_user_id=app_user_id)
    found = started.get("connection")
    connection: Mapping[str, Any] = found if isinstance(found, Mapping) else {}
    if started.get("outcome") == ConnectOutcomes.ALREADY_CONNECTED:
        return {"ok": True, "status": "already_connected", "connectionId": connection.get("id")}
    answer: Dict[str, Any] = {
        "ok": True,
        "status": "link",
        "authorizationUrl": started.get("authorizationUrl"),
        "expiresAt": started.get("expiresAt"),
        "connectionId": connection.get("id"),
    }
    if started.get("replaces"):
        missing = started.get("missing_scopes") or []
        answer["missingScopes"] = missing
        answer["message"] = (
            f"The current connection does not cover: {_scopes_in_words(missing)}. "
            "Show the user this link to approve; the old connection is replaced when they do."
        )
    return answer


def tools(client: ConnectionsClient, app_user_id: Optional[str] = None, *, user_ref: Optional[str] = None) -> List[ConnectionTool]:
    """Three chat tools over ``client`` for one user (``app_user_id``, the same id the agent connected them under), in
    this order: ``list_connections`` (what the user has linked through this agent), ``disconnect_connection`` (unlink
    one; Helix revokes the grant and the upstream token) and ``request_connection`` (connect the user's GitHub for one
    repository, with optional extras: a link to show them, or already connected). Pass them to the agent's model. No
    tool ever returns a token: when the agent acts, it gets one with :meth:`ConnectionsClient.get_token`, naming the
    scopes it needs for that action (``repo_scope(access, repository)``, or ``github_scope(kind, level, repository)``
    for an extra, e.g. ``github_scope("pulls", "write", "acme/api")`` to open a pull request)."""
    person = app_user_of(app_user_id, user_ref)

    def list_connections(arguments: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            found = client.list(person, connector=_optional_text(arguments, "connector"))
        except ConnectionFlowError as error:
            return _refused(error)
        return {"ok": True, "connections": [_tool_connection(connection) for connection in found]}

    def disconnect_connection(arguments: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            return disconnect_only_connection(client, person, connector=_optional_text(arguments, "connector"), label=_optional_text(arguments, "label"))
        except ConnectionFlowError as error:
            return _refused(error)

    def request_connection_tool(arguments: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            return _request_connection(
                client, person, repository=_optional_text(arguments, "repository"), access=_optional_text(arguments, "access"), extras=arguments.get("extras")
            )
        except ConnectionFlowError as error:
            return _refused(error)

    return [
        ConnectionTool(
            name="list_connections",
            description=(
                "List the accounts the user has connected to this agent through Helix (for example GitHub, connector \"github-app\"), with the "
                "account name, status and scopes. Use it when the user asks what is connected, or before disconnecting."
            ),
            input_schema={
                "type": "object",
                "properties": {"connector": {"type": "string", "description": 'Only this service, e.g. "github-app" for GitHub. Leave out for all.'}},
                "required": [],
                "additionalProperties": False,
            },
            execute=list_connections,
        ),
        ConnectionTool(
            name="disconnect_connection",
            description=(
                "Disconnect the user's connected account at one service (for example their GitHub) from this agent: "
                "every access the user gave this agent there. Helix revokes the agent's access and the service's "
                "tokens; the user must connect again to use it. Only call this when the user asks to disconnect. "
                "When the user does not say which service, leave connector out: with only one connected account it "
                "is disconnected; with several, the answer lists them so you can ask which one."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "connector": {"type": "string", "description": 'The service to disconnect, e.g. "github-app" for GitHub (from list_connections). Leave out when the user did not say.'},
                    "label": {"type": "string", "description": "Which account, when the user connected several at that service (from list_connections)."},
                },
                "required": [],
                "additionalProperties": False,
            },
            execute=disconnect_connection,
        ),
        ConnectionTool(
            name="request_connection",
            description=(
                "Connect the user's GitHub to this agent through Helix for one repository: read (clone, fetch) or write "
                "(also push). Ask for write only when you need to push. "
                'Add extras only for what you need: "pulls" to open or update a pull request (with write to push its '
                'branch), "issues:read" to read issues or "issues:write" to open, edit or comment on them, "checks" to '
                'see CI results (checks and commit statuses), "workflows" to change .github/workflows files (needs '
                "write). "
                'When the answer has status "link", show authorizationUrl to the user, ask them to open it, approve on '
                "Helix and sign in at GitHub, and wait for them to say they are done before you use the repository; "
                "the link stops working at expiresAt. "
                'When the answer also has missingScopes, the user\'s current connection does not cover them: show the link '
                "the same way; approving it replaces the old connection. "
                'When the answer has status "already_connected", the user already connected it: carry on, there is '
                "nothing for them to do."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "repository": {"type": "string", "description": 'The GitHub repository, as owner/repo (e.g. "acme/api").'},
                    "access": {"type": "string", "enum": ["read", "write"], "description": '"read" to clone and fetch, "write" to also push.'},
                    "extras": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(_TOOL_EXTRAS)},
                        "description": (
                            'More permissions in the same repository: "pulls" (open and update pull requests), "issues:read" or '
                            '"issues:write" (read, or open, edit and comment on issues), "checks" (see CI results), "workflows" '
                            '(change GitHub Actions workflow files; needs access "write"). Leave out for code only.'
                        ),
                    },
                },
                "required": ["repository", "access"],
                "additionalProperties": False,
            },
            execute=request_connection_tool,
        ),
    ]


__all__ = [
    "ACCESS_TOKEN_TYPE", "CONNECTION_READ_TYP", "CONNECTION_REQUEST_TYP", "CONNECTION_REVOCATION_TYP", "CONNECTOR_RESOURCES",
    "SIGNED_REQUEST_HEADER", "SIGNED_REQUEST_TOKEN_TYPE", "TOKEN_EXCHANGE_GRANT_TYPE", "TOKEN_EXCHANGE_TYP",
    "ConnectOutcome", "ConnectOutcomes", "ConnectionFlowError", "GIT_EXTRAHEADER_KEY", "ConnectionReasons", "ConnectionStatus", "ConnectionTool", "ConnectionsClient",
    "GITHUB_SCOPE_LEVELS", "GitHubScopeKind", "GitHubScopeLevel",
    "UpstreamToken", "app_user_of", "create_connections_client", "disconnect_only_connection", "git_env", "github_scope", "repo_scope", "tools",
]
