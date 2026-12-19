# helixid-sdk-py

Python SDK for [HelixID](https://github.com/helixid/helixid) -- decentralized
agent identity via DID/VC standards (did:hedera, did:key, did:web), delegation,
and KYA-OS request proofs verified in-process.

This is the Python counterpart to
[`helix-sdk-js`](https://github.com/helixid/helix-sdk-js), following the same
**SDK-API-only** architecture: every
SDK, in every language, depends only on the HelixID API -- never on a shared
"core" package -- except for private-key operations that must stay local:
keygen, sign and canonical-hash, which issuers and Service Providers use to sign
with their own keys. Delegation-VC construction and status checks are API calls
made through `HelixClient`.

**Every call carries a request proof (KYA-OS story C-C).** An agent signs each
MCP request with its own Signer (`kyaos.with_request_proof()`): an
`org.kya-os/proof.v1` bound to that request's body and the service's DID, with
its delegation chain beside it in `params._meta`. A service verifies it
in-process (`helix_sdk.verifier`, `helix_mcp_middleware`). The Helix VP
(`sign_vp()`, `verify_vp()`, `VPBuilder`, `X-Helix-VP`) is gone, with no
backward compatibility.

## Documentation

Full documentation is at **[docs.helixid.dev](https://docs.helixid.dev)** — concepts,
guides, and reference. This README covers only what is specific to this repository.

| | |
|---|---|
| **Start here** | [Introduction](https://docs.helixid.dev/) |
| **Concepts** | [The Trust Stack](https://docs.helixid.dev/concepts/trust-stack) · [Two-Issuer Model](https://docs.helixid.dev/concepts/two-issuer-model) · [Delegation](https://docs.helixid.dev/concepts/delegation) · [Revocation](https://docs.helixid.dev/concepts/revocation) |
| **Get started** | [Quick Start](https://docs.helixid.dev/get-started/quick-start) · [Installation & Modes](https://docs.helixid.dev/get-started/installation-and-modes) |
| **Contributing** | [How to Contribute](https://docs.helixid.dev/contributing/how-to-contribute) · [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| **Security** | [Reporting a Vulnerability](https://docs.helixid.dev/security/reporting-a-vulnerability) · [`SECURITY.md`](SECURITY.md) |

---

## Install

```bash
pip install helixid-sdk-py
```

A service that verifies calls also installs the gate:

```bash
pip install "helixid-sdk-py[mcp-middleware]"
```

Python `>=3.9` (the gate's `mcp` extra needs 3.10+). Or from source:

```bash
pip install -e .
```

## Quick example

An agent signs every MCP request it sends. The proof is bound to that
request's body and to the service's DID, and lives 60 seconds at most.

By default Helix holds the agent's key, so the agent asks Helix to sign
(`HelixCustodialSigner`). There is no private key on your side. Set two
variables, both from the console when you created the agent:
`HELIX_AGENT_DID` and `HELIX_API_KEY` (this agent's API key).

```python
import os, uuid, requests
from helix_sdk import HelixCustodialSigner, kyaos

# Reads HELIX_AGENT_DID and HELIX_API_KEY; signs at https://api.helixid.dev.
signer = HelixCustodialSigner()
signed = kyaos.with_request_proof(
    {"name": "search_books", "arguments": {"query": "dune"}},
    signer,
    audience=os.environ["TARGET_SERVICE"],
)
reply = requests.post(
    "https://your-server.example/mcp",
    json={"jsonrpc": "2.0", "id": uuid.uuid4().hex, **signed},
    headers={"accept": "application/json, text/event-stream"},
    timeout=30,
)
```

`TARGET_SERVICE` is the service's DID. Set `HELIX_API_URL` to sign at
another Helix deployment. Pass `chain=hops` to carry a delegation chain (root to leaf) beside the
proof.

### If you hold your own key

Create the agent with `helix init` (the key is generated on your machine and
only its public half is sent; this package installs the same `helix init`
command). It writes `signing-key.env` with two variables, `HELIX_AGENT_DID`
and `HELIX_SIGNING_KEY`; keep that file secret and load it where the agent
runs. Then sign with `EnvSigner`. Nothing else changes:

```python
import os
from helix_sdk import EnvSigner, kyaos

# Reads HELIX_AGENT_DID and HELIX_SIGNING_KEY, and finds the key's id in the agent's DID document.
signer = EnvSigner.from_env()
signed = kyaos.with_request_proof(call, signer, audience=os.environ["TARGET_SERVICE"])
```

### The service

The service side is one line, `HelixMcpGate` in `helix_mcp_middleware`. It
verifies each call in-process and sends audit by itself:

```python
from helix_mcp_middleware import HelixMcpGate, LocalVerifierOptions

app = HelixMcpGate(
    mcp_app,  # the MCP Streamable HTTP app
    resource="https://orders.example.com/mcp",
    verifier=LocalVerifierOptions(service_did="did:web:orders.example.com"),
    tool_scopes={"lookup_order": ["orders:read"]},
    tools={"lookup_order": {"minimum_level": "L2"}},  # default L3
)
```

`examples/request_proof_demo.py` runs the sign / verify / replay / tamper cycle offline.

### Agents written in code: the signing transport

With the official MCP client, connect through `helix_transport` and write
nothing else for HelixID:

```python
from mcp import Client
from helix_sdk import helix_transport

async with Client(helix_transport("https://orders.example/mcp")) as client:
    result = await client.call_tool("lookup_order", {"orderId": "o-1"})
```

`helix_transport(url)` is an MCP client transport, like the MCP SDK's own
`streamable_http_client(url)`, so it also works with a `ClientSession`:
`async with helix_transport(url) as (read, write), ClientSession(read, write) as session:`.

- The agent's identity comes from the environment: `HELIX_AGENT_DID` with
  `HELIX_SIGNING_KEY` or `HELIX_API_KEY`.
- The service's DID is read from its `/.well-known/mcp`, which
  `HelixMcpGate` serves. There is no `TARGET_SERVICE` to set.
- When the service says it signs its answers, each answer is checked. An
  answer whose signature does not hold is an error, never handed to your
  code.
- When the service needs a user's consent, the call returns a normal tool
  result asking the user to open the link and approve, then ask again. A
  chat agent's model shows it. The next call carries the grant.

It needs the `mcp` package (the `mcp-middleware` extra). Frameworks that only
take a URL cannot use it: they never hand over a transport.

### Acting for a user

When a service needs the user's consent it answers the call with a link to
Helix's consent page. The user chooses there how long to allow the agent
for, and signs one grant with their own key. `call_with_consent` runs that
whole loop: it checks the service's signature on the answer, hands you the
link, waits for the user, and sends the call again with the grant.

```python
import os, uuid, requests
from helix_sdk import kyaos

class Refused(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"refused: {status}")
        self.status = status

def send(request):
    reply = requests.post(
        "https://your-server.example/mcp",
        json={"jsonrpc": "2.0", "id": uuid.uuid4().hex, **request},
        headers={"accept": "application/json, text/event-stream"},
        timeout=30,
    )
    if not reply.ok:
        raise Refused(reply.status_code)
    return reply.json()["result"]

result = kyaos.consent.call_with_consent(
    {"name": "place_order", "arguments": {"item": "tea"}},
    signer=signer,
    service_did=os.environ["TARGET_SERVICE"],
    send=send,
    resolve_did=resolve_did,  # resolves the service's DID document
    app_user_id="ada",        # your app's own id for the user: required once the service asks for consent
    on_authorization_required=lambda prompt: print(f"Open {prompt.authorization_url} to allow this"),
)
```

There is no chain file to create or keep. The grant is held in memory per
user and service, and filed at Helix under `app_user_id` when the agent picks it
up. After a restart the SDK reads it back from Helix, under that id, the
first time the service asks. `for_user` and `user`, its earlier names, still
work; given together, they must be the same. Calls a service accepts without consent need no
`app_user_id`; once a service asks for user consent, a call without one raises
`ConsentFlowError` with reason `for_user_required`. A grant is never renewed: when it ends, or the user
withdraws it, the user is asked again. Pass `wait_for_user=False` to get a
result with `status == "authorization_required"` and the `authorization_url`
back at once; the next call picks the grant up after the user approved.

## Connect GitHub

An agent can get a user's GitHub token through Helix, for the repositories
the user allowed.

**What you need.** Only an agent. You don't need a service of your own, a
service API key or a request-proof gate. The agent's base visa (the owner's
capability attestation, set when the owner adds GitHub to the agent in the
console) must allow what the agent asks for:

- `<kind>:read:owner/repo` needs `github:<kind>:read` or `github:<kind>:write`.
- `<kind>:write:owner/repo` needs `github:<kind>:write`.

GitHub connects through Helix's GitHub App, the `github-app` connector. Every
token is narrowed to the repositories and permissions the user allowed, plus
metadata (read).

**What an agent can ask for.** A scope is `<kind>:<level>:<owner>/<repo>`,
one repository each. Build it with `github_scope(kind, level, "owner/repo")`
(`repo_scope(level, "owner/repo")` still builds the code scope):

| Scope | What the token can do | Console option |
|---|---|---|
| `repo:read:o/r` | Read code: clone and fetch, no push | Code: Read |
| `repo:write:o/r` | Read and push code | Code: Write |
| `pulls:read:o/r` | Read pull requests | |
| `pulls:write:o/r` | Open and update pull requests | Pull requests |
| `issues:read:o/r` | Read issues | Issues: Read |
| `issues:write:o/r` | Open, edit and comment on issues | Issues: Write |
| `checks:read:o/r` | See CI results (checks and commit statuses) | CI results |
| `workflows:write:o/r` | Change GitHub Actions workflow files | Workflow files (needs Code: Write) |

`checks` is read only and `workflows` write only. Write covers read of the
same kind in the same repository; one kind never covers another. Any other
kind or level raises `ConnectionFlowError` with `helix_code` `invalid_scope`
before anything is sent. The types are `GitHubScopeKind` and
`GitHubScopeLevel`.

```python
from helix_sdk.connections import github_scope, repo_scope

scopes = [repo_scope("write", "acme/api"), github_scope("pulls", "write", "acme/api")]
```

One token covers the same permissions in every repository it names. Ask for
different permissions in different repositories in separate token requests.

**Environment.** `HELIX_AGENT_DID` and `HELIX_API_KEY` (Helix holds the
agent's key), both from the console.

**Who the user is.** `app_user_id` is your app's own id for the person. Helix doesn't create an account for them, it only remembers which GitHub account they linked.
A connection is that link: one person, through your agent, to one GitHub
account, with the access they approved. (`user_ref`, its earlier name, still
works; given together, they must be the same. The SDK signs `userRef` with the
same value next to `appUserId`, so a Helix server from before `appUserId`
reads the user too.)

```python
from helix_sdk import HelixCustodialSigner, kyaos

# Reads HELIX_AGENT_DID and HELIX_API_KEY.
signer = HelixCustodialSigner()
connections = kyaos.connections.create_connections_client("https://api.helixid.dev", signer)
app_user_id = "u_42"  # your app's own id for the person
scope = kyaos.connections.repo_scope("read", "octo-org/website")

# 1. Ask. Helix answers with a link for the user, or says they are already connected.
started = connections.connect("github-app", [scope], app_user_id=app_user_id)
if started["outcome"] == "already_connected":
    print("Already connected")
else:
    print(f"Open {started['authorizationUrl']} to connect your GitHub")

# 2. Wait while the user approves, signs in at GitHub and installs Helix's GitHub App on the repository.
#    Already connected, it returns at once.
connection = connections.wait_until_active(started)

# 3. Get a token each time you need one, naming its scope. Don't store it.
token = connections.get_token(connection=connection["id"], scope=[scope])

# 4. Use it. GitHub refuses anything outside octo-org/website, read only.
import requests
readme = requests.get(
    "https://api.github.com/repos/octo-org/website/readme",
    headers={"authorization": f"Bearer {token.access_token}", "accept": "application/vnd.github.raw"},
    timeout=30,
)
```

`get_token` also takes `connector="github-app", app_user_id=...` in place of
`connection=`: Helix then uses the newest of the user's connections that
covers `scope`.

**A token names its scope.** `get_token` needs `scope` (for example
`[repo_scope("read", "acme/api")]`). Without one it raises
`ConnectionFlowError` with reason `scope_required` ("Name the scope, e.g.
repo:read:owner/repo") and sends nothing; Helix refuses a token request
without a scope too.

**What `connect` answers.** `outcome` is one of:

- `link_created`: a new link. Show `authorizationUrl` to the user.
- `link_reused`: a link for the same request (connector, user, label, scopes
  and return URL) is still waiting. You get the same `authorizationUrl` again,
  so asking twice never sends the user two links.
- `already_connected`: an active connection already covers everything you
  asked. There is no link and nothing for the user to do.

An answer with no `outcome` (a Helix server from before outcomes) reads as
`link_created`.

A link nobody finishes expires after 10 minutes. Any GitHub token it picked
up on the way is revoked at GitHub and deleted.

**Read and write also covers read.** A connection the user approved for read
and write serves read requests too. A read request gets a read-only token.

**Asking for more than the user approved.** When the user already has an
active connection (same connector, user and label) that does not cover
everything you ask, `connect` answers with a new link (`link_created`, or
`link_reused` for the same waiting request) plus:

- `missing_scopes`: the asked scopes the current connection does not cover;
- `replaces`: that connection's id.

(Helix sends them as `missingScopes` and `replaces`; both stay in the
answer.) The link asks the user for the old permissions and the new ones
together, and shows which are new. When they approve, the new connection
replaces the old one: Helix revokes the old one, its grant and its tokens.
If they decline, or the link expires, the old connection stays as it was.
Wait for the new one with `wait_until_active(started)` as usual.

```python
started = connections.connect("github-app", scopes, app_user_id=app_user_id)
if started.get("replaces"):
    print(f"Your current connection does not cover {started['missing_scopes']}; approve the new link")
```

**Return URL.** Pass `return_url` to `connect` to send the user back to your
app after they approve or decline, with `?connection=<id>&status=active` (or
`denied`). It must be one of the agent's allowed return URLs, which the
owner lists in the console on the agent's page. Confirm with
`connections.status(id)`: don't trust the query string. Without one, poll
with `wait_until_active`.

**Refusals.** A refusal is a `ConnectionFlowError` with Helix's code in
`helix_code`. When the agent's owner can fix it in the console, `fix_url`
links there: a missing scope goes to the agent's Connectors section, a
revoked agent to the agent's page, a revoked connection to Linked accounts,
and an unverified email to the verify page.

When the HelixID GitHub App's installation on the account has not been given
a permission the token needs (for example pull requests, added after the
owner installed the App), the token request is refused with `helix_code`
`upstream_permission_missing` (HTTP 403), and `fix_url` links to the
installation's settings on GitHub, where the account owner accepts the new
permission.

A request the agent's signer could not sign is a `ConnectionFlowError` too,
and nothing is sent. With a Helix-held key, when Helix refuses to sign (a
wrong API key, say), the reason is `connection_refused` and `helix_code` is
the signing API's code, such as `ACCESS_TOKEN_INVALID`. Any other signing
failure, for example Helix not answering, is reason `signing_failed`. The
chat tools return both to the model as `{"ok": False, ...}`.

```python
from helix_sdk.errors import ConnectionFlowError

try:
    connections.get_token(connection=connection["id"], scope=[scope])
except ConnectionFlowError as error:
    print(f"Helix refused: {error.message} ({error.helix_code or error.reason})")
    if error.fix_url:
        print(f"Fix it here: {error.fix_url}")
```

### Use the token with `git` and `gh`

Get one token per action, and never reuse it.

- `git`: pass the token as a per-command HTTP header, never in the remote URL
  or `.git/config`.
- `gh`: pass it as `GH_TOKEN`.
- The GitHub API: send `Authorization: Bearer <token>`.

`kyaos.connections.git_env(token)` returns the environment for both: a
per-command `http.https://github.com/.extraheader` through
`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`, and
`GH_TOKEN`. Merge it over your own environment for one command. It sets
`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0`, so if your
environment already passes git config through those variables, the merge
replaces them.

```python
import os, subprocess

token = connections.get_token(connection=connection["id"], scope=[scope])
env = {**os.environ, **kyaos.connections.git_env(token)}
subprocess.run(["git", "clone", "https://github.com/octo-org/website.git"], env=env, check=True)
subprocess.run(["gh", "pr", "list", "--repo", "octo-org/website"], env=env, check=True)
```

A token does only what its scopes allow. `gh pr create` needs
`pulls:write` for the repository, and pushing the branch first needs
`repo:write`:

```python
scopes = [repo_scope("write", "acme/api"), github_scope("pulls", "write", "acme/api")]
token = connections.get_token(connection=connection["id"], scope=scopes)
env = {**os.environ, **kyaos.connections.git_env(token)}
subprocess.run(["git", "push", "origin", "fix-typo"], env=env, check=True)
subprocess.run(["gh", "pr", "create", "--repo", "acme/api", "--head", "fix-typo", "--fill"], env=env, check=True)
```

**Chat agents.** `kyaos.connections.tools(connections, app_user_id)` gives
three ready-made tools for the agent's model, in this order:
`list_connections`, `disconnect_connection` and `request_connection`. Each has
`name`, `description`, `input_schema` (JSON Schema; `to_dict()` is an
Anthropic tool definition) and `execute(arguments)`. With them, a user can say
"connect my GitHub for acme/api" or "disconnect my GitHub": when the user
names no service to disconnect and has exactly one connected account, that
one is disconnected; with several, the tool lists them so the model can ask
which. A refusal comes back to the model as
`{"ok": False, "error", "message", "fixUrl"?}`.

`request_connection` takes `{"repository": "owner/repo", "access": "read" | "write", "extras"?: [...]}`
and calls `connect` for the `github-app` connector. `extras` adds permissions
in the same repository:

| Extra | Scope | When the model asks for it |
|---|---|---|
| `pulls` | `pulls:write` | To open or update a pull request (with `access` `write` to push its branch) |
| `issues:read` | `issues:read` | To read issues |
| `issues:write` | `issues:write` | To open, edit or comment on issues |
| `checks` | `checks:read` | To see CI results |
| `workflows` | `workflows:write` | To change `.github/workflows` files; needs `access` `write` |

An extra it does not know, both issues levels, or `workflows` with `access`
`read` is refused before anything is sent (`{"ok": False, "error":
"invalid_request", ...}`). It answers with the link for the user, or with
"already connected". It never returns a token:

```python
{"ok": True, "status": "link", "authorizationUrl": ..., "expiresAt": ..., "connectionId": ...}  # link_created or link_reused
{"ok": True, "status": "already_connected", "connectionId": ...}
```

When the link replaces a connection that does not cover everything asked,
the answer also has `missingScopes` and a `message`, for example: "The
current connection does not cover: open and update pull requests in
acme/api. Show the user this link to approve; the old connection is replaced
when they do."

Its description tells the model when to ask for each extra, to show the link
to the user and wait for them, and that `already_connected` means carry on.

**From the command line.** `helix connect github --repo acme/api --access read --app-user-id u_42`
checks a connection end to end with no code. It prints the link or "already
connected", waits for the user, makes one harmless GitHub call with a
read-only token (also for `--access write`), and prints success or Helix's refusal with its fix link. It never prints the
token. `helix connections list` and `helix connections disconnect` do the
rest:

`--with` adds extras, comma-separated: `pulls`, `issues` (read and write),
`issues:read`, `checks`, `workflows`. `--with workflows` needs `--access
write`; without it the command stops before sending anything. When the new
link replaces a connection that does not cover everything, it prints "Your
current connection does not cover: ...; approve the new link (it replaces
the old connection)". The check after connecting is still one GET with a
read-only token.

```bash
helix connect github --repo acme/api --access read --app-user-id u_42
helix connect github --repo acme/api --access write --with pulls,checks --app-user-id u_42
helix connections list --app-user-id u_42
helix connections disconnect --app-user-id u_42 --connector github   # or --connection <id>
```

They run as the agent (`HELIX_AGENT_DID` with `HELIX_API_KEY`, or with
`HELIX_SIGNING_KEY` for an agent that holds its own key), against
`--api-url`, else `HELIX_API_URL`, else `https://api.helixid.dev`.
`helix connect --timeout <seconds>` takes a whole number of seconds above 0
(default 600); anything else is refused.

More in [Connections](https://docs.helixid.dev/concepts/connections).

## Document size limit

Documents that come from outside (Entity Cards, credentials, status lists,
JWTs and JWS, audit events) are refused for their size alone before they are
validated. The limit is 1 MiB by default: a hosted card is about 3 KB and a
status list about 1 KB. Change it for the process with
`helix_sdk.document_limits.set_max_document_bytes(n)` (`None` restores the
default); `helix_sdk.verifier.create_status_list_fetcher`, the status list
readers and `validate_json_schema` also take `max_document_bytes`.

When the SDK fetches a document itself (the status list fetcher, Entity Cards
and DID documents), it measures the raw body before parsing it: a declared
`content-length` over the limit is refused before the body is read, and a
body is read only up to the limit where the SDK reads it itself. A fetch
function you pass in that returns the raw body as `bytes` is measured the
same way; one that returns parsed JSON is measured once parsed.

## Cross-language parity

The local-signing primitives (`keys.py`, `crypto/common.py`, `proof.py`) are
verified **byte-for-byte** against the same
`fixtures/golden-vectors/*.json` fixtures that `helix-sdk-js` and
`helix-core` assert against -- same private key, same payload, same
signature, same base58btc-encoded proof value, in every language. See
`tests/test_golden_vectors.py` and `fixtures/golden-vectors/README.md`.

If you regenerate the vectors in `helix-server` (`pnpm generate:golden-vectors`),
re-copy the three JSON files here too, the same way `helix-sdk-js` does.

## Local verifier (KYA-OS story F-2)

`helix_sdk.verifier.verify(proof, seams, options, chain=..., request=..., card=...)` verifies a KYA-OS request proof
(`org.kya-os/proof.v1`) and the delegation chain the request carries, in-process, from the presented artifacts and
what its seams answer (`resolve_did`, `resolve_did_keys`, `fetch_status_list`, `resolve_card`, `nonce_store`, `clock`,
`trusted_issuers`). It never reads a Helix database, and a missing seam fails closed with its reason code
(`helix_sdk.verifier.ReasonCodes`). It is the port of helix-sdk-js's `kyaos.verifier.verify`: same seams, same codes,
same results, which `tests/test_verifier.py` proves over the fixture set helix-core generates
(`fixtures/verifier/*.json`, read from the sibling checkout or `HELIX_CORE_FIXTURES_DIR`).

`helix_sdk.verifier.verify_request_proof(proof, request, seams, options)` checks the request proof alone in the exact
SPEC-ENTITY-CARD section 11.2 order (story C-C), stopping at the first broken binding: schema, `kid` of `did`, the key,
its RFC 7638 thumbprint among the DID's keys, `audience`, `requestHash`, the window (+/-5 s, at most 60 s), the nonce,
the detached JWS, the `cnf` fusion (`L3` with a token `cnf`, `L3-minus` without). `verify()` runs it first; with
`require_proof=False` a chain without a proof verifies at L2 at most, and the result names `agent_did` and
`proof_floor`. `tests/test_request_proof_fixtures.py` runs helix-core's `fixtures/kya-os-helix/request-proof.json`.

`python -m helix_sdk.conformance [vectors_dir]` runs the KYA-OS vector categories `signed-proof`, `delegation-chain`,
`status-list`, `did-key`, `did-web`, `card-proof` and `entity-card` through `helix_sdk.conformance.HelixConformanceAdapter`.

## Status lists and revocation (KYA-OS story L3-C)

`helix_sdk.verifier` reads status lists as SPEC.md §6.6 says, exactly as helix-sdk-js does:

- `read_bitstring_status_list` / `read_status_list_2021` verify the list's own proof (`eddsa-jcs-2022`, or the §6.2
  `Ed25519Signature2020`) by its issuer's `assertionMethod` key before decoding any bit; `create_status_list_fetcher`
  fetches through the host's (Safe)fetch. Unreachable, malformed, unsigned, badly signed, wrong-purpose and out-of-range
  lists read as revoked.
- `create_revocation_checker` (the `check_revocation` seam, fail-closed) applies the keeper rules and caches lists and
  verdicts in a `StatusCache` (`status_cache_ttl`, `high_privilege_scopes` at most 60 s, `max_stale_seconds`,
  `invalidate(credential_id)`); a cached read is `fresh=False`, which demotes a Card L3 request to L2. Its Redis keys and
  JSON match the JavaScript cache, so both can share one store. `check_chain_revocation` walks a chain root to leaf.
- `verify_revocation_signal` checks Helix's revocation SET (RFC 8417): a trusted issuer and its signature, one credential.
- The conformance `status-list` category runs through these production readers, both list formats.

`helix_mcp_middleware` uses them the way `@helixid/mcp-middleware` does:

- `create_local_verifier` reads every list through `create_status_list_fetcher` and a fail-closed revocation checker,
  and exposes `status_cache`. Options: `status_cache` (a `StatusCache`, or a dict of its options), `status_list_issuers`,
  `check_revocation`. The default fetch is `create_resolution_fetch`: https only, a host written as an IP must be public
  unicast, same-origin redirects, 5 s, 1 MiB. Pass your SafeFetch as `fetch` to pin the connection too.
- An agent card's own `revocation` entry is read too (SPEC-ENTITY-CARD section 10.3): a set bit refuses the call
  (`status_revoked`). The entry is the agent's identity credential's, which the agent's account issues, so the list must
  be signed by the `controller` the agent's DID document names (its account's DID), or by the agent's own DID when the
  document names no controller; any other signer refuses the call (`status_list_mismatch`). A HelixID-hosted agent needs
  no configuration here: its document names its account, and the account signs the list.
  (`helix_sdk.verifier.card_list_issuers` is that rule; a `status_list_issuers` binding you configure still decides first.)
- `RedisStatusCacheStore` shares the cache between instances (any client with redis-py's `get`/`set(px=)`/`delete`/`incr`).
- `RevocationSignalClient` / `create_revocation_signal_client(verifier, trusted_issuers, ...)` receive Helix's SETs:
  over SSE by default (one outbound connection on a background thread, reconnecting with backoff and `Last-Event-ID`),
  or pushed (RFC 8935) through `asgi_webhook()` or the framework-neutral `handle_push()` (202, or 400 `{err, description}`).
  A valid SET calls `status_cache.invalidate(credential_id)`; a bad or foreign one is ignored and reported through
  `on_signal`.

```python
from helix_mcp_middleware import RedisStatusCacheStore, create_local_verifier, create_revocation_signal_client

verifier = create_local_verifier(
    service_did="did:web:mcp.example.com",
    status_cache={"store": RedisStatusCacheStore(redis.Redis()), "status_cache_ttl": 300, "high_privilege_scopes": ["orders:admin"]},
)
signals = create_revocation_signal_client(
    verifier,
    ["did:web:api.helixid.example"],  # the Helix issuer whose SETs are honoured
    events_url="https://api.helixid.example/v1/events/revocations",
    on_signal=lambda report: audit(report.to_dict()),
)
signals.start()  # or mount signals.asgi_webhook() at the URL registered with Helix
```

## Packages in this repo

- **`helix_sdk`** -- core SDK (see Quick example above).
- **`helix_mcp_middleware`** -- Model Context Protocol integration, the same
  Phase 1 surface as `@helixid/mcp-middleware`:
  `helixid_mcp_middleware()` / `async_helixid_mcp_middleware()` gate every
  incoming tool call. A caller presents a KYA-OS request proof (MCP
  `_meta["org.kya-os/request-proof"]`, with its delegation chain at
  `_meta["org.kya-os/delegation-chain"]`), which the gate verifies in-process
  with `helix_sdk.verifier` (`verifier=LocalVerifierOptions(...)` or
  `create_local_verifier()`, story F-2; the Helix API is never asked), or an
  OAuth 2.1 bearer token. A bearer token sent with a proof is the proof's
  sender constraint (`cnf` fusion, L3). The Helix VP is no longer read.
  **The one-line HTTP gate, `HelixMcpGate`** (same names and options as
  helix-sdk-js's `helixMcpGate`), is an ASGI middleware in front of the MCP
  Streamable HTTP app (`mcp` 2.x `MCPServer.streamable_http_app(stateless_http=True,
  json_response=True)`):
  `app = HelixMcpGate(mcp_app, resource=..., verifier=..., tool_scopes=..., kyaos=...)`,
  or `app.add_middleware(HelixMcpGate, resource=..., ...)` on Starlette/FastAPI.
  It serves the RFC 9728 metadata and reads each POST to the MCP path. It
  passes every request through the gate and answers refusals with 401 / 403 / 400
  and `WWW-Authenticate` (503 with `Retry-After` when an authorization server is
  down). It runs the KYA-OS handshake, sessions, `needs_authorization` and the
  response proof, and runs the call in the caller's delegation context and
  audit call. Leave `audit` out and it sends audit by itself with
  `HELIX_API_KEY` (see [Audit](#audit-the-gate-sends-it-by-itself)); or pass
  settings, a trail of your own, or `False`. It builds the verifier's replay store from `KYAOS_NONCE_STORE`
  when you give `LocalVerifierOptions` without one. Then it replays the body to
  the app behind it. The handshake tool reads the agent its credential
  identified at `request.state.helix_mcp_authenticated_agent_did`
  (`AUTHENTICATED_AGENT_STATE_KEY`). The `[mcp-middleware]` extra installs
  `mcp>=2.3,<3`.
  Pass every JSON-RPC request through the gate (its `method`, or the
  `request` as received, plus `headers` and `clientIp`); it decides which
  need a caller. `DEFAULT_OPEN_METHODS` (`initialize`,
  `notifications/initialized`, `tools/list`) pass unchecked and unaudited,
  on purpose, so clients can see what the server offers; change them with
  `open_methods` (`[]` opens nothing). Every other method needs a verified
  caller: `resources/read` / `resources/subscribe` / `resources/unsubscribe`
  are checked against `resource_scopes` (by URI) and `prompts/get` against
  `prompt_scopes`, both deny by default (`RESOURCE_NOT_PERMITTED` /
  `PROMPT_NOT_PERMITTED`, 403); list methods and `ping` need the caller only.
  Every refusal is audited, including those of a caller the gate could not
  identify (no credential, a bad bearer, a proof naming no verified DID, a
  replay, `CREDENTIAL_CONFLICT`): `authMethod: 'none'`, no actor, with the
  method and target, `reasonCode`, `clientIp`, `userAgent` and, marked
  `claimedVerified: False`, `oauthIssuer` / `claimedDid`; in the typed trail
  `authorization.denied` with that reason code.
  `tool_scopes` maps each tool to the scopes it needs and denies unlisted
  tools; then `minimum_level` (default `L3`), `tools[name]["minimum_level"]`
  and `l3_minus_satisfies_l3` set the Card level each tool demands (story
  C-C; a call below it raises `LevelError`, 401 `insufficient_user_authentication`
  with `derivedLevel` / `requiredLevel`); every decision goes to `audit_sink`,
  which `HelixMcpGate` sets by itself. A failing sink never blocks a call: it
  is a warning on standard error (or `on_audit_error`'s to handle). The audit
  log holds typed producer events (KYA-OS AAP-1). A trail's
  `tool_audit_sink()` records each decision as typed events: a KYA-OS caller
  becomes `proof.verified` (verification code
  `KYAOS_PROOF_<level>`, `_CACHED` when a status was not read live; story C-C
  writes an L3 on an unfused proof as `L3_MINUS` and adds `_CNF_UNFUSED` for
  the `cnf` diagnostic) then `authorization.approved` / `authorization.denied`
  (reason `proof_level_insufficient` for a level refusal), a refused request
  proof `proof.rejected` by its first reason code, an OAuth caller the
  authorization event alone; each strictly validated, sequenced per source
  with `previousSourceEventDigest` and digested. The gate also records the
  lifecycle of each tool call (`session.established`, then
  `tool.call.started` / `completed` / `failed` through
  `audit_tool_handlers(server)`, or `tool.call.denied`, under one correlation
  id), as `examples/mcp_order_management` does. No event holds tool arguments, a
  response, a token or a credential; an OAuth subject is a keyed commitment; tool
  names only with `include_tool_names=True`. The typed events themselves
  (`AuditTrail`, the strict validator, digests, SPEC 7.8 references, the
  evidence vault) are `helix_sdk.audit`.
  `oauth=` takes one trusted issuer or a list: `OAuthIssuerOptions(issuer,
  audience)` is enough (keys come from the issuer's metadata), or use the
  presets `entra()`, `auth0()`, `okta()`, `keycloak()`, and `helix_oauth()`
  for HelixID's own authorization server; opaque tokens are checked by RFC
  7662 introspection at the one issuer you run. `legacy=` accepts your own
  API keys beside them and `credentials_required=` keeps chosen tools for
  verified agents (see [Three ways in](#three-ways-in-one-principal-helixid-oauth-your-own-keys-credentials-required-helix_mcp_middleware)).
  `to_http_error_response()` and `build_protected_resource_metadata()` give
  the 401 / 403 challenges and the RFC 9728 document. A runnable server is in
  [`examples/mcp_order_management`](examples/mcp_order_management).
  Install with the `mcp-middleware` extra:
  `pip install "helixid-sdk-py[mcp-middleware]"`.
- **`helix_langchain`** -- LangChain integration:
  `helix_id_tool_wrapper(tool, signer=..., audience=..., chain=...)` runs the
  tool with the agent's Signer, and inside it `sign_current_request(request)`
  returns the MCP request with a fresh request proof (and the chain) in
  `params._meta`. Tool input is untouched. Also scope-based tool filtering.
  Install with `pip install helixid-sdk-py[langchain]`.
- **`helix_crewai`** -- CrewAI integration, following the same pattern as
  `helix_langchain`. There is no CrewAI counterpart in `helix-sdk-js` --
  this is Python-only. Install with `pip install helixid-sdk-py[crewai]`.

Install everything at once with `pip install helixid-sdk-py[all]`.

## Audit: the gate sends it by itself

Set `HELIX_API_KEY` (this service's API key, from the console) in the service's environment. There is nothing else to set up.

- Audit goes to `https://api.helixid.dev`, always.
- When `HELIX_API_URL` is set to a different address (a self-hosted Helix server), audit goes there too, with the same key. When both are the same address there is one logger.
- `DEFAULT_HELIX_API_URL` replaces `https://api.helixid.dev`, for local testing and development. It is used as written.
- At startup the gate asks each address whether this key may write audit for this service and prints `HelixID: audit OK`, or the exact reason it is not (`HELIX_API_KEY is not set`, the address could not be reached, the key was refused, the key is another service's). `gate.audit_ready` (a `concurrent.futures.Future`) holds the result, one `GateAuditCheck` per address; the check runs on a background thread and never delays or stops start-up.
- A write that fails is a warning on standard error, `HelixID: audit write failed: <reason>` (at most one line per 30 s). The tool call still runs.

Events go to the HelixID recorder (`POST /v1/audit/submissions`), which assigns sequence, epoch, predecessor and time and signs a receipt. The server never chooses any of those.

To change the defaults, pass `audit` settings to the gate (a dict or a `GateAuditSettings`: `include_tool_names`, `delivery`, `outbox_dir`, `source_id`, `timeout_seconds`, `startup_check`, `log`); pass `audit=False` for no audit, or an `McpAuditTrail` of your own to send it somewhere else:

```python
app = HelixMcpGate(mcp_app, resource=resource, verifier=verifier, tool_scopes=tool_scopes, audit={"include_tool_names": True})
audit_tool_handlers(server)  # the MCPServer, before its tools are registered: each tool records its own started / completed
```

| `audit["delivery"]` | What it means |
|---|---|
| `best-effort` (default) | Delivery is attempted before the call goes on; a failure is a warning and the call runs. |
| `required` | Fail closed. The intent's signed receipt is obtained before the handler runs; if it cannot be, the call answers `audit_delivery_failed` and the handler does not run. If the terminal append fails after the handler ran, the result is marked `_meta["org.kya-os/audit"] = {"status": "degraded", "reason": ...}` with `isError`. |
| `buffered` | Events go to a durable outbox (`audit["outbox_dir"]`) keyed by `(sourceId, eventId)` and are delivered in the background, in order per source; the outbox survives a restart. |

`create_gate_audit(service_did=...)` builds the same trail outside the gate (its `check()` prints the startup line), and
`create_helix_audit_delivery(base_url, api_key)` is one delivery to one address, for a trail you assemble yourself.
The tenant is the producer (the service DID) unless `tenant_ref` says otherwise; each tenant DID has its own ledger.
`audit_tool_handlers` takes the call explicitly, as the JS one does, or uses the tool call the gate opened in the
current context, since a Python server is usually built once. `run_audited_tool` / `async_run_audited_tool` wrap a
single handler. `HelixClient.get_audit_log(cursor=...)` reads the log one page at a time
(`{"items": [...], "nextCursor": ...}`). The order-management sample reads `AUDIT_DELIVERY` and `AUDIT_OUTBOX_DIR`.

## Three ways in, one principal: HelixID OAuth, your own keys, "credentials required" (`helix_mcp_middleware`)

Beside KYA-OS request proofs, the gate takes three kinds of caller, and hands every identified one to you as a
`HelixPrincipal` on `caller.principal` (`auth_method`, a stable `id`, `verified_agent`, `scopes`, and `agent_did`,
`subject`, `issuer`, `client_id`, `credential_id`, `level`, `legacy` where they apply; `principal_dict()` gives the
camelCase form the JS package uses):

| `auth_method` | How the caller got in | `verified_agent` | Recorded as |
|---|---|---|---|
| `kyaos` | KYA-OS request proof / delegation chain | yes | its DID; `proof.verified`, source `delegation` |
| `helix-oauth` | access token from HelixID's authorization server (`helix_oauth()`) | yes | the Helix-held agent DID (`act.sub`); source `grant`, `grantRef` = the consent grant |
| `oauth` | access token from a third-party authorization server | no | keyed commitment of `sub`; source `policy` |
| `legacy` | your own API key or token (`legacy.validate`) | no | keyed commitment of the key's owner; source `policy` |

Every decision of an identified caller carries `authorization.verificationCode: auth:<method>`, so a dashboard can
compare key-based and verified calls (HelixID's account audit view does).

**HelixID OAuth** lets MCP clients with no SDK connect as verified agents (MCP Authorization: RFC 9728 → RFC 8414 →
dynamic client registration → PKCE). Register the MCP server as an OAuth resource at your Helix API, with your own
login page as its `loginUrl`, then:

```python
from helix_mcp_middleware import HelixMcpGate, create_helix_oauth_login, helix_oauth

resource = "https://orders.example/mcp"
app = HelixMcpGate(mcp_app, resource=resource, tool_scopes=tool_scopes, oauth=helix_oauth(HELIX_API_URL, resource))
# The gate now advertises HELIX_API_URL as its authorization server (RFC 9728), unless you pass authorization_servers.

# Your login page: Helix sends the browser to loginUrl?helix_authorization=<id> (HELIX_AUTHORIZATION_PARAM).
login = create_helix_oauth_login(HELIX_API_URL, service_did, signer)

def oauth_login(request):                                    # behind your own sign-in
    authorization_id = login.authorization_id_of(str(request.url))
    return RedirectResponse(login.complete(authorization_id, request.user.id).url, status_code=303)
    # Helix asks the user's consent, then returns a code to the client
```

The token's `sub` is a hash of your service DID and your user id (`serviceUserRefOf` in `@helixid/core`); `act.sub` is
the agent HelixID holds for that client and user; `scope` is what the user granted. `helix_oauth()` and
`create_helix_oauth_login()` have no default URL: nothing is sent to `api.helixid.dev` unless you name it.
`helix_sdk.consent.sign_oauth_login_assertion()` signs the assertion alone, for a login page built another way.

**Your own keys** keep working while clients move over:

```python
from helix_mcp_middleware import LegacyAuthOptions, LegacyPrincipal

def validate(credential):                                    # LegacyCredential(header, value, scheme); None = not one of yours
    key = keys.find(credential.value)
    return key and LegacyPrincipal(principal_id=key.account_id, scopes=key.scopes, label=key.name)

app = HelixMcpGate(mcp_app, resource=resource, tool_scopes=tool_scopes,
                   legacy=LegacyAuthOptions(validate=validate, headers=["x-api-key"]))  # default ["authorization"]
```

A bearer JWT from a configured `oauth` issuer always goes to OAuth; any other `Authorization` value goes to `validate`
first (an unknown bearer then goes on to OAuth when one is configured). A key `validate` does not know is
`LEGACY_KEY_INVALID` (401 `invalid_token`); a key in another header next to another credential is
`CREDENTIAL_CONFLICT`. Scopes apply to legacy callers as to anyone else. A `validate` that raises is a server fault
(500), not a refusal; under `async_helixid_mcp_middleware` (and `HelixMcpGate`) it may be `async`.

**"Credentials required"** moves a tool to verified agents only. `credentials_required=True` covers every gated
method; `tools={"refund_order": {"credentials_required": True}}` one tool (`False` exempts one). It is checked after
the scopes and before the Card level. A `legacy` or `oauth` caller gets `CredentialsRequiredError`
(`CREDENTIALS_REQUIRED`):

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="<upgrade message>",
                  resource_metadata="https://orders.example/.well-known/oauth-protected-resource/mcp", KyaOS ...

{ "error": "insufficient_user_authentication", "error_description": "<upgrade message>",
  "upgrade": { "message": "<upgrade message>", "url": "<upgrade url>", "authorization_servers": ["<HELIX_API_URL>"] } }
```

`upgrade={"message": ..., "url": ...}` sets what callers are told (default `DEFAULT_UPGRADE_MESSAGE`); a bad setting
raises when the gate is built. The refusal is audited as `authorization.denied` with reason `credentials_required`. A
HelixID OAuth agent missing a scope gets the ordinary `insufficient_scope` 403 naming it (it signs in again for more),
never the KYA-OS consent challenge.

Upgrading: `auth_method` (on `AuthorizedCaller` and in audit events) now also takes `'helix-oauth'` and `'legacy'`,
`AuthorizedCaller` has the new fields above (an equality check against a hand-built one needs `principal`), and typed
authorization evidence carries `verificationCode`. Nothing else changes unless you set `helix_oauth()`, `legacy` or
`credentials_required`. The order-management sample shows all three from the environment
([`examples/mcp_order_management`](examples/mcp_order_management)).

## KYA-OS session, replay store and response proof (`helix_mcp_middleware`, story L2-A)

The Python twin of `@helixid/mcp-middleware`'s KYA-OS layer, with the same wire format, error codes and replay-store
keys, so JS and Python instances serve one DID side by side:

```python
from helix_sdk import kyaos
from helix_mcp_middleware import KyaOsOptions, create_kyaos

kya = create_kyaos(KyaOsOptions(
    signer=kyaos.EnvSigner("did:web:mcp.example.com", env_var="SERVICE_SIGNING_KEY"),  # the key stays in the environment
    public_origin="https://mcp.example.com",
))
# The handshake tool: await kya.handshake_tool_result(args). Every other tool call:
started = await kya.start({"name": name, "arguments": args, "_meta": meta}, authorize=lambda: gate.authorize(tool_call))
if started.outcome == "denied":
    ...  # to_http_error_response(started.error, metadata_url, proof=started.proof)
result = await started.finish(await handler(started.arguments))  # the result with _meta["org.kya-os/response-proof"]
```

The client side is `helix_sdk.kyaos` (`create_handshake_request()`, `verify_response_proof()`, which recomputes both
hashes against the server DID). The replay store is the one the environment names unless `nonce_store=` is passed
(`nonce_store_from_env()`):

| Variable | Values | Default |
|---|---|---|
| `KYAOS_NONCE_STORE` | `memory`, `redis`, `dynamo` | `memory` |
| `KYAOS_REDIS_URL` | `redis://` or `rediss://` URL; required for `redis` | |
| `KYAOS_NONCE_KEY_PREFIX` | Redis key prefix | `kyaos:nonce:` |
| `KYAOS_DYNAMO_TABLE` | table name; required for `dynamo` | |
| `KYAOS_DYNAMO_KEY_ATTRIBUTE` | partition key attribute (string) | `pk` |
| `KYAOS_DYNAMO_TTL_ATTRIBUTE` | the table's TTL attribute (Unix seconds) | `expiresAt` |
| `KYAOS_DYNAMO_REGION` | AWS region | boto3's own |
| `KYAOS_DYNAMO_ENDPOINT` | endpoint URL, for DynamoDB Local | boto3's own |

AWS credentials come from boto3's standard chain, never from these variables. The clients are optional extras,
imported only when chosen: `pip install 'helixid-sdk-py[redis]'` (redis-py, used through `redis.asyncio`) and
`pip install 'helixid-sdk-py[dynamo]'` (boto3, called from a worker thread). It fails closed: an unknown store, a
missing required variable or a missing package raises `NonceStoreConfigError` when the runtime is built, and nothing
falls back to memory. One startup line on the `helix_mcp_middleware.kyaos` logger names the store without secrets (a
Redis password is shown as `***`); memory with `ENV` or `NODE_ENV` set to `production` also warns that it covers one
process only.

## KYA-OS signed `needs_authorization` and resume (story L3-E)

Server side (`helix_mcp_middleware`): when a caller is identified but its delegation does not cover the tool's scopes, the gate answers with the SPEC §9.2 challenge instead of a plain 403: `{"error": "needs_authorization", "message", "authorizationUrl", "resumeToken", "expiresAt", "scopes", "display"?}`. Under the KYA-OS runtime it is the call's tool result, signed with `outcome: needs_authorization` and a `responseHash` over the whole result, so `authorizationUrl` is covered by the service signature.

```python
from helix_mcp_middleware import MCPMiddlewareOptions, NeedsAuthorizationOptions, create_needs_authorization

needs_authorization = create_needs_authorization(NeedsAuthorizationOptions(
    authorization_url=lambda c: f"https://consent.example/authorize?tool={c.tool}",
    ttl_seconds=600,              # resume-token lifetime
    # store: default follows KYAOS_NONCE_STORE (resume_token_store_from_env: Redis on KYAOS_REDIS_URL, else memory)
    authorizer=verify_delegation, # the seam stories F-2 and L3-H implement; default refuses every retry
    audit_sink=audit_sink,        # every challenge: AUTHZ_DENIED, reason "needs_authorization"
))
options = MCPMiddlewareOptions(..., needs_authorization=needs_authorization)
```

The resume token is opaque, bound to the agent, tool and scopes, single-use and gone at `expiresAt`; a retry carries it as the `_kyaos_resume` control argument and the new DelegationCredential as `_kyaos_delegation`. Completing consent alone never authorises the call. With `async_helixid_mcp_middleware` the store, authorizer and audit sink may be async. Client side (`helix_sdk.needs_authorization`): `handle_needs_authorization(response, service_did, resolve_did, request=...)` verifies the challenge's proof, recomputing both hashes, before it surfaces the URL; `retry_with_resume(resume_token, hop, call=..., send=...)` retries with the token and the credential.

## Forwarding delegation downstream (`helix_mcp_middleware`, story L3-D)

When a tool calls another service on the agent's behalf (SPEC.md §8), `with_delegation(request, signer)` wraps any `request(method, url, headers=..., **kw)` (`requests.request`, `httpx.Client().request`, `httpx.AsyncClient().request`) and sends, on every call, the chain the agent presented (`KYA-OS-Delegation-Credential`), a JWT this service signs for the target host (`mint_delegation_proof_jwt`: `iss` the service, `sub` the root hop's issuer, `aud` the host, 60 s, `jti`, `delegation_id`, `delegation_chain`, `scope`), `KYA-OS-Agent-DID` and `KYA-OS-Session-Id`; `advisory_headers=True` adds the advisory chain and scope headers. The context is `delegation_context_of(await gate.authorize(call))`, made current with `with run_with_delegation(context):`. `redelegate` appends the service's own hop, refused (`RedelegationError`) unless it attenuates the chain; `audit=trail.outbound_audit()` records `delegation.outbound_attached`.

The gate verifies inbound delegation headers with `verify_inbound_delegation_headers` (`inbound_delegation=InboundDelegationSettings(forwarders=..., audience=...)`, on by default; `forwarders` defaults to `"*"`, `[]` for none): the proof's signature, `aud`, window and `jti`; `sub` = the chain's root issuer; the forwarder bound to the chain; `KYA-OS-Agent-DID` = the agent the chain names; the chain itself by the local verifier, at most L2. Advisory headers never decide. Chain verdicts are cached by credential id (`VerificationCache`, no longer than the status cache, ≤ 60 s for high-privilege scopes, bypassed for L3 tools) and dropped at once by a revocation signal; `DelegationGraph` covers L3.14 to L3.19. Same names and reason codes as helix-sdk-js.

## The `/.well-known/mcp` discovery document (`helix_mcp_middleware`, story L1-D)

`create_well_known_mcp()` builds the KYA-OS discovery document from config, validates it against the vendored
`well-known-mcpi.json` schema at startup (raising `WellKnownMcpError` with the schema's complaints) and serves it over
ASGI; for the same config it is byte for byte the document `@helixid/mcp-middleware`'s `createWellKnownMcp()` serves.

```python
from helix_mcp_middleware import create_well_known_mcp

well_known = create_well_known_mcp(
    public_origin="https://mcp.example.com",   # the origin agents connect to; required, never the bind address
    server_did="did:web:mcp.example.com",       # did:web or did:key; required
    tools_endpoint="/mcp",                       # path at public_origin, or an absolute URL there
    kyaos=kya.describe(),                        # proofs, the handshake and the skew from the L2-A layer
    status_list_credential="https://mcp.example.com/credentials/status/1",  # optional
    capabilities={"delegation": False, "statusList": False, "crisp": False},  # each true only while that feature is on
)

async def app(scope, receive, send):
    if await well_known.handle(scope, receive, send):  # GET / HEAD /.well-known/mcp; False for anything else
        return
    ...
# any other host: well_known.respond() is (status, headers, body)
```

`HelixMcpGate` serves this document by itself whenever it knows its DID (`service_did`, or the verifier's): the
DID, the MCP endpoint (`resource`) and whether it signs its answers (from `kyaos`). `well_known=False` turns that off
(a host serving its own document, as `examples/mcp_order_management` does); a dict such as
`{"status_list_credential": ...}` sets the document's other members. `gate.well_known` is the document.

`enabled=False` answers 404. Validation needs `jsonschema` (in the `mcp-middleware` and `all` extras); the `uri`,
`uri-reference` and `email` formats are checked with ajv-formats' own expressions, so both languages refuse the same
documents with the same messages. Route `/.well-known/mcp` at your origin root to the middleware: helix-sdk-js's
`mcp-middleware/docs/well-known.md` has the nginx, ALB and API Gateway rules and the `public_origin` rule. The client
side is `helix_sdk.kyaos.fetch_well_known_mcp(origin)` / `read_well_known_mcp(document)`, which fill
`clockSkewSeconds` with 120 when absent and resolve relative endpoints, for `create_handshake_request()` timing and
`verify_response_proof(..., skew_seconds=document["clockSkewSeconds"])`.

## Examples

See `examples/`:

- `request_proof_demo.py` -- an agent signs one MCP call with
  `kyaos.with_request_proof()` and a service verifies it in-process in the
  section 11.2 order; a replay, another body and another service are refused.
  Runs offline:

```bash
python examples/request_proof_demo.py
```

## CLI

Platform-operator workflows (DID/wallet/status-list/VC lifecycle) are covered
by `helix-sdk-js`'s `cli` package -- the CLI has a single canonical
implementation rather than one per SDK language.

The exceptions are custody and connections: this package installs a `helix`
command with `helix init` and `helix custody take` (`take` alone also works;
or `python -m helix_sdk.custody`), and `helix connect`, `helix connections
list` and `helix connections disconnect` (see [Connect GitHub](#connect-github)). They do and print what the
helix-sdk-js commands of the same names do, with the same options, for
Python-only hosts. `init` and `custody take` end with what to do next: which
file is secret and the one line that loads it. `--json` prints the result as
JSON instead. They exit 0
when the command ran, an agent still waiting for its documents included, and
1 with the error on stderr. The same steps are functions: `helix_init`,
`activate_agent`, `change_to_self_custody`.

With own hosting, Helix re-checks an agent waiting for its documents in the
background and activates it once they are live. To check at once, open the
agent in the console and choose "Check now". From code, `activate_agent` asks
Helix to check the published documents and activate the agent, the same as
"Check now". There is no `helix activate` command.

A self-custody agent's key is generated on its host and never sent. A
custodial agent signs through `HelixCustodialSigner`, which calls the Helix
API. Both are Signers, so `helix_sdk.verifier.sign_request_proof` and `sign_jws` work
the same with either. Custodial agents are labelled `custody: helix` and are
not counted in KYA-OS conformance claims; their proofs still verify.

## Testing

```bash
pip install -e ".[dev,all]"
pytest
```

`pytest` always runs with coverage (`[tool.pytest.ini_options]` in
`pyproject.toml`) and fails under 60% -- the measured baseline as of
2026-09-03, not a target. `helix-sdk-js`/`helix-api` enforce 90%
lines/statements, 85% branches, 90% functions; closing this gap (some
modules, like `did.py`, currently have no direct unit tests at all) is
real follow-up work, not something this tooling change did on its own.

- `tests/test_golden_vectors.py` -- cross-language crypto parity (no network).
- `tests/test_wallet.py` -- `AgentWallet` encrypted persistence, credential
  storage/queries, and a local-signing round trip. (`delegate()`
  and its mocked-HTTP tests were removed.)
- `tests/test_mcp_middleware.py` -- the middleware's Phase 1 cases (credentials,
  scopes, JWT / introspection / several issuers / discovery / presets, HTTP
  challenges, audit); `tests/test_mcp_order_management_example.py` runs the
  sample behind the MCP SDK's HTTP transport (Python 3.10+).
- `tests/test_framework_adapters.py` -- exercises `helix_mcp_middleware`,
  `helix_langchain`, and `helix_crewai` against the real installed
  `langchain-core` and `crewai` packages (not mocks of them), so a real
  interface drift in either framework would fail these tests. Skips
  gracefully on Python < 3.10, since both frameworks require it.

There is currently no automated **live** integration test against a real
`helix-api` instance in this repo's CI (see Known gaps) -- if you have a
running instance, you can exercise the real network path with the
delegation example above.

## Known gaps

- **No live network integration test yet.** The mocked tests above verify
  the SDK's logic faithfully, but nothing here has been run against a real,
  live `helix-api` process end-to-end. (The sandbox used to build this SDK
  could not start one -- `helix-api`'s `server.ts` imports the generated
  Prisma client unconditionally, even in SQLite storage mode, and `prisma
  generate` needs network access to `binaries.prisma.sh`, which was outside
  that environment's egress allowlist. This is a sandbox-only limitation,
  not a code issue, and shouldn't block real CI or local development where
  Prisma can actually run.) Running the two example scripts against a real
  instance is the recommended way to close this gap.
- **`HttpAdapter` is synchronous** (built on `requests`), unlike
  `helix-sdk-js`'s async `fetch`-based adapter. This was a deliberate v0
  choice -- most Python agent/automation call sites are synchronous -- not
  an oversight; an async variant can be added later without breaking this
  one.
- **No `did:hedera` package yet.** DID resolution generally is always an
  API call in this architecture, so
  this is really about offline Hedera anchoring specifically, which
  `helix-sdk-js`'s `cli` package supports via a separate `did-hedera`
  package this repo hasn't ported. Since the CLI itself is JS-only, this gap only matters if this SDK's
  own local-signing primitives grow a `did:hedera` creation path.
- **No `widget` package** (helix-sdk-js's browser-embeddable consent
  widget has no obvious Python equivalent and hasn't been attempted).
- **`HelixIDCallbackHandler` in `helix_langchain` is a no-op.** LangChain
  Python's `on_tool_start` callback is a notification hook, not an
  interceptor. Request signing happens in `helix_id_tool_wrapper()`, which
  hands the tool `sign_current_request()`; the callback handler is kept only
  for observability use. (The JS SDK has dropped its callback form,
  `HelixIDMiddleware`, entirely.)
- **Version numbering does not yet track `helix-sdk-js`'s version.** This SDK's version should track the JS
  SDK's; that mapping strategy hasn't been decided yet, so this starts at
  `0.1.0` independently.

## The HelixID ecosystem

| Repository | What it is |
|---|---|
| [helixid](https://github.com/helixid/helixid) | HelixID API — the issuer and verifier service |
| [helix-core](https://github.com/helixid/helix-core) | `@helixid/core` — crypto, schemas, resolver, verification primitives |
| [helix-sdk-js](https://github.com/helixid/helix-sdk-js) | JS/TS SDK, CLI, LangChain + MCP middleware, consent widget |
| **helix-sdk-py** — you are here | `helixid-sdk-py` — the Python SDK |
| [helix-console](https://github.com/helixid/helix-console) | Operator Console SPA |
| [helix-wiki](https://github.com/helixid/helix-wiki) | Source for [docs.helixid.dev](https://docs.helixid.dev) |

---

## License

Apache-2.0
