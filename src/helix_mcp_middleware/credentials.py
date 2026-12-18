"""Finds the caller's credential, ported from helix-sdk-js's
mcp-middleware/src/credentials.ts: a KYA-OS request proof (with the chain the
request carries) in ``_meta``, or an OAuth bearer token. A bearer token next to
a proof is the proof's sender constraint, fused through ``cnf.jkt`` (story C-C,
SPEC-ENTITY-CARD.md section 8.6). The Helix VP is retired with no backward
compatibility: its carriers are no longer read."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Literal, Mapping, Optional, Sequence, Union

from helix_sdk.verifier import read_carried_chain, read_request_proof

from .errors import CREDENTIAL_CONFLICT, MCPAuthError

TrustedIssuers = Union[Literal["*"], Sequence[str]]
"""KYA-OS story C-B: which issuers' capability attestations a verifier counts.
``"*"`` trusts every issuer; a list trusts exactly those DIDs. Shipped as
allow-all (stories rule 9); the setting stays so a service can set a list.
See :func:`helix_mcp_middleware.trusted_issuers.is_trusted_issuer`."""

DEFAULT_TRUSTED_ISSUERS: TrustedIssuers = "*"

_AUTH = re.compile(r"^(\S+)\s+(\S+)$")
_BARE = re.compile(r"^\S+$")


@dataclass(frozen=True)
class ExtractedCredential:
    kind: str
    """'proof' (a KYA-OS request proof and/or a carried chain), 'oauth' (a bearer token alone) or 'legacy' (a
    provider's own key, with the ``legacy`` option)."""
    token: Optional[str] = None
    """The bearer token, for 'oauth'."""
    proof: Any = None
    """The request proof as carried, for 'proof'; None for a chain sent without one (story C-C)."""
    chain: Any = None
    """The carried delegation chain, when the request has one."""
    bearer: Optional[str] = None
    """For 'proof': a bearer token sent with the proof, its sender constraint (``cnf`` fusion, section 8.6)."""
    header: Optional[str] = None
    """For 'legacy': the header the key came in, lower-cased."""
    scheme: Optional[str] = None
    """For 'legacy' in ``Authorization``: the scheme, when the value had one."""
    value: Optional[str] = None
    """For 'legacy': the key itself."""


def _header_values(headers: Any, name: str) -> List[str]:
    """All values of a header, case-insensitively; empty values are dropped.
    Accepts a plain mapping (values may be lists), or a multi-value headers
    object with getlist() (Starlette, Werkzeug) or get_all() (http.client)."""
    if not headers:
        return []
    out: List[Any] = []
    getter = getattr(headers, "getlist", None) or getattr(headers, "get_all", None)
    if callable(getter):
        out.extend(getter(name) or [])
    elif isinstance(headers, Mapping):
        for key, value in headers.items():
            if not isinstance(key, str) or key.lower() != name or value is None:
                continue
            out.extend(value if isinstance(value, (list, tuple)) else [value])
    return [v.strip() for v in out if isinstance(v, str) and v.strip()]


def meta_mapping(meta: Any) -> Mapping[str, Any]:
    """`_meta` as a mapping. Accepts a dict or the MCP Python SDK's own
    RequestParams.Meta object (what a tool handler holds); anything else,
    including a string or list a client might send, is treated as absent."""
    if isinstance(meta, Mapping):
        return meta
    dump = getattr(meta, "model_dump", None)
    if callable(dump):
        dumped = dump(by_alias=True)
        return dumped if isinstance(dumped, Mapping) else {}
    return {}


def extract_credential(headers: Any = None, meta: Any = None, legacy_headers: Optional[Sequence[str]] = None) -> Optional[ExtractedCredential]:
    """The request proof at ``_meta["org.kya-os/request-proof"]`` (or the
    legacy ``org.kya-os/proof@1`` key, the canonical one winning when both are
    present), with the carried chain at ``_meta["org.kya-os/delegation-chain"]``;
    or ``Authorization: Bearer <token>`` for OAuth. Tool arguments are never read.

    With ``legacy_headers`` (the ``legacy`` option's headers), a provider's own key is found too: in one of those
    headers, or, when they include ``authorization``, as an ``Authorization`` value in another scheme (or none). A
    bearer token stays 'oauth' here; the gate decides whether it is a legacy key or an OAuth token.

    A proof with a bearer token is one credential: the token is the proof's
    sender constraint (``bearer``). A chain without a proof is a KYA-OS
    credential too (it verifies at L2 at most, story C-C). Ambiguity is
    rejected, never resolved by picking one: two Authorization headers, a
    chain without a proof together with a bearer token, two values of a legacy header, two legacy headers, or a
    legacy key beside any other credential raise CREDENTIAL_CONFLICT."""
    names = [name.lower() for name in (legacy_headers or ())]
    legacy_authorization = "authorization" in names
    bearer: Optional[str] = None
    legacy: Optional[ExtractedCredential] = None
    authorization = _header_values(headers, "authorization")
    if len(authorization) > 1:
        raise MCPAuthError(CREDENTIAL_CONFLICT, "Multiple Authorization headers were provided")
    if authorization:
        value = authorization[0]
        match = _AUTH.match(value)
        if match and match.group(1).lower() == "bearer":
            bearer = match.group(2)
        elif legacy_authorization and match:
            legacy = ExtractedCredential("legacy", header="authorization", scheme=match.group(1), value=match.group(2))
        elif legacy_authorization and _BARE.match(value) and value.lower() != "bearer":
            # A bare key with no scheme, as some providers' clients send it.
            legacy = ExtractedCredential("legacy", header="authorization", value=value)
        elif not match:
            raise MCPAuthError(CREDENTIAL_CONFLICT, "Malformed Authorization header")
        # Any other scheme is not ours; treated as no credential.

    for name in names:
        if name == "authorization":
            continue
        values = _header_values(headers, name)
        if not values:
            continue
        if len(values) > 1:
            raise MCPAuthError(CREDENTIAL_CONFLICT, f"Multiple {name} headers were provided")
        if legacy is not None or bearer is not None:
            raise MCPAuthError(CREDENTIAL_CONFLICT, f"An API key in {name} and another credential were both provided; send one")
        legacy = ExtractedCredential("legacy", header=name, value=values[0])

    fields = meta_mapping(meta)
    proof = read_request_proof(fields)
    chain = read_carried_chain(fields)
    if proof is None and chain is not None and bearer is not None:
        raise MCPAuthError(
            CREDENTIAL_CONFLICT, "A delegation chain without a request proof and an OAuth bearer token were both provided; send one"
        )
    if proof is not None or chain is not None:
        if legacy is not None:
            raise MCPAuthError(CREDENTIAL_CONFLICT, "An API key and a KYA-OS request proof or chain were both provided; send one")
        return ExtractedCredential("proof", proof=proof, chain=chain, bearer=bearer)
    if bearer is not None:
        return ExtractedCredential("oauth", token=bearer)
    return legacy
