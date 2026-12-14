# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""
EdDSA compact JWS the KYA-OS way (conformance Core L1.3 to L1.5, SPEC 7.4),
byte-compatible with helix-core's src/core/crypto/jws.ts: same header member
order (alg, kid, then extras), base64url without padding, JSON payloads
written as JSON.stringify writes them.

- sign_jws(payload, signer): ``<header>.<payload>.<signature>`` with header
  ``{"alg": "EdDSA", "kid": "<did>#<fragment>"}``; the signature comes from a
  Signer, never from a key this module reads itself.
- verify_jws(jws, jwk): verifies against one Ed25519 public JWK. The three
  segments and the key's ``x`` are read exactly as RFC 7515 section 2 writes
  base64url: alphabet characters only, no padding, no white space.
- verify_jws_by_kid(jws, resolve_did): reads ``kid``, resolves its DID through
  the injected resolver, picks the one assertion method ``kid`` names, then
  verifies as verify_jws does.

Refusals raise InvalidJWSError with a ``reason`` from JwsReasons, the same
strings helix-core uses. Cross-border rule: the verify path reads only the
JWS, the key it is given, or the document the resolver returns.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

import nacl.exceptions
import nacl.signing

from ..errors import InvalidJWSError
from ..document_limits import document_too_large_message, is_document_too_large
from ..key_validity import KeyValidityReasons, key_validity_problem, proof_time
from ..keys import _normalize_ed25519_private_key, derive_public_key, multibase_to_public_key_hex
from .common import base58btc_decode

JWS_ALG = "EdDSA"
DEFAULT_SIGNING_KEY_ENV_VAR = "HELIX_SIGNING_KEY"
AGENT_DID_ENV_VAR = "HELIX_AGENT_DID"
"""The agent's DID: with ``HELIX_SIGNING_KEY`` (own key) or ``HELIX_API_KEY`` (key Helix holds), all an agent needs."""
DEFAULT_KID_FRAGMENT = "key-1"
_DID_KEY_PREFIX = "did:key:"


def agent_did_from_env(env: Mapping[str, str], who: str) -> str:
    """``HELIX_AGENT_DID`` from ``env``, checked; ``who`` names the caller in the error."""
    did = (env.get(AGENT_DID_ENV_VAR) or "").strip()
    if not did:
        raise ValueError(f"{who}: pass did, or set {AGENT_DID_ENV_VAR}")
    if not did.startswith("did:"):
        raise ValueError(f"{who}: {AGENT_DID_ENV_VAR} must be a DID")
    return did


def default_kid_fragment(did: str) -> str:
    """The verification-method fragment a DID's signer names when the caller
    gives none. A did:key document defines exactly one method,
    ``did:key:z…#z…`` (the multibase value repeated), so a did:key signs as
    that; ``key-1``, which build_did_document publishes for did:web and other
    DIDs, does not exist in a did:key document and a verifier refuses it.
    Same rule as helix-core and helix-sdk-js."""
    if did.startswith(_DID_KEY_PREFIX) and len(did) > len(_DID_KEY_PREFIX):
        return did[len(_DID_KEY_PREFIX):]
    return DEFAULT_KID_FRAGMENT


class JwsReasons:
    """Why a JWS was refused; mirrors JwsReasons in helix-core."""

    MALFORMED = "jws_malformed"
    HEADER_INVALID = "jws_header_invalid"
    ALG_UNSUPPORTED = "jws_alg_unsupported"
    KID_MISSING = "jws_kid_missing"
    KID_MALFORMED = "jws_kid_malformed"
    KID_MISMATCH = "jws_kid_mismatch"
    KID_DID_MISMATCH = "jws_kid_did_mismatch"
    JWK_INVALID = "jws_jwk_invalid"
    SIGNATURE_INVALID = "jws_signature_invalid"
    DID_UNRESOLVED = "jws_did_unresolved"
    DID_DOCUMENT_MISMATCH = "jws_did_document_mismatch"
    KEY_NOT_FOUND = "jws_key_not_found"
    KEY_NOT_ASSERTION = "jws_key_not_assertion"
    KEY_AMBIGUOUS = "jws_key_ambiguous"
    KEY_FOREIGN_CONTROLLER = "jws_key_foreign_controller"
    KEY_UNSUPPORTED = "jws_key_unsupported"
    # Story C-E: the key's validity (revoked, superseded at iat, malformed members).
    KEY_REVOKED = "jws_key_revoked"
    KEY_SUPERSEDED = "jws_key_superseded"
    KEY_VALIDITY_MALFORMED = "jws_key_validity_malformed"


JwsPayload = Union[bytes, bytearray, str, Dict[str, Any], List[Any]]
DidResolver = Callable[[str], Optional[Mapping[str, Any]]]


class Signer:
    """Whoever holds an Ed25519 private key and signs with it (structural; any
    object with ``did``, ``kid`` and ``sign(data: bytes) -> bytes`` will do).

    ``kid`` is the verification-method fragment without ``#``; the JWS header
    carries ``<did>#<kid>``. Signing code never reads the key itself, so no API
    request ever carries private key material (self-custody invariant)."""

    did: str
    kid: str

    def sign(self, data: bytes) -> bytes:  # pragma: no cover - protocol only
        raise NotImplementedError


class EnvSigner(Signer):
    """The Signer for a key you hold yourself: an Ed25519 private key (raw
    32-byte hex or PKCS8 DER seed hex, as HELIX_SIGNING_KEY already is) read
    from an environment variable at every sign() call. The instance itself
    never holds the key, so serialising or logging a Signer leaks nothing. An
    agent whose key Helix holds signs through HelixCustodialSigner instead.

    ``did`` defaults to ``HELIX_AGENT_DID`` from ``env``; ``kid`` to
    ``default_kid_fragment(did)``, and :meth:`from_env` finds it in the
    agent's DID document instead."""

    def __init__(
        self,
        did: Optional[str] = None,
        kid: Optional[str] = None,
        env_var: str = DEFAULT_SIGNING_KEY_ENV_VAR,
        env: Optional[Mapping[str, str]] = None,
    ) -> None:
        source = env if env is not None else os.environ
        if did is None:
            did = agent_did_from_env(source, "EnvSigner")
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError("EnvSigner: did must be a DID")
        if kid is None:
            kid = default_kid_fragment(did)
        # The fragment alone (``key-1``, ``#key-1``) or the full verification-method
        # id the DID document publishes (``<did>#key-1``), which must be this DID's.
        fragment = kid[len(did) + 1:] if kid.startswith(f"{did}#") else kid
        fragment = fragment[1:] if fragment.startswith("#") else fragment
        if not fragment or "#" in fragment:
            raise ValueError("EnvSigner: kid must be a verification-method fragment of this DID")
        self.did = did
        self.kid = fragment
        self._env_var = env_var
        # A closure, not the mapping itself: vars()/repr() of a signer show
        # the DID and kid and nothing of where the key lives.
        self._read_secret = lambda: source.get(env_var)

    @classmethod
    def from_env(
        cls,
        *,
        env_var: str = DEFAULT_SIGNING_KEY_ENV_VAR,
        env: Optional[Mapping[str, str]] = None,
        did: Optional[str] = None,
        resolve_did: Optional[DidResolver] = None,
    ) -> "EnvSigner":
        """The Signer of the agent the environment names: ``HELIX_AGENT_DID``
        and ``HELIX_SIGNING_KEY``, nothing else. There is no key id to set: the
        public half of the key is worked out here and the matching key is
        looked up in the agent's published DID document, once (``resolve_did``,
        default the did:key / did:web resolver). Raises ValueError when the
        document cannot be read or publishes no matching key."""
        from ..verifier.resolve import create_did_resolver, ed25519_keys_of  # the verifier imports this module

        draft = cls(did, env_var=env_var, env=env)
        public_key = base64url_encode(bytes.fromhex(draft.public_key_hex()))
        resolve = resolve_did if resolve_did is not None else create_did_resolver()
        try:
            document = resolve(draft.did)
        except Exception as error:  # noqa: BLE001 - every failure to read is said the same way
            raise ValueError(f"EnvSigner: the DID document of {draft.did} could not be read: {error}") from error
        if document is None:
            raise ValueError(f"EnvSigner: the DID document of {draft.did} could not be read")
        match = next((key for key in ed25519_keys_of(document) if key["x"] == public_key), None)
        if match is None:
            raise ValueError(f"EnvSigner: the DID document of {draft.did} publishes no key matching {env_var}")
        return cls(draft.did, kid=match["kid"], env_var=env_var, env=env)

    @property
    def verification_method_id(self) -> str:
        return f"{self.did}#{self.kid}"

    def sign(self, data: bytes) -> bytes:
        return nacl.signing.SigningKey(self._secret()).sign(bytes(data)).signature

    def public_key_hex(self) -> str:
        return derive_public_key(self._secret().hex())

    def _secret(self) -> bytes:
        value = self._read_secret()
        if value is None or value.strip() == "":
            raise ValueError(f"EnvSigner: environment variable {self._env_var} is not set")
        return _normalize_ed25519_private_key(value)

    def __repr__(self) -> str:
        return f"EnvSigner(did={self.did!r}, kid={self.kid!r})"


@dataclass(frozen=True)
class JwsVerification:
    header: Dict[str, Any]
    kid: str
    did: str
    payload_bytes: bytes
    payload: Any  # the payload parsed as JSON, or None when it is not JSON


# -- base64url, strictly -------------------------------------------------------

_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


def base64url_encode(data: Union[bytes, bytearray, str]) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def base64url_decode_strict(value: str) -> Optional[bytes]:
    """Bytes of a base64url string exactly as RFC 7515 section 2 writes one:
    alphabet characters only, no padding, no white space. None otherwise."""
    # fullmatch, not match with ``$``: ``$`` would pass a trailing newline.
    if not isinstance(value, str) or _BASE64URL.fullmatch(value) is None or len(value) % 4 == 1:
        return None
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


# -- keys ----------------------------------------------------------------------


def public_key_hex_to_jwk(public_key_hex: str, kid: Optional[str] = None) -> Dict[str, Any]:
    jwk: Dict[str, Any] = {"kty": "OKP", "crv": "Ed25519", "x": base64url_encode(bytes.fromhex(public_key_hex))}
    if kid is not None:
        jwk["kid"] = kid
    return jwk


def _jwk_public_key_bytes(jwk: Any) -> bytes:
    if (
        not isinstance(jwk, Mapping)
        or jwk.get("kty") != "OKP"
        or jwk.get("crv") != "Ed25519"
        or not isinstance(jwk.get("x"), str)
    ):
        raise InvalidJWSError(JwsReasons.JWK_INVALID, "Key is not an Ed25519 public JWK")
    key = base64url_decode_strict(jwk["x"])
    if key is None or len(key) != 32:
        raise InvalidJWSError(JwsReasons.JWK_INVALID, "JWK x is not a strict base64url 32-byte key")
    if "kid" in jwk and not isinstance(jwk["kid"], str):
        raise InvalidJWSError(JwsReasons.JWK_INVALID, "JWK kid must be a string")
    return key


def verification_method_to_jwk(method: Mapping[str, Any]) -> Dict[str, Any]:
    """The Ed25519 public JWK of a verification method, whichever key form it carries."""
    method_id = str(method.get("id"))
    if "publicKeyJwk" in method:
        return public_key_hex_to_jwk(_jwk_public_key_bytes(method["publicKeyJwk"]).hex(), method_id)
    try:
        if isinstance(method.get("publicKeyMultibase"), str):
            return public_key_hex_to_jwk(multibase_to_public_key_hex(method["publicKeyMultibase"]), method_id)
        if isinstance(method.get("publicKeyBase58"), str):
            return public_key_hex_to_jwk(base58btc_decode(method["publicKeyBase58"]).hex(), method_id)
    except Exception as exc:  # noqa: BLE001 - any decoding failure is one refusal
        raise InvalidJWSError(JwsReasons.KEY_UNSUPPORTED, f"Verification method {method_id} key is not decodable") from exc
    raise InvalidJWSError(JwsReasons.KEY_UNSUPPORTED, f"Verification method {method_id} carries no Ed25519 public key")


# -- parsing -------------------------------------------------------------------


def _kid_did(kid: str) -> str:
    hash_at = kid.find("#")
    if not kid.startswith("did:") or hash_at <= len("did:") or hash_at == len(kid) - 1:
        raise InvalidJWSError(JwsReasons.KID_MALFORMED, "JWS kid must be <did>#<fragment>")
    return kid[:hash_at]


@dataclass(frozen=True)
class _ParsedJws:
    header_segment: str
    payload_segment: str
    signature_segment: str
    header: Dict[str, Any]
    kid: str
    did: str


def _parse_jws(jws: Any) -> _ParsedJws:
    if not isinstance(jws, str):
        raise InvalidJWSError(JwsReasons.MALFORMED, "JWS must be a string")
    # Bounded before anything is decoded: an oversized JWS is refused for its size alone.
    if is_document_too_large(jws):
        raise InvalidJWSError(JwsReasons.MALFORMED, document_too_large_message("the JWS"))
    segments = jws.split(".")
    if len(segments) != 3 or any(len(segment) == 0 for segment in segments):
        raise InvalidJWSError(JwsReasons.MALFORMED, "Compact JWS must be header.payload.signature")
    for segment in segments:
        if base64url_decode_strict(segment) is None:
            raise InvalidJWSError(JwsReasons.MALFORMED, "JWS segment is not strict base64url")
    header_segment, payload_segment, signature_segment = segments
    try:
        header = json.loads(base64url_decode_strict(header_segment).decode("utf-8"))  # type: ignore[union-attr]
    except Exception as exc:  # noqa: BLE001
        raise InvalidJWSError(JwsReasons.HEADER_INVALID, "JWS header is not JSON") from exc
    if not isinstance(header, dict):
        raise InvalidJWSError(JwsReasons.HEADER_INVALID, "JWS header is not a JSON object")
    if header.get("alg") != JWS_ALG:
        raise InvalidJWSError(JwsReasons.ALG_UNSUPPORTED, f"JWS alg must be {JWS_ALG}")
    kid = header.get("kid")
    if kid is None:
        raise InvalidJWSError(JwsReasons.KID_MISSING, "JWS header has no kid")
    if not isinstance(kid, str):
        raise InvalidJWSError(JwsReasons.KID_MALFORMED, "JWS kid must be a string")
    return _ParsedJws(header_segment, payload_segment, signature_segment, header, kid, _kid_did(kid))


def read_jws_header(jws: str) -> Dict[str, Any]:
    """The protected header of a compact JWS, read strictly, without verifying anything else."""
    return _parse_jws(jws).header


# -- sign ----------------------------------------------------------------------


def _json_bytes(value: Any) -> bytes:
    # What JSON.stringify writes: no spaces, keys in insertion order, non-ASCII as is.
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _payload_bytes(payload: JwsPayload) -> bytes:
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return _json_bytes(payload)


def sign_jws(payload: JwsPayload, signer: Signer, header: Optional[Mapping[str, Any]] = None) -> str:
    """Compact JWS over ``payload`` (bytes as given, str as UTF-8, anything else
    as JSON), header ``{alg, kid}`` then ``header`` extras, signed by ``signer``."""
    fragment = signer.kid[1:] if signer.kid.startswith("#") else signer.kid
    if not signer.did.startswith("did:") or not fragment or "#" in fragment:
        raise InvalidJWSError(JwsReasons.KID_MALFORMED, "Signer must have a DID and a fragment kid")
    protected: Dict[str, Any] = {"alg": JWS_ALG, "kid": f"{signer.did}#{fragment}"}
    for name, value in (header or {}).items():
        if name not in ("alg", "kid"):
            protected[name] = value
    signing_input = f"{base64url_encode(_json_bytes(protected))}.{base64url_encode(_payload_bytes(payload))}"
    signature = signer.sign(signing_input.encode("utf-8"))
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise InvalidJWSError(JwsReasons.SIGNATURE_INVALID, "Signer did not return a 64-byte Ed25519 signature")
    return f"{signing_input}.{base64url_encode(signature)}"


# -- verify --------------------------------------------------------------------


def _claimed_issuer(payload: Any) -> Optional[str]:
    if isinstance(payload, dict) and isinstance(payload.get("iss"), str):
        return payload["iss"]
    return None


def verify_jws(
    jws: str,
    jwk: Mapping[str, Any],
    expected_kid: Optional[str] = None,
    expected_did: Optional[str] = None,
) -> JwsVerification:
    """Verifies a compact EdDSA JWS against one Ed25519 public JWK.
    Raises InvalidJWSError (with a JwsReasons value) on any refusal."""
    parsed = _parse_jws(jws)
    public_key = _jwk_public_key_bytes(jwk)

    if "kid" in jwk and jwk["kid"] != parsed.kid:
        raise InvalidJWSError(JwsReasons.KID_MISMATCH, "JWS kid does not name the given key")
    if expected_kid is not None and expected_kid != parsed.kid:
        raise InvalidJWSError(JwsReasons.KID_MISMATCH, "JWS kid is not the expected kid")
    if expected_did is not None and expected_did != parsed.did:
        raise InvalidJWSError(JwsReasons.KID_DID_MISMATCH, "JWS kid belongs to a DID other than the expected signer")

    payload_bytes = base64url_decode_strict(parsed.payload_segment)
    assert payload_bytes is not None  # _parse_jws read every segment already
    try:
        payload: Any = json.loads(payload_bytes.decode("utf-8"))
    except Exception:  # noqa: BLE001 - a non-JSON payload is still a payload
        payload = None
    issuer = _claimed_issuer(payload)
    if issuer is not None and issuer != parsed.did:
        raise InvalidJWSError(JwsReasons.KID_DID_MISMATCH, "JWS kid belongs to a DID other than the iss claim")

    signature = base64url_decode_strict(parsed.signature_segment)
    signing_input = f"{parsed.header_segment}.{parsed.payload_segment}".encode("utf-8")
    valid = False
    if signature is not None and len(signature) == 64:
        try:
            nacl.signing.VerifyKey(public_key).verify(signing_input, signature)
            valid = True
        except (nacl.exceptions.BadSignatureError, nacl.exceptions.ValueError, ValueError):
            valid = False
    if not valid:
        raise InvalidJWSError(JwsReasons.SIGNATURE_INVALID, "JWS signature does not verify")
    return JwsVerification(parsed.header, parsed.kid, parsed.did, payload_bytes, payload)


def _absolute_id(value: Any, did: str) -> str:
    text = str(value)
    return f"{did}{text}" if text.startswith("#") else text


def select_assertion_method(document: Any, did: str, kid: str) -> Mapping[str, Any]:
    """The one verification method ``kid`` names in ``document``: the document of
    ``did``, listing the method under assertionMethod (by reference or embedded)
    exactly once, controlled by ``did``."""
    if not isinstance(document, Mapping) or document.get("id") != did:
        raise InvalidJWSError(JwsReasons.DID_DOCUMENT_MISMATCH, f"Resolved document is not the document of {did}")
    methods = document.get("verificationMethod")
    published = [
        m for m in (methods if isinstance(methods, list) else [])
        if isinstance(m, Mapping) and _absolute_id(m.get("id"), did) == kid
    ]
    assertion = document.get("assertionMethod")
    entries = assertion if isinstance(assertion, list) else []
    referenced = any(isinstance(e, str) and _absolute_id(e, did) == kid for e in entries)
    embedded = [e for e in entries if isinstance(e, Mapping) and _absolute_id(e.get("id"), did) == kid]
    definitions = published + embedded
    if not definitions:
        raise InvalidJWSError(JwsReasons.KEY_NOT_FOUND, f"DID document {did} does not define {kid}")
    if len(definitions) > 1:
        raise InvalidJWSError(JwsReasons.KEY_AMBIGUOUS, f"DID document {did} defines {kid} more than once")
    if not referenced and not embedded:
        raise InvalidJWSError(JwsReasons.KEY_NOT_ASSERTION, f"{kid} is not an assertion method of {did}")
    method = definitions[0]
    if method.get("controller") != did:
        raise InvalidJWSError(JwsReasons.KEY_FOREIGN_CONTROLLER, f"{kid} is not controlled by {did}")
    return method


def verify_jws_by_kid(
    jws: str,
    resolve_did: DidResolver,
    expected_kid: Optional[str] = None,
    expected_did: Optional[str] = None,
    at: Optional[int] = None,
    now: Optional[int] = None,
) -> JwsVerification:
    """Reads ``kid``, resolves its DID through ``resolve_did``, picks the
    assertion method ``kid`` names, then verifies as verify_jws does. Story
    C-E: the key must be valid when the JWS was made, ``at`` (epoch ms),
    default the payload's ``iat``, else ``now``."""
    parsed = _parse_jws(jws)
    if expected_did is not None and expected_did != parsed.did:
        raise InvalidJWSError(JwsReasons.KID_DID_MISMATCH, "JWS kid belongs to a DID other than the expected signer")
    document = resolve_did(parsed.did)
    if document is None:
        raise InvalidJWSError(JwsReasons.DID_UNRESOLVED, f"DID {parsed.did} did not resolve")
    method = select_assertion_method(document, parsed.did, parsed.kid)
    jwk = dict(verification_method_to_jwk(method))
    jwk["kid"] = parsed.kid
    verified = verify_jws(jws, jwk, expected_kid=expected_kid, expected_did=parsed.did)
    iat = verified.payload.get("iat") if isinstance(verified.payload, Mapping) else None
    problem = key_validity_problem(method, at if at is not None else proof_time(iat), now)
    if problem is not None:
        raise InvalidJWSError(_JWS_KEY_VALIDITY_REASONS[problem.reason], problem.message)
    return verified


_JWS_KEY_VALIDITY_REASONS = {
    KeyValidityReasons.KEY_REVOKED: JwsReasons.KEY_REVOKED,
    KeyValidityReasons.KEY_SUPERSEDED: JwsReasons.KEY_SUPERSEDED,
    KeyValidityReasons.KEY_VALIDITY_MALFORMED: JwsReasons.KEY_VALIDITY_MALFORMED,
}
