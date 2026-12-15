"""Lectura y validación del access token definido en el contrato (4.1 y 8.1).

DSM Cliente_API -> Token_Based_Authentication__OAuth_JWT__.

IMPORTANTE: aquí se valida la estructura y el contexto del token, NO su firma. El
proyecto no incluye una biblioteca criptográfica y la stdlib no ofrece Ed25519. Por
eso AuthorizationService no concede nada hasta que el backend, que sí verifica la
firma, confirma los roles mediante TLS.
"""
import base64
import json
import re
from dataclasses import dataclass
from typing import Any

from auth.errores import ACCESS_TOKEN_EXPIRED, INVALID_ACCESS_TOKEN, ContratoError
from auth.rbac import Role, parse_roles
from auth.session import ACCESS_TOKEN_PATTERN

MAX_TOKEN_LENGTH = 8192
TOKEN_LIFETIME_SECONDS = 900
CLOCK_SKEW_SECONDS = 30
REQUIRED_SCOPE = "pwa:access"
_ALLOWED_ALGORITHMS = ("EdDSA", "RS256")
_UUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)


@dataclass(frozen=True)
class AccessTokenClaims:
    """Claims necesarios para autorizar; no conserva el token."""

    subject: str
    token_id: str
    token_version: int
    expires_at: int
    roles: frozenset[Role]


def _decode_base64url(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    # Sin esta comprobación, varios textos distintos representarían el mismo token.
    if base64.urlsafe_b64encode(decoded).decode() != padded:
        raise ValueError("base64url no canónico")
    return decoded


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("miembro JSON duplicado")
    return members


def _decode_json_object(segment: str) -> dict[str, Any]:
    value = json.loads(_decode_base64url(segment), object_pairs_hook=_unique_members)
    if not isinstance(value, dict):
        raise ValueError("se esperaba un objeto JSON")
    return value


def _is_uuid(value: Any) -> bool:
    return isinstance(value, str) and _UUID_PATTERN.fullmatch(value) is not None


def _is_valid_header(header: dict[str, Any]) -> bool:
    kid = header.get("kid")
    return (
        header.get("typ") == "at+jwt"
        and header.get("alg") in _ALLOWED_ALGORITHMS
        and isinstance(kid, str) and bool(kid)
        and "crit" not in header  # RFC 7515: no se admite ninguna extensión crítica
    )


def _has_valid_times(claims: dict[str, Any]) -> bool:
    issued_at, not_before, expires_at = (claims.get(name) for name in ("iat", "nbf", "exp"))
    # type() en lugar de isinstance(): bool es subclase de int.
    return (
        all(type(value) is int for value in (issued_at, not_before, expires_at))
        and not_before == issued_at
        and expires_at == issued_at + TOKEN_LIFETIME_SECONDS
    )


def _has_valid_context(claims: dict[str, Any], issuer: str, audience: str) -> bool:
    version, scope = claims.get("tv"), claims.get("scope")
    return (
        claims.get("iss") == issuer
        and claims.get("aud") == audience
        and _is_uuid(claims.get("sub"))
        and _is_uuid(claims.get("jti"))
        and type(version) is int and version >= 1
        and isinstance(scope, str) and REQUIRED_SCOPE in scope.split(" ")
    )


def parse_access_token(
    token: Any, *, issuer: str, audience: str, now: float
) -> AccessTokenClaims:
    """Devuelve los claims si el token cumple el contrato; si no, ContratoError."""
    # Mensaje único: el error nunca incluye el token ni su contenido.
    invalid = ContratoError(INVALID_ACCESS_TOKEN, "El access token no cumple el contrato.")
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN_LENGTH
        or not ACCESS_TOKEN_PATTERN.fullmatch(token)
    ):
        raise invalid
    try:
        header_segment, payload_segment, signature_segment = token.split(".")
        header = _decode_json_object(header_segment)
        claims = _decode_json_object(payload_segment)
        _decode_base64url(signature_segment)
        roles = parse_roles(claims.get("roles"))
    except (ValueError, RecursionError):  # ContratoError también es ValueError
        raise invalid from None
    if not (
        _is_valid_header(header)
        and _has_valid_times(claims)
        and _has_valid_context(claims, issuer, audience)
        and claims["iat"] <= now + CLOCK_SKEW_SECONDS
    ):
        raise invalid
    if now >= claims["exp"]:
        raise ContratoError(ACCESS_TOKEN_EXPIRED, "El access token ha caducado.")
    return AccessTokenClaims(
        subject=claims["sub"],
        token_id=claims["jti"],
        token_version=claims["tv"],
        expires_at=claims["exp"],
        roles=roles,
    )
