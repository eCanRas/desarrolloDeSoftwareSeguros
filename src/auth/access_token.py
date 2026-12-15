"""Lectura y validación de los claims del access token (contrato, 4.1 y 8.1).

El cliente NO verifica la firma: los claims leídos aquí solo sirven para
descartar tokens incorrectos y contrastar la respuesta del backend, que es
quien valida el token. Por sí solos nunca conceden permisos.
"""
import base64
import json
import re
from dataclasses import dataclass
from typing import Any

from auth.errores import ACCESS_TOKEN_EXPIRED, INVALID_ACCESS_TOKEN, ContratoError
from auth.session import ACCESS_TOKEN_PATTERN

TOKEN_LIFETIME_SECONDS = 900
CLOCK_SKEW_SECONDS = 60
MAX_TOKEN_LENGTH = 16_384
MAX_ROLES = 64

ROLE_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_UUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_ALLOWED_ALGORITHMS = ("EdDSA", "RS256")


@dataclass(frozen=True)
class AccessTokenClaims:
    """Claims necesarios para contrastar la respuesta de autorización."""

    subject: str
    token_id: str
    roles: frozenset[str]


def _require(condition: bool) -> None:
    if not condition:
        raise ContratoError(
            INVALID_ACCESS_TOKEN, "El access token no cumple el formato del contrato."
        )


def _decode_segment(segment: str) -> dict[str, Any]:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        value = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
    except (ValueError, RecursionError):
        value = None
    _require(isinstance(value, dict))
    return value


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_uuid(value: Any) -> bool:
    return isinstance(value, str) and _UUID_PATTERN.fullmatch(value) is not None


def _validate_roles(roles: Any) -> frozenset[str]:
    _require(isinstance(roles, list) and len(roles) <= MAX_ROLES)
    _require(all(isinstance(r, str) and ROLE_PATTERN.fullmatch(r) for r in roles))
    unique = frozenset(roles)
    _require(len(unique) == len(roles))
    return unique


def _validate_times(claims: dict[str, Any], now: float) -> None:
    issued, not_before, expires = (claims.get(name) for name in ("iat", "nbf", "exp"))
    # type() en lugar de isinstance(): bool es subclase de int.
    _require(all(type(value) is int for value in (issued, not_before, expires)))
    _require(not_before == issued and expires == issued + TOKEN_LIFETIME_SECONDS)
    _require(issued <= now + CLOCK_SKEW_SECONDS)
    if now >= expires:
        raise ContratoError(ACCESS_TOKEN_EXPIRED, "El access token ha expirado.")


def parse_access_token(token: str | None, now: float) -> AccessTokenClaims:
    """Valida estructura, claims y vigencia del token, sin verificar su firma."""
    _require(
        isinstance(token, str)
        and len(token) <= MAX_TOKEN_LENGTH
        and ACCESS_TOKEN_PATTERN.fullmatch(token) is not None
    )
    header_segment, claims_segment, _ = token.split(".")

    header = _decode_segment(header_segment)
    _require(header.get("alg") in _ALLOWED_ALGORITHMS)
    _require(header.get("typ") == "at+jwt" and _is_text(header.get("kid")))

    claims = _decode_segment(claims_segment)
    _require(all(_is_text(claims.get(name)) for name in ("iss", "aud", "scope")))
    _require(_is_uuid(claims.get("sub")) and _is_uuid(claims.get("jti")))
    _require(type(claims.get("tv")) is int and claims["tv"] >= 1)
    roles = _validate_roles(claims.get("roles"))
    _validate_times(claims, now)
    return AccessTokenClaims(claims["sub"], claims["jti"], roles)
