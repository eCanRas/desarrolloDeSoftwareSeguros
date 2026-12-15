"""Obtención y comprobación de los permisos de la sesión (RBAC).

Los permisos solo se conceden cuando coinciden tres fuentes: los roles del token, la
confirmación del backend y la política local. Ante cualquier duda se deniega.

El resultado decide qué ofrece la interfaz. NO sustituye al control del servidor: el
backend debe comprobar el permiso en cada operación, porque el usuario controla su PWA.
"""
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from icontract import ensure

from auth.access_token import AccessTokenClaims, parse_access_token
from auth.endpoints import CSRF_HEADER, CSRF_VALUE, PERMISSIONS_ENDPOINT
from auth.errores import (
    ACCESS_TOKEN_REJECTED, AUTHORIZATION_MISMATCH, AUTHORIZATION_UNAVAILABLE,
    INVALID_AUTHORIZATION_RESPONSE, NOT_AUTHENTICATED, PERMISSION_DENIED, ContratoError,
)
from auth.interfaces import ApiClient, HttpResponse
from auth.rbac import Permission, Role, parse_permissions, parse_roles, resolve_permissions
from auth.session import SessionManager

DEFAULT_AUDIENCE = "pwa-client"
_RESPONSE_FIELDS = frozenset({"sub", "jti", "tv", "roles", "permissions"})


@dataclass(frozen=True)
class AuthorizationContext:
    """Roles y permisos confirmados. No contiene el token, para no exponerlo."""

    subject: str
    roles: frozenset[Role]
    permissions: frozenset[Permission]
    expires_at: int


def _read_authorization(response: HttpResponse) -> dict[str, Any]:
    if response.status_code == 401:
        raise ContratoError(ACCESS_TOKEN_REJECTED, "El backend ha rechazado el access token.")
    if response.status_code != 200:
        raise ContratoError(AUTHORIZATION_UNAVAILABLE, "No se han podido consultar los permisos.")
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or not _RESPONSE_FIELDS <= body.keys():
        raise ContratoError(
            INVALID_AUTHORIZATION_RESPONSE, "La respuesta de permisos no cumple el contrato."
        )
    return body


def _confirm_permissions(
    claims: AccessTokenClaims, body: dict[str, Any]
) -> frozenset[Permission]:
    """Exige que la respuesta corresponda a este token y a la política acordada."""
    roles = parse_roles(body["roles"])
    permissions = parse_permissions(body["permissions"])
    if (
        body["sub"] != claims.subject
        or body["jti"] != claims.token_id
        or type(body["tv"]) is not int
        or body["tv"] != claims.token_version
        or roles != claims.roles
        or permissions != resolve_permissions(roles)
    ):
        raise ContratoError(
            AUTHORIZATION_MISMATCH, "Los permisos recibidos no corresponden al token."
        )
    return permissions


class AuthorizationService:
    """Mantiene en memoria los permisos, ligados al token con el que se obtuvieron."""

    def __init__(
        self,
        http_client: ApiClient,
        session_manager: SessionManager,
        *,
        issuer: str,
        audience: str = DEFAULT_AUDIENCE,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.http_client = http_client
        self.session_manager = session_manager
        self._issuer = issuer
        self._audience = audience
        self._clock = clock
        self._token: str | None = None
        self._context: AuthorizationContext | None = None

    @ensure(
        lambda result: result.permissions == resolve_permissions(result.roles),
        error=lambda: ContratoError(
            AUTHORIZATION_MISMATCH, "Los permisos deben derivarse exactamente de los roles."
        ),
    )
    def load(self) -> AuthorizationContext:
        """Consulta los permisos del token actual. Si falla, no queda ninguno."""
        self._token = self._context = None
        token = self.session_manager.get_access_token()
        if token is None:
            raise ContratoError(NOT_AUTHENTICATED, "No hay una sesión iniciada.")
        claims = parse_access_token(
            token, issuer=self._issuer, audience=self._audience, now=self._clock()
        )
        response = self.http_client.post(
            PERMISSIONS_ENDPOINT,
            headers={
                "Authorization": f"Bearer {token}",
                CSRF_HEADER: CSRF_VALUE,
                "Cache-Control": "no-store",
            },
        )
        permissions = _confirm_permissions(claims, _read_authorization(response))
        if self.session_manager.get_access_token() != token:
            raise ContratoError(
                AUTHORIZATION_MISMATCH, "La sesión ha cambiado durante la consulta."
            )
        self._token = token
        self._context = AuthorizationContext(
            subject=claims.subject,
            roles=claims.roles,
            permissions=permissions,
            expires_at=claims.expires_at,
        )
        return self._context

    def current(self) -> AuthorizationContext | None:
        """Devuelve los permisos vigentes, o None si cambió la sesión o caducó el token."""
        if self._context is not None and (
            self.session_manager.get_access_token() != self._token
            or self._clock() >= self._context.expires_at
        ):
            self._token = self._context = None
        return self._context

    def has_permission(self, permission: Permission | str) -> bool:
        """Deniega por defecto: sin contexto vigente o con un permiso desconocido, False."""
        context = self.current()
        return (
            context is not None
            and isinstance(permission, str)
            and permission in context.permissions
        )

    def require_permission(self, permission: Permission | str) -> None:
        """Lanza PERMISSION_DENIED si la sesión no dispone del permiso."""
        if not self.has_permission(permission):
            raise ContratoError(PERMISSION_DENIED, "No dispone del permiso necesario.")
