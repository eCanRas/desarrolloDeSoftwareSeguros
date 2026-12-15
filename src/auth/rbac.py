"""Resolución y comprobación de roles y permisos del usuario autenticado.

Estas comprobaciones adaptan el comportamiento del cliente. La autorización
efectiva de cada operación corresponde siempre al backend.
"""
import hashlib
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from icontract import ensure

from auth.access_token import ROLE_PATTERN, AccessTokenClaims, parse_access_token
from auth.endpoints import AUTHORIZATION_HEADER, PERMISSIONS_ENDPOINT
from auth.errores import (
    ACCESS_DENIED, ACCESS_TOKEN_REJECTED, INVALID_AUTHORIZATION_RESPONSE,
    NOT_AUTHENTICATED, ContratoError,
)
from auth.interfaces import ApiClient, HttpResponse
from auth.session import SessionManager

MAX_PERMISSIONS_PER_ROLE = 256
# Formato "recurso:acción". No existen comodines en el contrato.
PERMISSION_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,63}:[a-z][a-z0-9_-]{0,63}")


@dataclass(frozen=True)
class AccessContext:
    """Roles y permisos inmutables asociados a un access token."""

    subject: str
    roles: Mapping[str, frozenset[str]]

    @property
    def permissions(self) -> frozenset[str]:
        """Permisos efectivos: unión de los concedidos por cada rol."""
        return frozenset().union(*self.roles.values())


def _require_response(condition: bool) -> None:
    if not condition:
        raise ContratoError(
            INVALID_AUTHORIZATION_RESPONSE,
            "La respuesta de autorización no cumple el contrato.",
        )


def _parse_grant(grant: Any) -> tuple[str, frozenset[str]]:
    _require_response(isinstance(grant, dict))
    name, permissions = grant.get("name"), grant.get("permissions")
    _require_response(isinstance(name, str) and ROLE_PATTERN.fullmatch(name) is not None)
    _require_response(
        isinstance(permissions, list) and len(permissions) <= MAX_PERMISSIONS_PER_ROLE
    )
    _require_response(
        all(isinstance(p, str) and PERMISSION_PATTERN.fullmatch(p) for p in permissions)
    )
    unique = frozenset(permissions)
    _require_response(len(unique) == len(permissions))
    return name, unique


def _parse_access_context(body: Any, claims: AccessTokenClaims) -> AccessContext:
    """Valida la respuesta y su correspondencia con el token presentado."""
    _require_response(isinstance(body, dict))
    _require_response(
        body.get("sub") == claims.subject and body.get("jti") == claims.token_id
    )
    grants = body.get("roles")
    _require_response(isinstance(grants, list) and len(grants) == len(claims.roles))
    roles = dict(_parse_grant(grant) for grant in grants)
    # Con igual longitud, la igualdad de conjuntos descarta también duplicados.
    _require_response(roles.keys() == claims.roles)
    return AccessContext(claims.subject, MappingProxyType(roles))


def _read_body(response: HttpResponse) -> Any:
    if response.status_code == 401:
        raise ContratoError(
            ACCESS_TOKEN_REJECTED, "El backend ha rechazado el access token."
        )
    _require_response(response.status_code == 200)
    try:
        return response.json()
    except ValueError as exc:
        raise ContratoError(
            INVALID_AUTHORIZATION_RESPONSE, "La respuesta de autorización no es JSON válido."
        ) from exc


class AuthorizationService:
    """Resuelve permisos para la sesión actual y deniega por defecto.

    El contexto se reutiliza mientras no cambie el token y este siga vigente.
    Si no puede resolverse, todas las comprobaciones lanzan ContratoError.
    """

    def __init__(
        self,
        http_client: ApiClient,
        session_manager: SessionManager,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._http_client = http_client
        self._session_manager = session_manager
        self._clock = clock
        # Se guarda la huella del token para no retenerlo fuera de la sesión.
        self._cached: tuple[bytes, AccessContext] | None = None

    def _current_token(self) -> str:
        token = self._session_manager.get_access_token()
        if token is None:
            self._cached = None
            raise ContratoError(NOT_AUTHENTICATED, "No hay una sesión iniciada.")
        return token

    @ensure(
        lambda self: self._session_manager.is_authenticated(),
        error=lambda: ContratoError(
            NOT_AUTHENTICATED, "No puede haber permisos sin una sesión iniciada."
        ),
    )
    def get_access_context(self) -> AccessContext:
        """Devuelve los roles y permisos validados del token de la sesión."""
        token = self._current_token()
        claims = parse_access_token(token, self._clock())
        fingerprint = hashlib.sha256(token.encode()).digest()
        if self._cached is not None and self._cached[0] == fingerprint:
            return self._cached[1]

        self._cached = None
        response = self._http_client.post(
            PERMISSIONS_ENDPOINT, headers={AUTHORIZATION_HEADER: f"Bearer {token}"}
        )
        context = _parse_access_context(_read_body(response), claims)
        if self._current_token() != token:
            raise ContratoError(
                NOT_AUTHENTICATED, "La sesión ha cambiado durante la consulta de permisos."
            )
        self._cached = (fingerprint, context)
        return context

    def has_role(self, role: str) -> bool:
        """Indica si el usuario tiene exactamente el rol indicado."""
        context = self.get_access_context()
        return isinstance(role, str) and role in context.roles

    def has_permission(self, permission: str) -> bool:
        """Indica si alguno de los roles concede exactamente el permiso."""
        context = self.get_access_context()
        return isinstance(permission, str) and permission in context.permissions

    def require_permission(self, permission: str) -> None:
        """Interrumpe la operación si el usuario no tiene el permiso."""
        if not self.has_permission(permission):
            raise ContratoError(ACCESS_DENIED, "El usuario no tiene el permiso requerido.")
