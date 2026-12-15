"""Proxy de protección para el endpoint de permisos.

DSM Service_Worker -> Control_estricto_de_scope_y_pol_ticas_de_origen__CORS_ ->
Scope_Isolation: el token Bearer solo puede salir hacia una ruta concreta. Es una
clase aparte para no ampliar la lista de destinos del AuthApiProxy existente.
"""
from typing import Any

from auth.endpoints import PERMISSIONS_ENDPOINT
from auth.errores import (
    AUTH_ENDPOINT_NOT_ALLOWED, INVALID_AUTHORIZATION_HEADER, INVALID_CSRF_HEADER, ContratoError,
)
from auth.interfaces import ApiClient, HttpResponse
from auth.proxy import _has_valid_csrf_header
from auth.session import ACCESS_TOKEN_PATTERN

_BEARER_PREFIX = "Bearer "


def _has_valid_bearer(headers: dict[str, str]) -> bool:
    values = [value for name, value in headers.items() if name.lower() == "authorization"]
    if len(values) != 1 or not isinstance(values[0], str):
        return False
    # fullmatch impide además inyectar cabeceras mediante CR/LF.
    return (
        values[0].startswith(_BEARER_PREFIX)
        and ACCESS_TOKEN_PATTERN.fullmatch(values[0].removeprefix(_BEARER_PREFIX)) is not None
    )


class AuthorizationApiProxy:
    """Solo delega consultas de permisos autenticadas y con cabecera anti-CSRF."""

    def __init__(self, client: ApiClient) -> None:
        self._client = client

    def post(
        self, endpoint: str, *, json: Any = None, headers: dict[str, str] | None = None
    ) -> HttpResponse:
        if endpoint != PERMISSIONS_ENDPOINT or json is not None:
            raise ContratoError(
                AUTH_ENDPOINT_NOT_ALLOWED, "Solo se permite consultar permisos, sin cuerpo."
            )
        if headers is None or not _has_valid_csrf_header(headers):
            raise ContratoError(
                INVALID_CSRF_HEADER, "La operación requiere la cabecera anti-CSRF del contrato."
            )
        if not _has_valid_bearer(headers):
            raise ContratoError(
                INVALID_AUTHORIZATION_HEADER, "Se requiere una única cabecera Bearer válida."
            )
        return self._client.post(endpoint, headers=headers)
