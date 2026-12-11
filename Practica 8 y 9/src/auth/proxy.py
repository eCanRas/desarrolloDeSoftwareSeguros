"""Proxy de protección local para los endpoints de autenticación."""
from typing import Any

from auth.endpoints import (
    CSRF_HEADER, CSRF_VALUE, LOGIN_ENDPOINT, LOGOUT_ENDPOINT,
    REFRESH_ENDPOINT, REGISTER_ENDPOINT,
)
from auth.errores import AUTH_ENDPOINT_NOT_ALLOWED, INVALID_CSRF_HEADER, ContratoError
from auth.interfaces import ApiClient, HttpResponse

_ALLOWED_ENDPOINTS = frozenset({REGISTER_ENDPOINT, LOGIN_ENDPOINT, REFRESH_ENDPOINT, LOGOUT_ENDPOINT})
_COOKIE_ENDPOINTS = frozenset({REFRESH_ENDPOINT, LOGOUT_ENDPOINT})


def _has_valid_csrf_header(headers: dict[str, str] | None) -> bool:
    if not isinstance(headers, dict):
        return False
    values = [
        value for name, value in headers.items()
        if isinstance(name, str) and name.lower() == CSRF_HEADER.lower()
    ]
    # También se rechazan duplicados con distinta capitalización.
    return values == [CSRF_VALUE]


class AuthApiProxy:
    """Filtra las operaciones antes de delegar en otro cliente de la API."""

    def __init__(self, client: ApiClient) -> None:
        self._client = client

    def post(
        self,
        endpoint: str,
        *,
        json: Any = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        if not isinstance(endpoint, str) or endpoint not in _ALLOWED_ENDPOINTS:
            raise ContratoError(
                AUTH_ENDPOINT_NOT_ALLOWED, "Endpoint de autenticación no permitido."
            )
        if endpoint in _COOKIE_ENDPOINTS and not _has_valid_csrf_header(headers):
            raise ContratoError(
                INVALID_CSRF_HEADER, "La operación requiere la cabecera anti-CSRF del contrato."
            )
        request_options: dict[str, Any] = {}
        if json is not None:
            request_options["json"] = json
        if headers is not None:
            request_options["headers"] = headers
        return self._client.post(endpoint, **request_options)
