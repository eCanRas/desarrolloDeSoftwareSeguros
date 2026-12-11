"""
Gestión de sesión en memoria volátil para el cliente de autenticación.
"""
import re

from auth.errores import (
    ContratoError,
    INVALID_AUTH_RESPONSE,
    SESSION_CONTRACT_VIOLATION,
)

ACCESS_TOKEN_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"
)


class SessionManager:
    """Gestiona el access token exclusivamente en memoria volátil."""

    def __init__(self, local_storage=None, session_storage=None):
        # El access token se mantiene únicamente en este atributo en memoria.
        # No se conservan referencias a local_storage ni session_storage para
        # impedir estructuralmente cualquier escritura en almacenamiento web.
        _ = (local_storage, session_storage)
        self._access_token: str | None = None

    def process_auth_response(self, auth_response: dict) -> None:
        """Procesa una respuesta de autenticación exitosa y guarda el token en memoria."""
        if not isinstance(auth_response, dict):
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                "Authentication response must be a JSON object",
            )

        access_token = auth_response.get("access_token")
        if (
            not isinstance(access_token, str)
            or not ACCESS_TOKEN_PATTERN.fullmatch(access_token)
            or auth_response.get("token_type") != "Bearer"
            or auth_response.get("expires_in_seconds") != 900
            or not isinstance(auth_response.get("user"), dict)
        ):
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                "Authentication response does not match the API contract",
            )

        self._access_token = access_token
        
        if self.get_access_token() != access_token or not self.is_authenticated():
            raise ContratoError(
                SESSION_CONTRACT_VIOLATION,
                "The received access token was not kept in memory",
            )

    def get_access_token(self) -> str | None:
        """Devuelve el access token almacenado en memoria volátil, o None si no hay sesión."""
        return self._access_token

    def is_authenticated(self) -> bool:
        """Indica si existe un access token activo en memoria."""
        return self._access_token is not None

    def clear_session(self) -> None:
        """Elimina el access token de la memoria volátil."""
        self._access_token = None
