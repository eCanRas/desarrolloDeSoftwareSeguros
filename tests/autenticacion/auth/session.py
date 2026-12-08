"""
Gestión de sesión en memoria volátil para el cliente de autenticación.
"""
from auth.errores import (
    ContratoError,
    INVALID_AUTH_RESPONSE,
    SESSION_CONTRACT_VIOLATION,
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
        pass

    def get_access_token(self) -> str | None:
        """Devuelve el access token almacenado en memoria volátil, o None si no hay sesión."""
        return self._access_token

    def is_authenticated(self) -> bool:
        """Indica si existe un access token activo en memoria."""
        return self._access_token is not None

    def clear_session(self) -> None:
        """Elimina el access token de la memoria volátil."""
        pass
