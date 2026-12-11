"""Coordinación de las operaciones de autenticación de BeSo."""
from dataclasses import dataclass

from icontract import ensure, require, snapshot

from auth.endpoints import (
    CSRF_HEADER, CSRF_VALUE, LOGIN_ENDPOINT, LOGOUT_ENDPOINT, REGISTER_ENDPOINT,
)
from auth.errores import (
    AUTH_INVALID_CREDENTIALS, ContratoError, EMPTY_CREDENTIALS,
    INVALID_AUTH_RESPONSE, SESSION_CONTRACT_VIOLATION,
)
from auth.interfaces import ApiClient, HttpResponse
from auth.session import SessionManager
from auth.validators import validate_login_credentials, validate_register_password


@dataclass
class LoginResult:
    success: bool
    error_code: str | None = None


@require(
    lambda identifier, password: (
        isinstance(identifier, str) and bool(identifier)
        and isinstance(password, str) and bool(password)
    ),
    error=lambda: ContratoError(EMPTY_CREDENTIALS, "Credenciales de login vacías o inválidas."),
)
def _build_login_payload(identifier: str, password: str) -> dict[str, str]:
    """Construye el JSON a partir de credenciales ya validadas."""
    return {"identifier": identifier, "password": password}


class AuthService:
    """Orquesta registro, login y logout sin implementar el transporte."""

    def __init__(
        self, http_client: ApiClient, session_manager: SessionManager | None = None
    ) -> None:
        self.http_client = http_client
        self.session_manager = (
            session_manager if session_manager is not None else SessionManager()
        )

    def register(
        self, email: str, password: str, username: str | None = None
    ) -> HttpResponse:
        """Valida la contraseña antes de enviar el registro."""
        validate_register_password(email=email, password=password, username=username)
        payload = {
            "email": email,
            "password": password,
        }
        if username is not None:
            payload["username"] = username
        return self.http_client.post(REGISTER_ENDPOINT, json=payload)

    @snapshot(
        lambda self: self.session_manager.get_access_token(), name="token_previo"
    )
    @ensure(
        lambda self, result, OLD: (
            self.session_manager.is_authenticated()
            if result.success
            else self.session_manager.get_access_token() == OLD.token_previo
        ),
        error=lambda: ContratoError(
            SESSION_CONTRACT_VIOLATION, 
            "Estado de sesión incoherente tras el login."
        ),
    )
    def login(self, identifier: str, password: str) -> LoginResult:
        """Valida las entradas y establece sesión solo ante una respuesta válida."""
        validate_login_credentials(identifier=identifier, password=password)
        response = self.http_client.post(
            LOGIN_ENDPOINT,
            json=_build_login_payload(identifier, password)
        )
        if response.status_code == 401:
            return LoginResult(
                success=False,
                error_code=AUTH_INVALID_CREDENTIALS,
            )

        if response.status_code != 200:
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                f"Unexpected login response status: {response.status_code}",
            )

        try:
            auth_response = response.json()
        except ValueError as exc:
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                "Login response body is not valid JSON",
            ) from exc

        self.session_manager.process_auth_response(auth_response)
        return LoginResult(success=True)

    @ensure(
        lambda self: (
            self.session_manager.get_access_token() is None
            and not self.session_manager.is_authenticated()
        ),
        error=lambda: ContratoError(
            SESSION_CONTRACT_VIOLATION, "La sesión debe quedar vacía tras el logout."
        ),
    )
    def logout(self) -> None:
        """Solicita el cierre de sesión y elimina el token tras un HTTP 204."""
        response = self.http_client.post(
            LOGOUT_ENDPOINT,
            headers={CSRF_HEADER: CSRF_VALUE}
        )

        if response.status_code != 204:
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                f"Unexpected logout response status: {response.status_code}",
            )

        self.session_manager.clear_session()
