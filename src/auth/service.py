import re
from dataclasses import dataclass
from typing import Any

from icontract import ensure, snapshot

from auth.errores import (
    AUTH_INVALID_CREDENTIALS,
    ContratoError,
    INVALID_AUTH_RESPONSE,
    PASSWORD_POLICY_VIOLATION,
    EMPTY_CREDENTIALS,
    SESSION_CONTRACT_VIOLATION,
)
from auth.session import SessionManager

LOGIN_ENDPOINT = "/api/v1/auth/login"
REGISTER_ENDPOINT = "/api/v1/auth/register"
LOGOUT_ENDPOINT = "/api/v1/auth/logout"

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MIN_LOCAL_PART_LENGTH = 3
SPECIAL_CHARS_REGEX = re.compile(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]")
UPPER_REGEX = re.compile(r"[A-Z]")
LOWER_REGEX = re.compile(r"[a-z]")
DIGIT_REGEX = re.compile(r"\d", re.ASCII)
WHITESPACE_OR_CTRL_REGEX = re.compile(r"[\s\x00-\x08\x0e-\x1b\x7f]")


def _raise_policy_error(message: str) -> None:
    raise ContratoError(PASSWORD_POLICY_VIOLATION, message)


def _validate_password_rules(password: str) -> None:
    if not isinstance(password, str):
        _raise_policy_error(
            f"La contraseña debe tener entre {MIN_PASSWORD_LENGTH} y {MAX_PASSWORD_LENGTH} caracteres."
        )
    if not (MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH):
        _raise_policy_error(
            f"La contraseña debe tener entre {MIN_PASSWORD_LENGTH} y {MAX_PASSWORD_LENGTH} caracteres."
        )
    if WHITESPACE_OR_CTRL_REGEX.search(password):
        _raise_policy_error(
            "La contraseña no puede contener espacios ni caracteres de control."
        )
    if not UPPER_REGEX.search(password):
        _raise_policy_error(
            "La contraseña debe contener al menos una letra mayúscula."
        )
    if not LOWER_REGEX.search(password):
        _raise_policy_error(
            "La contraseña debe contener al menos una letra minúscula."
        )
    if not DIGIT_REGEX.search(password):
        _raise_policy_error(
            "La contraseña debe contener al menos un dígito."
        )
    if not SPECIAL_CHARS_REGEX.search(password):
        _raise_policy_error(
            "La contraseña debe contener al menos un carácter especial."
        )


def _validate_forbidden_fragments(
    email: str, password: str, username: str | None = None
) -> None:
    pw_lower = password.lower()
    email_local = email.split("@", 1)[0].lower()
    if len(email_local) >= MIN_LOCAL_PART_LENGTH and email_local in pw_lower:
        _raise_policy_error(
            "La contraseña no puede contener la parte local del email."
        )
    if username and username.lower() in pw_lower:
        _raise_policy_error(
            "La contraseña no puede contener el nombre de usuario."
        )


def validate_register_password(
    email: str, password: str, username: str | None = None
) -> None:
    """Valida la política estricta de contraseñas del contrato antes de enviar."""
    _validate_password_rules(password)
    _validate_forbidden_fragments(email=email, password=password, username=username)


def validate_login_credentials(identifier: str, password: str) -> None:
    """Rechaza credenciales de login vacías antes de enviar la petición (RS-02).

    Debe poder recibir valores vacíos (o no válidos) para rechazarlos de forma
    explícita, por lo que no impone precondición sobre su entrada. Solo exige
    que ambos campos tengan contenido: en login NO se aplican las reglas de
    complejidad del registro, eso lo decide el Backend.
    """
    if not isinstance(identifier, str) or not identifier:
        raise ContratoError(
            EMPTY_CREDENTIALS,
            "El identificador no puede estar vacío.",
        )
    if not isinstance(password, str) or not password:
        raise ContratoError(
            EMPTY_CREDENTIALS,
            "La contraseña no puede estar vacía.",
        )

@dataclass
class LoginResult:
    success: bool
    error_code: str | None = None


class AuthService:
    """Gestiona el registro y autenticación de usuarios."""

    def __init__(self, http_client: Any, session_manager: SessionManager | None = None):
        self.http_client = http_client
        self.session_manager = (
            session_manager
            if session_manager is not None
            else SessionManager()
        )

    def register(self, email: str, password: str, username: str | None = None) -> Any:
        """Valida los datos según la política de contraseñas y envía el registro."""
        validate_register_password(email=email, password=password, username=username)
        payload = {
            "email": email,
            "password": password,
        }
        if username is not None:
            payload["username"] = username
        return self.http_client.post("/api/v1/auth/register", json=payload)

    @snapshot(
        lambda self: self.session_manager.get_access_token(), name="token_previo"
    )
    @ensure(
        lambda self, result, OLD: result.success
                                  or self.session_manager.get_access_token() == OLD.token_previo,
        error=lambda: ContratoError(
            SESSION_CONTRACT_VIOLATION,
            "Un login fallido no puede establecer una sesión nueva.",
        ),
    )
    def login(self, identifier: str, password: str) -> LoginResult:
        """Valida que las credenciales no estén vacías y envía el login."""
        # Precondición de la construcción de la petición: campos no vacíos.
        validate_login_credentials(identifier=identifier, password=password)
        response = self.http_client.post(
            "/api/v1/auth/login",
            json={
                "identifier": identifier,
                "password": password,
            },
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

    def logout(self) -> None:
        """Cierra la sesión en el backend y elimina el token de memoria."""
        response = self.http_client.post(
            "/api/v1/auth/logout",
            headers={
                "X-Requested-With": "PWA",
            },
        )

        if response.status_code != 204:
            raise ContratoError(
                INVALID_AUTH_RESPONSE,
                f"Unexpected logout response status: {response.status_code}",
            )

        self.session_manager.clear_session()
