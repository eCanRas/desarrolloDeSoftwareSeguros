import re
from dataclasses import dataclass

from auth.errores import (
    AUTH_INVALID_CREDENTIALS,
    ContratoError,
    INVALID_AUTH_RESPONSE,
    PASSWORD_POLICY_VIOLATION,
    EMPTY_CREDENTIALS,
)
from auth.session import SessionManager

SPECIAL_CHARS_REGEX = re.compile(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]")
UPPER_REGEX = re.compile(r"[A-Z]")
LOWER_REGEX = re.compile(r"[a-z]")
DIGIT_REGEX = re.compile(r"\d", re.ASCII)
WHITESPACE_OR_CTRL_REGEX = re.compile(r"[\s\x00-\x08\x0e-\x1b\x7f]")


def validate_register_password(
    email: str, password: str, username: str | None = None
) -> None:
    """Valida la política estricta de contraseñas del contrato antes de enviar."""
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña debe tener entre 12 y 128 caracteres.",
        )
    if WHITESPACE_OR_CTRL_REGEX.search(password):
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña no puede contener espacios ni caracteres de control.",
        )
    if not UPPER_REGEX.search(password):
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña debe contener al menos una letra mayúscula.",
        )
    if not LOWER_REGEX.search(password):
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña debe contener al menos una letra minúscula.",
        )
    if not DIGIT_REGEX.search(password):
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña debe contener al menos un dígito.",
        )
    if not SPECIAL_CHARS_REGEX.search(password):
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña debe contener al menos un carácter especial.",
        )

    pw_lower = password.lower()
    email_local = email.split("@", 1)[0].lower()
    if len(email_local) >= 3 and email_local in pw_lower:
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña no puede contener la parte local del email.",
        )
    if username and username.lower() in pw_lower:
        raise ContratoError(
            PASSWORD_POLICY_VIOLATION,
            "La contraseña no puede contener el nombre de usuario.",
        )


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

    def __init__(self, http_client, session_manager=None):
        self.http_client = http_client
        self.session_manager = (
            session_manager
            if session_manager is not None
            else SessionManager()
        )

    def register(self, email, password, username=None):
        """Valida los datos según la política de contraseñas y envía el registro."""
        validate_register_password(email=email, password=password, username=username)
        payload = {
            "email": email,
            "password": password,
        }
        if username is not None:
            payload["username"] = username
        return self.http_client.post("/api/v1/auth/register", json=payload)

    def login(self, identifier, password):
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

    def logout(self):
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
