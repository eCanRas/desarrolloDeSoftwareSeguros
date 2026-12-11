import re
from dataclasses import dataclass
from typing import Any

from icontract import ensure, require

from auth.errores import ContratoError, PASSWORD_POLICY_VIOLATION
from auth.session import SessionManager

LOGIN_ENDPOINT = "/auth/login"
REGISTER_ENDPOINT = "/api/v1/auth/register"
DEFAULT_INVALID_CREDENTIALS_CODE = "AUTH_INVALID_CREDENTIALS"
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


@dataclass
class LoginResult:
    success: bool
    error_code: str | None = None


def _extract_error_code(response: Any, default_code: str) -> str:
    if not hasattr(response, "json") or not callable(response.json):
        return default_code
    try:
        payload = response.json()
    except ValueError:
        return default_code
    if isinstance(payload, dict):
        error_obj = payload.get("error")
        if isinstance(error_obj, dict) and isinstance(error_obj.get("code"), str):
            return error_obj["code"]
    return default_code


class AuthService:
    """Gestiona el registro y autenticación de usuarios."""

    def __init__(self, http_client: Any, session_manager: SessionManager | None = None):
        self.http_client = http_client
        self.session_manager = (
            session_manager if session_manager is not None else SessionManager()
        )

    def register(self, email: str, password: str, username: str | None = None) -> Any:
        """Valida los datos según la política de contraseñas y envía el registro."""
        validate_register_password(email=email, password=password, username=username)
        payload: dict[str, Any] = {
            "email": email,
            "password": password,
        }
        if username is not None:
            payload["username"] = username
        return self.http_client.post(REGISTER_ENDPOINT, json=payload)

    @require(lambda email, password: isinstance(email, str) and isinstance(password, str))
    @ensure(
        lambda self, result: result.success or not self.session_manager.is_authenticated()
    )
    def login(self, email: str, password: str) -> LoginResult:
        """Autentica al usuario sin abrir sesión si las credenciales son inválidas."""
        response = self.http_client.post(
            LOGIN_ENDPOINT,
            json={
                "email": email,
                "password": password,
            },
        )

        if response.status_code == 401:
            error_code = _extract_error_code(
                response, default_code=DEFAULT_INVALID_CREDENTIALS_CODE
            )
            return LoginResult(success=False, error_code=error_code)

        raise NotImplementedError("Respuesta de login pendiente de implementar")

    def logout(self):
        response = self.http_client.post(
            LOGOUT_ENDPOINT,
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

