"""Validaciones de las credenciales según el contrato de la API."""

import re

from auth.errores import (
    ContratoError,
    EMPTY_CREDENTIALS,
    PASSWORD_POLICY_VIOLATION,
)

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
    if not isinstance(password, str) or not (
        MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
    ):
        _raise_policy_error(
            f"La contraseña debe tener entre {MIN_PASSWORD_LENGTH} y "
            f"{MAX_PASSWORD_LENGTH} caracteres."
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
        _raise_policy_error("La contraseña debe contener al menos un dígito.")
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
    """Aplica la política existente de registro sin modificar sus reglas."""
    _validate_password_rules(password)
    _validate_forbidden_fragments(email, password, username)


def validate_login_credentials(identifier: str, password: str) -> None:
    """Rechaza campos vacíos o no textuales sin aplicar la política de registro."""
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
