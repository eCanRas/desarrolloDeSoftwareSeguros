"""Backend simulado en memoria para la opción --demo y las pruebas.

No abre conexiones ni sustituye al backend real. La firma de sus tokens es
aleatoria: los reconoce comparándolos con los que ha emitido.
"""
import base64
import hmac
import json as json_module
import secrets
import time
import uuid
from typing import Any
from urllib.parse import urlparse

from auth.access_token import TOKEN_LIFETIME_SECONDS
from auth.endpoints import (
    AUTHORIZATION_HEADER, LOGIN_ENDPOINT, LOGOUT_ENDPOINT, PERMISSIONS_ENDPOINT,
)
from auth.errores import AUTH_INVALID_CREDENTIALS
from auth.transport import TransportResponse

DEMO_BASE_URL = "https://demo.invalid"
DEMO_PASSWORD = "Demo-Segura-2026!"  # nosec B105 - dato ficticio de la demostración
DEMO_USERS = {
    "admin": ("admin", "viewer"),
    "editor": ("editor",),
    "viewer": ("viewer",),
    "sinroles": (),
}
ROLE_PERMISSIONS = {
    "admin": ("users:read", "users:manage"),
    "editor": ("documents:read", "documents:write"),
    "viewer": ("documents:read",),
}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _respond(status: int, body: Any = None) -> TransportResponse:
    return TransportResponse(
        status, b"" if body is None else json_module.dumps(body).encode()
    )


def _issue_token(subject: str, token_id: str, roles: tuple[str, ...]) -> str:
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": "demo"}
    claims = {
        "iss": DEMO_BASE_URL, "aud": "pwa-client", "sub": subject, "jti": token_id,
        "iat": now, "nbf": now, "exp": now + TOKEN_LIFETIME_SECONDS,
        "tv": 1, "scope": "pwa:access", "roles": list(roles),
    }
    segments = [_b64url(json_module.dumps(part).encode()) for part in (header, claims)]
    return ".".join([*segments, _b64url(secrets.token_bytes(64))])


class DemoBackend:
    """Implementa HttpTransport con las respuestas del contrato."""

    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, Any]] = {}

    def post(
        self, url: str, *, json: Any = None, headers: dict[str, str] | None = None
    ) -> TransportResponse:
        endpoint = urlparse(url).path
        if endpoint == LOGIN_ENDPOINT:
            return self._login(json)
        if endpoint == PERMISSIONS_ENDPOINT:
            return self._permissions(headers or {})
        if endpoint == LOGOUT_ENDPOINT:
            self._sessions.clear()
            return _respond(204)
        return _respond(404)

    def _login(self, credentials: dict[str, str]) -> TransportResponse:
        identifier = credentials["identifier"]
        valid = hmac.compare_digest(
            credentials["password"].encode(), DEMO_PASSWORD.encode()
        )
        if not valid or identifier not in DEMO_USERS:
            error = {"code": AUTH_INVALID_CREDENTIALS, "message": "Credenciales incorrectas"}
            return _respond(401, {"error": error})

        roles = DEMO_USERS[identifier]
        subject, token_id = str(uuid.uuid4()), str(uuid.uuid4())
        token = _issue_token(subject, token_id, roles)
        self._sessions[token] = {
            "sub": subject,
            "jti": token_id,
            "roles": [
                {"name": role, "permissions": list(ROLE_PERMISSIONS[role])} for role in roles
            ],
        }
        return _respond(200, {
            "access_token": token,
            "token_type": "Bearer",  # nosec B105 - tipo de token, no un secreto
            "expires_in_seconds": TOKEN_LIFETIME_SECONDS,
            "user": {
                "user_id": subject,
                "email": f"{identifier}@example.com",
                "username": identifier,
                "status": "ACTIVE",
                "created_at_utc": "2026-01-01T00:00:00Z",
            },
        })

    def _permissions(self, headers: dict[str, str]) -> TransportResponse:
        token = headers.get(AUTHORIZATION_HEADER, "").removeprefix("Bearer ")
        access = self._sessions.get(token)
        return _respond(401) if access is None else _respond(200, access)
