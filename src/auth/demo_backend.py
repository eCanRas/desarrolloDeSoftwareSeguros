"""Backend simulado en memoria para la opción --demo de la CLI y las pruebas.

NO es un backend real: no abre puertos, sus usuarios son ficticios y la firma del token
son 64 bytes aleatorios. La integridad se comprueba comparando el token completo con los
emitidos, de modo que cualquier alteración se rechaza igual que con una firma inválida.
"""
import base64
import hmac
import json as jsonlib
import secrets
import time
import uuid
from typing import Any

from auth.authorization import DEFAULT_AUDIENCE
from auth.endpoints import (
    CSRF_HEADER, CSRF_VALUE, LOGIN_ENDPOINT, LOGOUT_ENDPOINT, PERMISSIONS_ENDPOINT,
)
from auth.rbac import Role, resolve_permissions
from auth.transport import UrllibResponse

DEMO_BASE_URL = "https://demo.beso.invalid"  # .invalid nunca se resuelve (RFC 2606)
DEMO_PASSWORD = "Demo-BeSo-2026!"  # nosec B105 - contraseña ficticia de demostración
DEMO_USERS: dict[str, tuple[Role, ...]] = {
    "usuario": (Role.USER,),
    "gestor_ia": (Role.AI_MANAGER,),
    "administrador": (Role.ADMINISTRATOR,),
    "multirrol": (Role.USER, Role.AI_MANAGER),
    "sin_roles": (),
}


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _respond(status: int, body: Any = None) -> UrllibResponse:
    return UrllibResponse(status, b"" if body is None else jsonlib.dumps(body).encode())


def _error(status: int, code: str) -> UrllibResponse:
    return _respond(status, {"error": {"code": code, "message": code}})


class DemoBackend:
    """Implementa HttpTransport para login, permisos y logout."""

    def __init__(self) -> None:
        self._issued: dict[str, dict[str, Any]] = {}

    def claims_of(self, token: str) -> dict[str, Any]:
        """Devuelve los claims de un token emitido y vigente."""
        return dict(self._issued[token])

    def post(
        self, url: str, *, json: Any = None, headers: dict[str, str] | None = None
    ) -> UrllibResponse:
        headers = headers or {}
        endpoint = url.removeprefix(DEMO_BASE_URL)
        if endpoint == LOGIN_ENDPOINT:
            return self._login(json)
        if headers.get(CSRF_HEADER) != CSRF_VALUE:
            return _error(403, "CSRF_HEADER_REQUIRED")
        if endpoint == PERMISSIONS_ENDPOINT:
            return self._permissions(headers.get("Authorization", ""))
        if endpoint == LOGOUT_ENDPOINT:
            self._issued.clear()
            return _respond(204)
        return _error(404, "NOT_FOUND")

    def _login(self, credentials: dict[str, str]) -> UrllibResponse:
        identifier = credentials["identifier"]
        valid_password = hmac.compare_digest(
            credentials["password"].encode(), DEMO_PASSWORD.encode()
        )
        if identifier not in DEMO_USERS or not valid_password:
            return _error(401, "AUTH_INVALID_CREDENTIALS")
        now = int(time.time())
        subject = str(uuid.uuid4())
        claims = {
            "iss": DEMO_BASE_URL, "aud": DEFAULT_AUDIENCE, "sub": subject,
            "jti": str(uuid.uuid4()), "iat": now, "nbf": now, "exp": now + 900, "tv": 1,
            "scope": "pwa:access", "roles": list(DEMO_USERS[identifier]),
        }
        header = {"alg": "EdDSA", "typ": "at+jwt", "kid": "demo"}
        token = ".".join((
            _encode(jsonlib.dumps(header).encode()),
            _encode(jsonlib.dumps(claims).encode()),
            _encode(secrets.token_bytes(64)),
        ))
        self._issued[token] = claims
        return _respond(200, {
            "access_token": token,
            "token_type": "Bearer",  # nosec B105 - tipo de token, no una contraseña
            "expires_in_seconds": 900,
            "user": {
                "user_id": subject, "email": f"{identifier}@example.com",
                "username": identifier, "status": "ACTIVE",
                "created_at_utc": "2026-12-01T00:00:00Z",
            },
        })

    def _permissions(self, authorization: str) -> UrllibResponse:
        claims = self._issued.get(authorization.removeprefix("Bearer "))
        if claims is None or time.time() >= claims["exp"]:
            return _error(401, "ACCESS_TOKEN_INVALID")
        roles = [Role(role) for role in claims["roles"]]
        return _respond(200, {
            "sub": claims["sub"], "jti": claims["jti"], "tv": claims["tv"],
            "roles": roles, "permissions": sorted(resolve_permissions(roles)),
        })
