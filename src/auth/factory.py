"""Punto de composición del servicio para su uso normal."""
import time
from collections.abc import Callable

from auth.SecureHttpClient import SecureHttpClient
from auth.authorization import DEFAULT_AUDIENCE, AuthorizationService
from auth.authorization_proxy import AuthorizationApiProxy
from auth.interfaces import HttpTransport
from auth.proxy import AuthApiProxy
from auth.service import AuthService
from auth.session import SessionManager


def create_auth_service(
    base_url: str,
    transport: HttpTransport,
    session_manager: SessionManager | None = None,
) -> AuthService:
    """Construye el servicio con el proxy y el cliente HTTPS encadenados."""
    secure_client = SecureHttpClient(base_url=base_url, http_client=transport)
    proxy = AuthApiProxy(secure_client)
    return AuthService(http_client=proxy, session_manager=session_manager)


def create_authorization_service(
    base_url: str,
    transport: HttpTransport,
    session_manager: SessionManager,
    *,
    issuer: str,
    audience: str = DEFAULT_AUDIENCE,
    clock: Callable[[], float] = time.time,
) -> AuthorizationService:
    """Construye la autorización RBAC sobre la misma sesión que usa AuthService."""
    secure_client = SecureHttpClient(base_url=base_url, http_client=transport)
    return AuthorizationService(
        AuthorizationApiProxy(secure_client),
        session_manager,
        issuer=issuer,
        audience=audience,
        clock=clock,
    )
