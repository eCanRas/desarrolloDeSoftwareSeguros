"""Punto de composición del servicio para su uso normal."""
import time
from collections.abc import Callable

from auth.SecureHttpClient import SecureHttpClient
from auth.interfaces import HttpTransport
from auth.proxy import AuthApiProxy
from auth.rbac import AuthorizationService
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
    auth_service: AuthService, clock: Callable[[], float] = time.time
) -> AuthorizationService:
    """Construye el servicio RBAC sobre el mismo cliente y la misma sesión."""
    return AuthorizationService(
        http_client=auth_service.http_client,
        session_manager=auth_service.session_manager,
        clock=clock,
    )
