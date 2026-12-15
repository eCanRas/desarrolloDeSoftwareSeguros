"""Aplicación de consola: inicia sesión y muestra los roles y permisos asignados.

DSM Web_App -> Integridad_y_Control_de_la_interfaz_de_usuario: solo se imprimen textos
propios, códigos de error locales y valores ya validados; nunca texto del servidor.
"""
import argparse
import getpass
from collections.abc import Callable, Sequence

from auth.authorization import AuthorizationService
from auth.demo_backend import DEMO_BASE_URL, DEMO_PASSWORD, DEMO_USERS, DemoBackend
from auth.errores import EMPTY_CREDENTIALS, ContratoError
from auth.factory import create_auth_service, create_authorization_service
from auth.interfaces import HttpTransport
from auth.rbac import Permission
from auth.service import AuthService
from auth.transport import UrllibTransport

# Tropos: Protecci_n_DDoS_y_Rate_Limiting. El límite real corresponde al backend.
MAX_LOGIN_ATTEMPTS = 3
EXIT_OK, EXIT_FAILURE, EXIT_INTERRUPTED = 0, 1, 130

Ask = Callable[[str], str]
Show = Callable[[str], None]


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inicia sesión en BeSo y consulta sus roles y permisos."
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--demo", action="store_true", help="usa un backend simulado en memoria")
    target.add_argument("--base-url", help="URL HTTPS del backend")
    parser.add_argument("--issuer", help="claim 'iss' esperado (por defecto, la URL del backend)")
    return parser.parse_args(argv)


def _login(auth: AuthService, ask: Ask, ask_password: Ask, show: Show) -> bool:
    for _ in range(MAX_LOGIN_ATTEMPTS):
        identifier = ask("Usuario: ")
        password = ask_password("Contraseña: ")
        try:
            if auth.login(identifier, password).success:
                return True
            show("Credenciales no válidas.")
        except ContratoError as error:
            if error.code != EMPTY_CREDENTIALS:
                raise
            show("El usuario y la contraseña son obligatorios.")
    show("Se ha alcanzado el número máximo de intentos.")
    return False


def _show_authorization(authorization: AuthorizationService, show: Show) -> None:
    context = authorization.load()
    show(f"\nSesión iniciada. Identificador: {context.subject}")
    show("Roles:")
    for role in sorted(context.roles):
        show(f"  - {role}")
    if not context.roles:
        show("  (ninguno)")
    show("Permisos ([x] concedido, [ ] denegado):")
    for permission in Permission:
        mark = "x" if authorization.has_permission(permission) else " "
        show(f"  [{mark}] {permission}")


def _logout(auth: AuthService, show: Show) -> bool:
    try:
        auth.logout()
    except ContratoError:
        auth.session_manager.clear_session()
        show("Aviso: el backend no ha confirmado el cierre de sesión.")
        return False
    show("\nSesión cerrada.")
    return True


def _run(
    auth: AuthService, authorization: AuthorizationService,
    ask: Ask, ask_password: Ask, show: Show,
) -> int:
    if not _login(auth, ask, ask_password, show):
        return EXIT_FAILURE
    try:
        _show_authorization(authorization, show)
    finally:
        closed = _logout(auth, show)
    return EXIT_OK if closed else EXIT_FAILURE


def main(
    argv: Sequence[str] | None = None,
    *,
    ask: Ask = input,
    ask_password: Ask = getpass.getpass,
    show: Show = print,
    transport: HttpTransport | None = None,
) -> int:
    """Ejecuta la CLI y devuelve su código de salida."""
    args = _parse_args(argv)
    base_url = DEMO_BASE_URL if args.demo else args.base_url
    if transport is None:
        transport = DemoBackend() if args.demo else UrllibTransport()
    if args.demo:
        show("MODO DEMO: backend simulado, sin conexión de red.")
        show(f"Usuarios: {', '.join(DEMO_USERS)}. Contraseña: {DEMO_PASSWORD}")
    auth = create_auth_service(base_url, transport)
    authorization = create_authorization_service(
        base_url, transport, auth.session_manager,
        issuer=args.issuer or base_url.rstrip("/"),
    )
    try:
        return _run(auth, authorization, ask, ask_password, show)
    except ContratoError as error:
        show(f"No se ha podido completar la operación ({error.code}).")
        return EXIT_FAILURE
    except (KeyboardInterrupt, EOFError):
        show("\nOperación cancelada.")
        return EXIT_INTERRUPTED
