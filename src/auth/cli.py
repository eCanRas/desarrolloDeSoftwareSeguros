"""Aplicación de consola para consultar los roles y permisos de un usuario."""
import argparse
import os
import sys
from collections.abc import Sequence
from getpass import getpass

from auth.demo_backend import DEMO_BASE_URL, DEMO_PASSWORD, DEMO_USERS, DemoBackend
from auth.errores import ContratoError
from auth.factory import create_auth_service, create_authorization_service
from auth.rbac import AccessContext
from auth.service import AuthService
from auth.transport import UrllibTransport

BASE_URL_VARIABLE = "BESO_API_URL"
EXIT_OK, EXIT_ERROR, EXIT_CANCELLED = 0, 1, 130


def _parse_arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Inicia sesión y muestra los roles y permisos del usuario.",
        epilog=(
            f"Usuarios de --demo: {', '.join(DEMO_USERS)}. "
            f"Contraseña ficticia común: {DEMO_PASSWORD}"
        ),
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--base-url", help=f"URL HTTPS del backend (o variable {BASE_URL_VARIABLE})"
    )
    target.add_argument(
        "--demo", action="store_true", help="usa un backend simulado en memoria"
    )
    arguments = parser.parse_args(argv)
    if not arguments.demo:
        arguments.base_url = arguments.base_url or os.environ.get(BASE_URL_VARIABLE)
        if not arguments.base_url:
            parser.error(f"indica --base-url, {BASE_URL_VARIABLE} o --demo")
    return arguments


def _print_access(identifier: str, context: AccessContext) -> None:
    # repr() neutraliza los caracteres de control que pudiera contener la entrada.
    print(f"\nSesión iniciada: {identifier!r} (id {context.subject})")
    print("Roles:")
    for role, permissions in sorted(context.roles.items()):
        print(f"  - {role}: {', '.join(sorted(permissions)) or 'sin permisos'}")
    if not context.roles:
        print("  (ninguno)")
    print("Permisos efectivos:")
    for permission in sorted(context.permissions):
        print(f"  - {permission}")
    if not context.permissions:
        print("  (ninguno)")


def _print_error(error: ContratoError) -> None:
    print(f"Error [{error.code}]: {error}", file=sys.stderr)


def _close_session(auth: AuthService) -> None:
    try:
        auth.logout()
    except ContratoError:
        auth.session_manager.clear_session()
        print("Aviso: el backend no ha confirmado el cierre de sesión.", file=sys.stderr)


def _run(auth: AuthService) -> int:
    identifier = input("Usuario: ")
    password = getpass("Contraseña: ")
    if not auth.login(identifier, password).success:
        print("Credenciales incorrectas.", file=sys.stderr)
        return EXIT_ERROR
    try:
        _print_access(identifier, create_authorization_service(auth).get_access_context())
    finally:
        _close_session(auth)
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Ejecuta la aplicación y devuelve su código de salida."""
    arguments = _parse_arguments(argv)
    if arguments.demo:
        print("MODO DEMO: backend simulado en memoria (usuarios en --help).")
        auth = create_auth_service(DEMO_BASE_URL, DemoBackend())
    else:
        auth = create_auth_service(arguments.base_url, UrllibTransport())
    try:
        return _run(auth)
    except ContratoError as error:
        _print_error(error)
        return EXIT_ERROR
    except (KeyboardInterrupt, EOFError):
        print("\nOperación cancelada.", file=sys.stderr)
        return EXIT_CANCELLED
