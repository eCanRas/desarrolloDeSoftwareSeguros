"""Pruebas de la aplicación de consola, incluido su punto de entrada."""
import contextlib
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from auth.cli import main
from auth.demo_backend import DEMO_PASSWORD, DemoBackend
from auth.endpoints import LOGIN_ENDPOINT, LOGOUT_ENDPOINT, PERMISSIONS_ENDPOINT
from auth.errores import TRANSPORT_FAILURE, ContratoError
from auth.factory import create_auth_service, create_authorization_service
from p10_helpers import http_response

BASE_URL = "https://api.example.com"
MAIN = Path(__file__).resolve().parents[2] / "src" / "main.py"


class SpyTransport:
    """Registra las llamadas y permite sustituir respuestas concretas."""

    def __init__(self, overrides=None):
        self.backend = DemoBackend()
        self.overrides = overrides or {}
        self.calls = []

    def post(self, url, **kwargs):
        endpoint = url.removeprefix(BASE_URL)
        self.calls.append(endpoint)
        override = self.overrides.get(endpoint)
        if isinstance(override, Exception):
            raise override
        return override or self.backend.post(url, **kwargs)


class TestP10Cli(unittest.TestCase):
    def run_cli(self, argv, transport=None, identifier="editor", password=DEMO_PASSWORD):
        out, err = io.StringIO(), io.StringIO()
        prompt = {"side_effect": password} if isinstance(password, type) else {
            "return_value": password
        }
        with (
            patch("auth.cli.UrllibTransport", return_value=transport),
            patch("builtins.input", return_value=identifier),
            patch("auth.cli.getpass", **prompt),
            patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err),
        ):
            try:
                code = main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_muestra_roles_y_permisos_y_cierra_sesion(self):
        transport = SpyTransport()
        code, out, err = self.run_cli(["--base-url", BASE_URL], transport)
        self.assertEqual((code, err), (0, ""))
        for text in ("editor", "documents:read", "documents:write"):
            self.assertIn(text, out)
        self.assertNotIn("users:manage", out)
        self.assertEqual(
            transport.calls, [LOGIN_ENDPOINT, PERMISSIONS_ENDPOINT, LOGOUT_ENDPOINT]
        )

    def test_demo_con_usuario_sin_roles(self):
        code, out, _ = self.run_cli(["--demo"], identifier="sinroles")
        self.assertEqual(code, 0)
        self.assertIn("ninguno", out)

    def test_credenciales_incorrectas_no_consultan_permisos(self):
        for identifier in ("editor", "inexistente"):
            with self.subTest(identifier=identifier):
                transport = SpyTransport()
                code, out, err = self.run_cli(
                    ["--base-url", BASE_URL], transport, identifier, "dato-incorrecto"
                )
                self.assertEqual(code, 1)
                self.assertIn("Credenciales incorrectas", err)
                self.assertNotIn("dato-incorrecto", out + err)
                self.assertEqual(transport.calls, [LOGIN_ENDPOINT])

    def test_fallo_al_consultar_permisos_cierra_sesion(self):
        transport = SpyTransport({PERMISSIONS_ENDPOINT: http_response(500)})
        code, out, err = self.run_cli(["--base-url", BASE_URL], transport)
        self.assertEqual(code, 1)
        self.assertNotIn("documents:read", out)
        self.assertIn("INVALID_AUTHORIZATION_RESPONSE", err)
        self.assertEqual(transport.calls[-1], LOGOUT_ENDPOINT)

    def test_avisa_si_el_backend_no_confirma_el_logout(self):
        for failure in (http_response(500), ContratoError(TRANSPORT_FAILURE, "fallo")):
            with self.subTest(failure=type(failure).__name__):
                transport = SpyTransport({LOGOUT_ENDPOINT: failure})
                code, out, err = self.run_cli(["--base-url", BASE_URL], transport)
                self.assertEqual(code, 0)
                self.assertIn("documents:read", out)
                self.assertIn("cierre de sesión", err)

    def test_rechaza_http_sin_enviar_credenciales(self):
        transport = Mock(spec=["post"])
        code, _, err = self.run_cli(["--base-url", "http://api.example.com"], transport)
        self.assertEqual(code, 1)
        self.assertIn("INSECURE_TRANSPORT", err)
        transport.post.assert_not_called()

    def test_exige_indicar_backend_o_demo(self):
        self.assertEqual(self.run_cli([])[0], 2)
        self.assertEqual(self.run_cli(["--demo", "--base-url", BASE_URL])[0], 2)

    def test_no_admite_contrasena_como_argumento(self):
        self.assertEqual(self.run_cli(["--demo", "--password", "x"])[0], 2)

    def test_credenciales_vacias_y_cancelacion(self):
        self.assertEqual(self.run_cli(["--demo"], identifier="")[0], 1)
        self.assertEqual(self.run_cli(["--demo"], password=KeyboardInterrupt)[0], 130)
        self.assertEqual(self.run_cli(["--demo"], password=EOFError)[0], 130)

    def test_no_muestra_token_ni_contrasena(self):
        transport = SpyTransport()
        _, out, err = self.run_cli(["--base-url", BASE_URL], transport)
        self.assertNotIn(DEMO_PASSWORD, out + err)
        self.assertNotIn("Bearer", out + err)
        self.assertNotIn("eyJ", out + err)

    def test_main_es_ejecutable(self):
        result = subprocess.run(
            [sys.executable, str(MAIN), "--help"], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--demo", result.stdout)


class TestP10DemoBackend(unittest.TestCase):
    """El backend de demostración debe respetar las garantías del contrato."""

    def setUp(self):
        self.backend = DemoBackend()
        self.auth = create_auth_service(BASE_URL, self.backend)
        self.rbac = create_authorization_service(self.auth)

    def test_rechaza_token_alterado(self):
        self.auth.login("viewer", DEMO_PASSWORD)
        token = self.auth.session_manager.get_access_token()
        altered = token[:-1] + ("A" if token[-1] != "A" else "B")
        response = self.backend.post(
            BASE_URL + PERMISSIONS_ENDPOINT, headers={"Authorization": f"Bearer {altered}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_revoca_token_tras_logout(self):
        self.auth.login("admin", DEMO_PASSWORD)
        token = self.auth.session_manager.get_access_token()
        self.assertTrue(self.rbac.has_permission("users:manage"))
        self.auth.logout()
        response = self.backend.post(
            BASE_URL + PERMISSIONS_ENDPOINT, headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
