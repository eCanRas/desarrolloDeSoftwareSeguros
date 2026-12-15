"""P10 — CLI de extremo a extremo contra el backend simulado en memoria.

Secure Tropos: recorre los objetivos de cada <<Agent>> y los intentos de Usuario_malicioso.
"""
import unittest
from unittest.mock import Mock

from auth.cli import MAX_LOGIN_ATTEMPTS, main
from auth.demo_backend import DEMO_BASE_URL, DEMO_PASSWORD, DEMO_USERS, DemoBackend
from auth.endpoints import LOGIN_ENDPOINT, LOGOUT_ENDPOINT, PERMISSIONS_ENDPOINT
from auth.errores import ACCESS_TOKEN_REJECTED, ContratoError
from auth.factory import create_auth_service, create_authorization_service
from auth.rbac import Permission
from p10_helpers import EXPECTED_POLICY, encode, make_auth_response


class RecordingBackend(DemoBackend):
    def __init__(self):
        super().__init__()
        self.requests = []
        self.tokens = []

    def post(self, url, **kwargs):
        self.requests.append(url.removeprefix(DEMO_BASE_URL))
        response = super().post(url, **kwargs)
        if url.endswith(LOGIN_ENDPOINT) and response.status_code == 200:
            self.tokens.append(response.json()["access_token"])
        return response


class TestP10Cli(unittest.TestCase):
    def run_cli(self, user, password=DEMO_PASSWORD, argv=("--demo",), transport=None):
        self.backend = transport or RecordingBackend()
        self.lines = []
        self.ask = Mock(return_value=user)
        self.ask_password = Mock(return_value=password)
        code = main(
            list(argv), ask=self.ask, ask_password=self.ask_password,
            show=self.lines.append, transport=self.backend,
        )
        return code, "\n".join(self.lines)

    def test_muestra_roles_y_permisos_de_cada_usuario(self):
        """Tropos: Usuario_leg_timo, Gestor_de_Administrador_de_IA y Administrator."""
        for user, roles in DEMO_USERS.items():
            with self.subTest(user=user):
                code, output = self.run_cli(user)
                self.assertEqual(code, 0)
                granted = set().union(*(EXPECTED_POLICY[role.value] for role in roles))
                for role in EXPECTED_POLICY:
                    self.assertEqual(f"  - {role}" in self.lines, role in roles)
                for permission in Permission:
                    mark = "x" if permission.value in granted else " "
                    self.assertIn(f"  [{mark}] {permission.value}", output)

    def test_cierra_la_sesion_al_terminar(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones."""
        self.run_cli("usuario")
        self.assertEqual(
            self.backend.requests, [LOGIN_ENDPOINT, PERMISSIONS_ENDPOINT, LOGOUT_ENDPOINT]
        )

    def test_no_muestra_contrasena_ni_token(self):
        """DSM: Exposici_n_de_datos_sensibles_cacheados."""
        _, output = self.run_cli("usuario", password=DEMO_PASSWORD)
        self.assertNotIn(self.backend.tokens[0], output)
        _, output = self.run_cli("usuario", password="Secreta-incorrecta-1")
        self.assertNotIn("Secreta-incorrecta-1", output)

    def test_login_fallido_es_opaco_y_limitado(self):
        """Tropos: Usuario_malicioso / Protecci_n_DDoS_y_Rate_Limiting; contrato 2.5."""
        self.assertEqual(MAX_LOGIN_ATTEMPTS, 3)
        code, unknown = self.run_cli("no-existe")
        self.assertEqual(code, 1)
        self.assertEqual(self.backend.requests, [LOGIN_ENDPOINT] * MAX_LOGIN_ATTEMPTS)
        _, wrong = self.run_cli("usuario", password="incorrecta")
        self.assertEqual(unknown, wrong)

    def test_credenciales_vacias_no_llegan_al_backend(self):
        """Tropos: Validar_los_datos_del_usuario."""
        code, _ = self.run_cli("", password="")
        self.assertEqual(code, 1)
        self.assertEqual(self.backend.requests, [])
        self.assertEqual(self.ask.call_count, MAX_LOGIN_ATTEMPTS)

    def test_http_se_rechaza_sin_enviar_credenciales(self):
        """DSM: Vulnerabilidad_de_escucha_en_canales_de_red_abiertos."""
        transport = Mock(spec=["post"])
        code, output = self.run_cli(
            "usuario", argv=("--base-url", "http://api.example.com"), transport=transport
        )
        self.assertEqual(code, 1)
        self.assertIn("INSECURE_TRANSPORT", output)
        transport.post.assert_not_called()

    def test_error_del_servidor_no_llega_a_la_terminal(self):
        """DSM: Dom_based_Injection; texto remoto con secuencias de control."""
        class Hostile(RecordingBackend):
            def post(self, url, **kwargs):
                response = super().post(url, **kwargs)
                if url.endswith(PERMISSIONS_ENDPOINT):
                    body = response.json()
                    body["roles"] = ["\x1b[2J<script>administrador</script>"]
                    return Mock(status_code=200, json=lambda: body)
                return response

        code, output = self.run_cli("usuario", transport=Hostile())
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("script", output)
        self.assertEqual(self.backend.requests[-1], LOGOUT_ENDPOINT)

    def test_logout_fallido_se_avisa(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones."""
        class NoLogout(RecordingBackend):
            def post(self, url, **kwargs):
                if url.endswith(LOGOUT_ENDPOINT):
                    return Mock(status_code=500)
                return super().post(url, **kwargs)

        code, output = self.run_cli("usuario", transport=NoLogout())
        self.assertEqual(code, 1)
        self.assertIn("no ha confirmado el cierre", output)

    def test_interrupcion_del_usuario(self):
        """Funcional: Ctrl+C o fin de entrada no muestran una traza."""
        for error in (KeyboardInterrupt, EOFError):
            with self.subTest(error=error):
                code = main(["--demo"], ask=Mock(side_effect=error), ask_password=Mock(),
                            show=Mock(), transport=RecordingBackend())
                self.assertEqual(code, 130)


class TestP10TokenManipulado(unittest.TestCase):
    def test_backend_detecta_roles_alterados_en_el_token(self):
        """DSM: Man_in_theMiddle; Tropos: Usuario_malicioso se autoasigna administrador."""
        backend = DemoBackend()
        auth = create_auth_service(DEMO_BASE_URL, backend)
        self.assertTrue(auth.login("usuario", DEMO_PASSWORD).success)
        session = auth.session_manager
        authorization = create_authorization_service(
            DEMO_BASE_URL, backend, session, issuer=DEMO_BASE_URL
        )
        claims = backend.claims_of(session.get_access_token())
        header, _, signature = session.get_access_token().split(".")
        forged = f"{header}.{encode({**claims, 'roles': ['administrador']})}.{signature}"
        session.process_auth_response(make_auth_response(forged))
        with self.assertRaises(ContratoError) as ctx:
            authorization.load()
        self.assertEqual(ctx.exception.code, ACCESS_TOKEN_REJECTED)
        self.assertFalse(authorization.has_permission(Permission.DEFINE_PRODUCTS))

    def test_token_revocado_tras_logout(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones; reutilización del token."""
        backend = DemoBackend()
        auth = create_auth_service(DEMO_BASE_URL, backend)
        auth.login("administrador", DEMO_PASSWORD)
        stolen = auth.session_manager.get_access_token()
        auth.logout()
        auth.session_manager.process_auth_response(make_auth_response(stolen))
        authorization = create_authorization_service(
            DEMO_BASE_URL, backend, auth.session_manager, issuer=DEMO_BASE_URL
        )
        with self.assertRaises(ContratoError) as ctx:
            authorization.load()
        self.assertEqual(ctx.exception.code, ACCESS_TOKEN_REJECTED)


if __name__ == "__main__":
    unittest.main()
