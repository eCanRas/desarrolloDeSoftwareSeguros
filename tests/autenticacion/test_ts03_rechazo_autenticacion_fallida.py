"""
TS-03 — Rechazo de una autenticación fallida (Requisito RS-07).

Verifica que, ante un HTTP 401 (AUTH_INVALID_CREDENTIALS), AuthService no
establece sesión: no se guarda access token, is_authenticated() es False y
no se escribe en localStorage ni sessionStorage.

Diseño por Contrato: postcondición de login() que garantiza que un login
fallido, partiendo de una sesión no autenticada, no establece una nueva sesión.
"""
import unittest
from unittest.mock import Mock

from auth.service import AuthService
from auth.session import SessionManager

LOGIN_ENDPOINT = "/api/v1/auth/login"
IDENTIFIER_VALIDO = "usuario@example.com"
CLAVE_FORMATO_VALIDO = "Formato-Valido-123!"  # credencial ficticia


def build_401_response() -> Mock:
    """Respuesta HTTP 401 conforme al contrato de error."""
    response = Mock(spec=["status_code", "json"])
    response.status_code = 401
    response.json.return_value = {
        "error": {"code": "AUTH_INVALID_CREDENTIALS", "message": "Credenciales incorrectas"}
    }
    return response


class TestTS03RechazoAutenticacionFallida(unittest.TestCase):
    def setUp(self):
        # Almacenamiento del navegador simulado
        self.local_storage = Mock(spec=["getItem", "setItem", "removeItem", "clear"])
        self.session_storage = Mock(spec=["getItem", "setItem", "removeItem", "clear"])

        # 1) Componente inicializado sin sesión activa
        self.session_manager = SessionManager(
            local_storage=self.local_storage,
            session_storage=self.session_storage,
        )

        # 2) Cliente HTTP simulado que devuelve 401
        self.http_client = Mock(spec=["post"])
        self.http_client.post.return_value = build_401_response()

        self.service = AuthService(
            http_client=self.http_client,
            session_manager=self.session_manager,
        )

    def test_rechazo_autenticacion_fallida(self):
        # Precondición: no hay sesión antes del login
        self.assertFalse(self.session_manager.is_authenticated())

        # 3) login() con credenciales de formato válido que el backend rechaza
        result = self.service.login(
            identifier=IDENTIFIER_VALIDO,
            password=CLAVE_FORMATO_VALIDO,
        )

        # 4) Se realiza la petición al endpoint de login
        self.http_client.post.assert_called_once()
        args, kwargs = self.http_client.post.call_args
        self.assertEqual(args[0], LOGIN_ENDPOINT)
        self.assertEqual(
            kwargs["json"],
            {"identifier": IDENTIFIER_VALIDO, "password": CLAVE_FORMATO_VALIDO},
        )

        # 5) El resultado indica fallo de autenticación
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "AUTH_INVALID_CREDENTIALS")

        # 6) No se establece sesión
        self.assertIsNone(self.session_manager.get_access_token())
        self.assertFalse(self.session_manager.is_authenticated())

        # 7) Ninguna interacción con el almacenamiento del navegador
        self.assertEqual(self.local_storage.method_calls, [])
        self.assertEqual(self.session_storage.method_calls, [])


if __name__ == "__main__":
    unittest.main()