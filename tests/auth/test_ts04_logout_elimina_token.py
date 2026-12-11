"""
TS-04 — Eliminación del access token al cerrar sesión (Requisito RS-08).

Verifica que logout() envía la petición de cierre de sesión al endpoint
correspondiente (con la cabecera anti-CSRF X-Requested-With: PWA) y elimina el
access token de la memoria local dejando la sesión inactiva.

Diseño por Contrato: SessionManager.clear_session() tiene como POSTCONDICIÓN
garantizar que get_access_token() sea None y is_authenticated() sea False.
"""
import unittest
from unittest.mock import Mock

from auth.service import AuthService
from auth.session import SessionManager

TOKEN_PRUEBA = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCJ9.payload_ficticio.firma_ficticia"

AUTH_RESPONSE_EXITO = {
    "access_token": TOKEN_PRUEBA,
    "token_type": "Bearer",
    "expires_in_seconds": 900,
    "user": {
        "user_id": "123e4567-e89b-12d3-a456-426614174000",
        "email": "usuario@example.com",
        "username": "usuario123",
        "status": "ACTIVE",
        "created_at_utc": "2026-01-01T00:00:00Z",
    },
}


class TestTS04EliminacionTokenLogout(unittest.TestCase):
    def setUp(self):
        # 1) Simular el cliente HTTP e inicializar la sesión usando la API real de SessionManager
        self.http_client = Mock()
        self.session = SessionManager()
        self.session.process_auth_response(AUTH_RESPONSE_EXITO)

        # Se instancia AuthService exactamente con la firma que ya tiene en service.py
        self.service = AuthService(http_client=self.http_client)
        # Si AuthService guarda su propio SessionManager en un atributo (ej. self.service.session),
        # puedes asignarlo aquí sin cambiar el constructor:
        self.service.session = self.session

    def test_logout_elimina_token(self):
        # Estado inicial antes del logout (Tabla TS-04)
        self.assertEqual(self.session.get_access_token(), TOKEN_PRUEBA)
        self.assertTrue(self.session.is_authenticated())

        # 2) Simular respuesta HTTP 204 No Content del Backend (Contrato 6.4)
        self.http_client.post.return_value = Mock(status_code=204)

        # 3) Ejecutar logout()
        self.service.logout()

        # 4) Comprobar petición al endpoint /api/v1/auth/logout con cabecera anti-CSRF
        self.http_client.post.assert_called_once()
        args, kwargs = self.http_client.post.call_args
        url_llamada = args[0] if args else kwargs.get("url", "")
        self.assertIn("/api/v1/auth/logout", url_llamada)

        headers = kwargs.get("headers", {})
        self.assertEqual(headers.get("X-Requested-With"), "PWA")

        # 5) Comprobar estado posterior: token eliminado de memoria y no autenticado
        self.assertIsNone(self.session.get_access_token())
        self.assertFalse(self.session.is_authenticated())


if __name__ == "__main__":
    unittest.main()