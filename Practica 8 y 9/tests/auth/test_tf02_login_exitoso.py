"""TF-02 — Procesamiento de una autenticación correcta (Requisito RF-04)."""

import unittest
from unittest.mock import Mock

from auth.service import AuthService
from auth.session import SessionManager


LOGIN_ENDPOINT = "/api/v1/auth/login"
IDENTIFIER = "usuario123"
PASSWORD = "Ejemplo123!"
ACCESS_TOKEN = "header_b64url.payload_b64url.signature_b64url"
AUTH_RESPONSE = {
    "access_token": ACCESS_TOKEN,
    "token_type": "Bearer",
    "expires_in_seconds": 900,
    "user": {
        "user_id": "550e8400-e29b-41d4-a716-446655440000",
        "email": "usuario@example.com",
        "username": IDENTIFIER,
        "status": "ACTIVE",
        "created_at_utc": "2026-12-09T10:00:00Z",
    },
}


class TestTF02LoginExitoso(unittest.TestCase):
    def setUp(self):
        self.http_client = Mock(spec=["post"])
        response = Mock(status_code=200)
        response.json.return_value = AUTH_RESPONSE
        self.http_client.post.return_value = response
        self.session_manager = SessionManager()
        self.service = AuthService(
            http_client=self.http_client,
            session_manager=self.session_manager,
        )

    def test_procesa_respuesta_200_y_autentica_la_sesion(self):
        result = self.service.login(identifier=IDENTIFIER, password=PASSWORD)

        self.http_client.post.assert_called_once_with(
            LOGIN_ENDPOINT,
            json={"identifier": IDENTIFIER, "password": PASSWORD},
        )
        self.assertTrue(result.success)
        self.assertIsNone(result.error_code)
        self.assertEqual(self.session_manager.get_access_token(), ACCESS_TOKEN)
        self.assertTrue(self.session_manager.is_authenticated())


if __name__ == "__main__":
    unittest.main()
