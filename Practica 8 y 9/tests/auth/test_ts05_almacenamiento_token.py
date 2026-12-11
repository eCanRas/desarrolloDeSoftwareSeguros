"""
TS-05 — Almacenamiento seguro del access token (Requisito RS-04).

Verifica que SessionManager conserva el access token únicamente en memoria
volátil tras procesar una respuesta de autenticación exitosa (AuthSuccessResponse),
y que nunca realiza escrituras en localStorage ni en sessionStorage.

Diseño por Contrato: postcondición de la operación que establece el token,
garantizando que el valor recibido se conserva en el estado en memoria.
"""
import unittest
from unittest.mock import Mock

from auth.errores import ContratoError
from auth.session import SessionManager


FAKE_ACCESS_TOKEN = "header_b64url.payload_b64url.signature_b64url"


def build_auth_success_response(access_token: str = FAKE_ACCESS_TOKEN) -> dict:
    """Construye una respuesta simulada conforme a AuthSuccessResponse del contrato."""
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in_seconds": 900,
        "user": {
            "user_id": "550e8400-e29b-41d4-a716-446655440000",
            "email": "usuario@example.com",
            "username": "usuario123",
            "status": "ACTIVE",
            "created_at_utc": "2026-12-02T12:00:00Z",
        },
    }


class TestTS05AlmacenamientoSeguroToken(unittest.TestCase):
    def setUp(self):
        # 2) Simular mediante mocks las interfaces de almacenamiento del navegador
        self.local_storage = Mock(spec=["getItem", "setItem", "removeItem", "clear"])
        self.session_storage = Mock(spec=["getItem", "setItem", "removeItem", "clear"])
        self.session_manager = SessionManager(
            local_storage=self.local_storage,
            session_storage=self.session_storage,
        )

    def test_almacena_access_token_en_memoria_y_no_escribe_en_web_storage(self):
        # 1) Simular una respuesta de autenticación exitosa con un access token ficticio
        auth_response = build_auth_success_response()

        # 3) Procesar la respuesta y comprobar positivamente que el token está en memoria
        self.session_manager.process_auth_response(auth_response)

        self.assertEqual(self.session_manager.get_access_token(), FAKE_ACCESS_TOKEN)
        self.assertTrue(self.session_manager.is_authenticated())

        # 4) Comprobar que no se realizan escrituras en localStorage ni en sessionStorage
        self.local_storage.setItem.assert_not_called()
        self.session_storage.setItem.assert_not_called()
        self.assertEqual(self.local_storage.method_calls, [])
        self.assertEqual(self.session_storage.method_calls, [])

if __name__ == "__main__":
    unittest.main()
