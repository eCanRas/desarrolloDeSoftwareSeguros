"""TS-01 — Rechazo de contraseñas demasiado cortas (Requisito RS-01).

Verifica que AuthService.register() NO envía la petición HTTP cuando la
contraseña incumple la longitud mínima (< 12), y que SÍ la envía con una
contraseña válida de 12 caracteres exactos (caso complementario).

Diseño por Contrato: construir la RegisterRequest tiene como PRECONDICIÓN que
los datos estén ya validados; por eso la validación ocurre ANTES de tocar el
cliente HTTP. La función de validación, en cambio, debe poder recibir
contraseñas incorrectas (para rechazarlas), así que NO lleva @require sobre su
entrada.

Ajusta los imports a la ubicación real de tu paquete.
"""
import unittest
from unittest.mock import Mock

from auth.service import AuthService
from auth.errores import ContratoError, PASSWORD_POLICY_VIOLATION

# Datos de entrada del enunciado
EMAIL = "usuario@example.com"
PASSWORD_11 = "Abcdefg123!"    # 11 chars: incumple la longitud mínima
PASSWORD_12 = "Abcdefgh123!"   # 12 chars exactos: válida


class TestTS01RegistroPasswordCorta(unittest.TestCase):
    def setUp(self):
        # 1) Simular el cliente HTTP mediante un mock
        self.http_client = Mock()
        self.http_client.post.return_value = Mock(status_code=201)
        self.service = AuthService(http_client=self.http_client)

    def test_rechaza_password_de_11_chars_y_no_envia(self):
        # 2) Ejecutar register() con la contraseña de 11 chars
        # 3) Se produce el error de validación acordado...
        with self.assertRaises(ContratoError) as ctx:
            self.service.register(email=EMAIL, password=PASSWORD_11)
        self.assertEqual(ctx.exception.code, PASSWORD_POLICY_VIOLATION)
        # ...y NO se llama al cliente HTTP (no se envía POST /register)
        self.http_client.post.assert_not_called()

    def test_acepta_password_de_12_chars_y_envia(self):
        # 4) Comprobación complementaria: contraseña válida de 12 chars exactos
        self.service.register(email=EMAIL, password=PASSWORD_12)
        self.http_client.post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
