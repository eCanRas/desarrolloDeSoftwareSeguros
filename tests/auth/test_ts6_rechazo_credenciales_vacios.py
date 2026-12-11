"""
TS-06 — Rechazo de credenciales vacías (Requisito RS-02).

Verifica que AuthService.login() NO envía la petición HTTP cuando alguno de los
campos obligatorios (identifier o password) está vacío, y que SÍ la envía
cuando ambos contienen datos (caso complementario).

Diseño por Contrato: construir la petición de login tiene como PRECONDICIÓN que
identifier y password no estén vacíos; por eso la validación ocurre ANTES de
tocar el cliente HTTP. La función de validación, en cambio, debe poder recibir
valores vacíos (para rechazarlos explícitamente), así que NO lleva @require
sobre su entrada.

"""
import unittest
from unittest.mock import Mock

from auth.service import AuthService
from auth.errores import ContratoError, EMPTY_CREDENTIALS

LOGIN_ENDPOINT = "/api/v1/auth/login"

# Datos de entrada del enunciado
IDENTIFIER_VALIDO = "usuario123"
PASSWORD_VALIDA = "Ejemplo123!"

CASOS_VACIOS = [
    ("password_vacia", IDENTIFIER_VALIDO, ""),
    ("identifier_vacio", "", PASSWORD_VALIDA),
    ("ambos_vacios", "", ""),
]


class TestTS06RechazoCredencialesVacias(unittest.TestCase):
    def setUp(self):
        # 1) Simular el cliente HTTP mediante un mock
        self.http_client = Mock(spec=["post"])
        response = Mock(status_code=200)
        response.json.return_value = {
            "access_token": "header.payload.signature",
            "token_type": "Bearer",
            "expires_in_seconds": 900,
            "user": {},
        }
        self.http_client.post.return_value = response
        self.service = AuthService(http_client=self.http_client)

    def test_rechaza_credenciales_vacias_y_no_envia(self):
        for nombre, identifier, password in CASOS_VACIOS:
            with self.subTest(caso=nombre):
                self.http_client.reset_mock()
                # 2) Ejecutar login() con cada caso de credenciales vacías
                # 3) Se produce el error de validación acordado
                with self.assertRaises(ContratoError) as ctx:
                    self.service.login(identifier=identifier, password=password)
                self.assertEqual(ctx.exception.code, EMPTY_CREDENTIALS)

                # 4) No se llama al cliente HTTP
                self.http_client.post.assert_not_called()

    def test_acepta_credenciales_no_vacias_y_envia(self):
        # 5) Comprobación complementaria: ambos campos con datos
        self.service.login(identifier=IDENTIFIER_VALIDO, password=PASSWORD_VALIDA)

        self.http_client.post.assert_called_once_with(
            LOGIN_ENDPOINT,
            json={"identifier": IDENTIFIER_VALIDO, "password": PASSWORD_VALIDA},
        )

    def test_login_no_aplica_reglas_de_complejidad_del_registro(self):
        # Una contraseña corta y sin complejidad, pero no vacía,
        # No lo rechaza el login (eso lo decide el Backend).
        self.service.login(identifier=IDENTIFIER_VALIDO, password="a")

        self.http_client.post.assert_called_once_with(
            LOGIN_ENDPOINT,
            json={"identifier": IDENTIFIER_VALIDO, "password": "a"},
        )


if __name__ == "__main__":
    unittest.main()
