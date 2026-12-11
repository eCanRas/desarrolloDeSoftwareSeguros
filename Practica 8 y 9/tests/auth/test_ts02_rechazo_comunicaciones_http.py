"""
TS-02 — Rechazo de comunicaciones HTTP (Requisito RS-03).

Verifica que SecureHttpClient rechaza las comunicaciones HTTP (o sin esquema HTTPS válido)
y permite las peticiones mediante HTTPS.

Diseño por Contrato: las operaciones internas de envío
deben utilizar exclusivamente HTTPS.
"""

import unittest
from unittest.mock import Mock

from auth.SecureHttpClient import SecureHttpClient
from auth.errores import ContratoError, INSECURE_TRANSPORT


HTTP_URL = "http://api.example.com"
HTTPS_URL = "https://api.example.com"

LOGIN_ENDPOINT = "/api/v1/auth/login"

LOGIN_DATA = {
    "identifier": "usuario123",
    "password": "Ejemplo123!"
}


class TestTS02RechazoComunicacionesHTTP(unittest.TestCase):

    def setUp(self):
        self.http_client = Mock(spec=["post"])

        self.http_client.post.return_value = Mock(
            status_code=200
        )

    def test_rechaza_http_y_no_envia(self):

        client = SecureHttpClient(
            base_url=HTTP_URL,
            http_client=self.http_client
        )

        with self.assertRaises(ContratoError) as ctx:
            client.post(
                LOGIN_ENDPOINT,
                json=LOGIN_DATA
            )

        self.assertEqual(
            ctx.exception.code,
            INSECURE_TRANSPORT
        )

        self.http_client.post.assert_not_called()

    def test_rechaza_urls_invalidas_o_sin_host_y_no_envia(self):
        casos_invalidos = [
            ("esquema_ftp", "ftp://api.example.com", LOGIN_ENDPOINT),
            ("https_sin_host", "https://", LOGIN_ENDPOINT),
            ("endpoint_http", HTTPS_URL, "http://api.example.com/login"),
        ]

        for nombre, base_url, endpoint in casos_invalidos:
            with self.subTest(caso=nombre):
                client = SecureHttpClient(
                    base_url=base_url,
                    http_client=self.http_client,
                )
                with self.assertRaises(ContratoError) as ctx:
                    client.post(endpoint, json=LOGIN_DATA)

                self.assertEqual(ctx.exception.code, INSECURE_TRANSPORT)
                self.http_client.post.assert_not_called()

    def test_permite_https_y_envia(self):

        client = SecureHttpClient(
            base_url=HTTPS_URL,
            http_client=self.http_client
        )

        respuesta = client.post(
            LOGIN_ENDPOINT,
            json=LOGIN_DATA
        )

        self.http_client.post.assert_called_once_with(
            f"{HTTPS_URL}{LOGIN_ENDPOINT}",
            json=LOGIN_DATA,
        )
        self.assertEqual(
            respuesta.status_code,
            200
        )


if __name__ == "__main__":
    unittest.main()