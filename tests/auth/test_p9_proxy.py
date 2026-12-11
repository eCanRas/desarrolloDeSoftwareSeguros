"""Pruebas de la política de protección introducida en la práctica 9."""
import unittest
from unittest.mock import Mock

from auth.endpoints import LOGIN_ENDPOINT, LOGOUT_ENDPOINT, REFRESH_ENDPOINT
from auth.errores import AUTH_ENDPOINT_NOT_ALLOWED, INVALID_CSRF_HEADER, ContratoError
from auth.proxy import AuthApiProxy


class TestP9Proxy(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=["post"])
        self.proxy = AuthApiProxy(self.client)

    def test_rechaza_endpoints_no_autorizados(self):
        for endpoint in (
            "/api/v1/admin", "//otro.example.com/login", LOGIN_ENDPOINT + "?x=1",
            "https://otro.example.com/login", None,
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ContratoError) as ctx:
                    self.proxy.post(endpoint)
                self.assertEqual(ctx.exception.code, AUTH_ENDPOINT_NOT_ALLOWED)
                self.client.post.assert_not_called()

    def test_rechaza_operaciones_cookie_sin_cabecera_valida(self):
        for endpoint in (LOGOUT_ENDPOINT, REFRESH_ENDPOINT):
            for headers in (
                None, {}, {"X-Requested-With": "otro"},
                {"X-Requested-With": "PWA", "x-requested-with": "otro"},
            ):
                with self.subTest(endpoint=endpoint, headers=headers):
                    with self.assertRaises(ContratoError) as ctx:
                        self.proxy.post(endpoint, headers=headers)
                    self.assertEqual(ctx.exception.code, INVALID_CSRF_HEADER)
                    self.client.post.assert_not_called()

    def test_permite_login_y_conserva_json(self):
        payload = {"identifier": "usuario123", "password": "dato-ficticio"}
        result = self.proxy.post(LOGIN_ENDPOINT, json=payload)
        self.client.post.assert_called_once_with(LOGIN_ENDPOINT, json=payload)
        self.assertIs(result, self.client.post.return_value)

    def test_permite_operaciones_cookie_con_cabecera_valida(self):
        for endpoint in (LOGOUT_ENDPOINT, REFRESH_ENDPOINT):
            with self.subTest(endpoint=endpoint):
                self.client.reset_mock()
                headers = {"x-requested-with": "PWA"}
                self.proxy.post(endpoint, headers=headers)
                self.client.post.assert_called_once_with(endpoint, headers=headers)

    def test_no_expone_opciones_arbitrarias_del_transporte(self):
        with self.assertRaises(TypeError):
            self.proxy.post(LOGIN_ENDPOINT, verify=False)
        self.client.post.assert_not_called()
