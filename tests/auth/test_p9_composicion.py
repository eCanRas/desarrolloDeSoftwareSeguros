"""Pruebas de integración entre clases, con transporte simulado."""
import unittest
from unittest.mock import Mock

from auth.endpoints import CSRF_HEADER, CSRF_VALUE, LOGIN_ENDPOINT, LOGOUT_ENDPOINT, REGISTER_ENDPOINT
from auth.errores import (
    AUTH_INVALID_CREDENTIALS, INSECURE_TRANSPORT, INVALID_AUTH_RESPONSE,
    SESSION_CONTRACT_VIOLATION, ContratoError,
)
from auth.factory import create_auth_service
from auth.service import AuthService
from auth.proxy import AuthApiProxy
from auth.SecureHttpClient import SecureHttpClient
from auth.session import SessionManager

BASE_URL = "https://api.example.com"
IDENTIFIER = "usuario123"
FAKE_PASSWORD = "Abcdefgh123!"
AUTH_RESPONSE = {
    "access_token": "header.payload.signature",
    "token_type": "Bearer",
    "expires_in_seconds": 900,
    "user": {"user_id": "usuario-prueba"},
}


class TestP9Composicion(unittest.TestCase):
    def setUp(self):
        self.transport = Mock(spec=["post"])
        self.session = SessionManager()
        self.service = create_auth_service(BASE_URL, self.transport, self.session)

    def test_http_se_rechaza_desde_authservice(self):
        insecure = create_auth_service("http://api.example.com", self.transport)
        with self.assertRaises(ContratoError) as ctx:
            insecure.login(IDENTIFIER, FAKE_PASSWORD)
        self.assertEqual(ctx.exception.code, INSECURE_TRANSPORT)
        self.transport.post.assert_not_called()
        self.assertFalse(insecure.session_manager.is_authenticated())

    def test_login_https_y_logout_atraviesan_el_proxy(self):
        response = Mock(status_code=200)
        response.json.return_value = AUTH_RESPONSE
        self.transport.post.return_value = response
        self.assertTrue(self.service.login(IDENTIFIER, FAKE_PASSWORD).success)
        self.transport.post.assert_called_once_with(
            BASE_URL + LOGIN_ENDPOINT,
            json={"identifier": IDENTIFIER, "password": FAKE_PASSWORD},
        )
        self.assertEqual(self.session.get_access_token(), AUTH_RESPONSE["access_token"])

        self.transport.reset_mock()
        self.transport.post.return_value = Mock(status_code=204)
        self.service.logout()
        self.transport.post.assert_called_once_with(
            BASE_URL + LOGOUT_ENDPOINT, headers={CSRF_HEADER: CSRF_VALUE}
        )
        self.assertFalse(self.session.is_authenticated())

    def test_registro_https_conserva_payload(self):
        self.transport.post.return_value = Mock(status_code=201)
        self.service.register("usuario@example.com", FAKE_PASSWORD)
        self.transport.post.assert_called_once_with(
            BASE_URL + REGISTER_ENDPOINT,
            json={"email": "usuario@example.com", "password": FAKE_PASSWORD},
        )

    def test_401_no_modifica_token_preexistente(self):
        self.session.process_auth_response(AUTH_RESPONSE)
        previous_token = self.session.get_access_token()
        self.transport.post.return_value = Mock(status_code=401)
        result = self.service.login(IDENTIFIER, FAKE_PASSWORD)
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, AUTH_INVALID_CREDENTIALS)
        self.assertEqual(self.session.get_access_token(), previous_token)

    def test_logout_fallido_conserva_token_segun_comportamiento_anterior(self):
        self.session.process_auth_response(AUTH_RESPONSE)
        self.transport.post.return_value = Mock(status_code=500)
        with self.assertRaises(ContratoError) as ctx:
            self.service.logout()
        self.assertEqual(ctx.exception.code, INVALID_AUTH_RESPONSE)
        self.assertEqual(self.session.get_access_token(), AUTH_RESPONSE["access_token"])

    def test_factory_compone_el_proxy_y_el_cliente_seguro(self):
        self.assertIsInstance(self.service, AuthService)
        self.assertIsInstance(self.service.http_client, AuthApiProxy)
        self.assertIsInstance(self.service.http_client._client, SecureHttpClient)

    def test_contrato_detecta_token_modificado_en_login_fallido(self):
        self.session.process_auth_response(AUTH_RESPONSE)

        def respuesta_incoherente(*args, **kwargs):
            self.session.clear_session()
            return Mock(status_code=401)

        self.transport.post.side_effect = respuesta_incoherente
        with self.assertRaises(ContratoError) as ctx:
            self.service.login(IDENTIFIER, FAKE_PASSWORD)
        self.assertEqual(ctx.exception.code, SESSION_CONTRACT_VIOLATION)

    def test_contrato_detecta_logout_que_no_borra_token(self):
        class BrokenSession(SessionManager):
            def clear_session(self):
                pass

        session = BrokenSession()
        session.process_auth_response(AUTH_RESPONSE)
        service = create_auth_service(BASE_URL, self.transport, session)
        self.transport.post.return_value = Mock(status_code=204)
        with self.assertRaises(ContratoError) as ctx:
            service.logout()
        self.assertEqual(ctx.exception.code, SESSION_CONTRACT_VIOLATION)

    def test_contrato_detecta_login_que_no_establece_sesion(self):
        class BrokenSession(SessionManager):
            def process_auth_response(self, auth_response):
                pass

        service = create_auth_service(BASE_URL, self.transport, BrokenSession())
        response = Mock(status_code=200)
        response.json.return_value = AUTH_RESPONSE
        self.transport.post.return_value = response
        with self.assertRaises(ContratoError) as ctx:
            service.login(IDENTIFIER, FAKE_PASSWORD)
        self.assertEqual(ctx.exception.code, SESSION_CONTRACT_VIOLATION)
