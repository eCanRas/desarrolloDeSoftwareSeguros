"""Transporte HTTPS de la CLI; las respuestas se simulan sin usar la red."""
import io
import json
import ssl
import unittest
from email.message import Message
from urllib.error import URLError
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

from auth.errores import INSECURE_TRANSPORT, TRANSPORT_FAILURE, ContratoError
from auth.transport import MAX_RESPONSE_BYTES, UrllibTransport, create_tls_context

URL = "https://api.example.com/api/v1/auth/login"


class FakeHttpsHandler(HTTPSHandler):
    def __init__(self, *responses):
        super().__init__()
        self.responses = list(responses)
        self.requests = []

    def https_open(self, request):
        self.requests.append(request)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        status, headers, body = response
        message = Message()
        for name, value in headers.items():
            message[name] = value
        result = addinfourl(io.BytesIO(body), message, request.full_url, status)
        result.msg = ""
        return result


class TestP10Transport(unittest.TestCase):
    def build(self, *responses):
        handler = FakeHttpsHandler(*responses)
        return UrllibTransport(https_handler=handler), handler

    def test_envia_json_y_cabeceras(self):
        transport, handler = self.build((200, {}, b'{"ok": true}'))
        response = transport.post(URL, json={"a": "ñ"}, headers={"X-Requested-With": "PWA"})
        self.assertEqual((response.status_code, response.json()), (200, {"ok": True}))
        request = handler.requests[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(json.loads(request.data), {"a": "ñ"})
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(request.get_header("Accept"), "application/json")
        self.assertEqual(request.get_header("X-requested-with"), "PWA")

    def test_devuelve_errores_http_como_respuesta(self):
        transport, _ = self.build((401, {}, b"{}"))
        self.assertEqual(transport.post(URL).status_code, 401)

    def test_no_sigue_redirecciones(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                transport, handler = self.build(
                    (status, {"Location": "https://otro.example.com/"}, b"")
                )
                response = transport.post(URL, headers={"Authorization": "Bearer a.b.c"})
                self.assertEqual(response.status_code, status)
                self.assertEqual(len(handler.requests), 1)

    def test_rechaza_esquemas_distintos_de_https(self):
        transport, handler = self.build()
        for url in ("http://api.example.com/", "file:///etc/passwd", "ftp://example.com/"):
            with self.subTest(url=url):
                with self.assertRaises(ContratoError) as ctx:
                    transport.post(url)
                self.assertEqual(ctx.exception.code, INSECURE_TRANSPORT)
        self.assertEqual(handler.requests, [])

    def test_fallos_de_red_y_tls_tienen_error_controlado(self):
        for error in (
            URLError("detalle interno"), TimeoutError(), ssl.SSLCertVerificationError(),
            ConnectionResetError(),
        ):
            with self.subTest(error=type(error).__name__):
                transport, _ = self.build(error)
                with self.assertRaises(ContratoError) as ctx:
                    transport.post(URL)
                self.assertEqual(ctx.exception.code, TRANSPORT_FAILURE)
                self.assertNotIn("detalle interno", str(ctx.exception))

    def test_limita_el_cuerpo(self):
        transport, _ = self.build((200, {}, b"x" * (MAX_RESPONSE_BYTES + 1)))
        with self.assertRaises(ContratoError) as ctx:
            transport.post(URL)
        self.assertEqual(ctx.exception.code, TRANSPORT_FAILURE)

    def test_json_invalido_produce_value_error(self):
        for body in (b"", b"<html>", b"\xff", b"[" * 60_000):
            with self.subTest(body=body[:10]):
                transport, _ = self.build((200, {}, body))
                with self.assertRaises(ValueError):
                    transport.post(URL).json()

    def test_conserva_cookie_de_refresh_para_logout(self):
        cookie = "refresh_token=ficticio; HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth"
        transport, handler = self.build((200, {"Set-Cookie": cookie}, b"{}"), (204, {}, b""))
        transport.post(URL)
        transport.post("https://api.example.com/api/v1/auth/logout")
        self.assertEqual(handler.requests[1].get_header("Cookie"), "refresh_token=ficticio")

    def test_tls_verifica_certificado_host_y_version(self):
        context = create_tls_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)


if __name__ == "__main__":
    unittest.main()
