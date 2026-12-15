"""P10 — Transporte HTTPS real de la CLI, probado sin conexiones de red.

DSM: Cliente_API -> Canal seguro obligatorio (TLS/HTTPS) -> Man-in-the-Middle.
"""
import io
import ssl
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler

from auth.errores import INSECURE_TRANSPORT, TRANSPORT_FAILURE, ContratoError
from auth.transport import (
    MAX_RESPONSE_BYTES, TIMEOUT_SECONDS, NoRedirectHandler, UrllibTransport, create_tls_context,
)

URL = "https://api.example.com/api/v1/auth/login"


def fake_response(body=b"{}", status=200):
    response = io.BytesIO(body)
    response.status = status
    return response


class TestP10Transport(unittest.TestCase):
    def setUp(self):
        self.opener = Mock(spec=["open"])
        self.transport = UrllibTransport(opener=self.opener)

    def test_tls_verifica_certificado_host_y_version(self):
        """DSM: Man_in_theMiddle__MitM_; contrato: TLS 1.2+."""
        context = create_tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_transporte_por_defecto_usa_tls_seguro_y_no_redirige(self):
        """DSM: Man_in_theMiddle__MitM_ y Scope_Isolation; configuración realmente instalada."""
        context = create_tls_context()
        with patch("auth.transport.create_tls_context", return_value=context), \
                patch("auth.transport.build_opener") as build:
            UrllibTransport()
        handlers = build.call_args.args
        self.assertTrue(any(isinstance(item, NoRedirectHandler) for item in handlers))
        https = [item for item in handlers if isinstance(item, HTTPSHandler)]
        self.assertEqual(len(https), 1)
        self.assertIs(https[0]._context, context)

    def test_envia_post_json_con_timeout(self):
        """DSM: Confidencialidad_e_integridad_en_la_red (caso conforme)."""
        self.opener.open.return_value = fake_response(b'{"ok": true}')
        response = self.transport.post(URL, json={"a": 1}, headers={"X-Requested-With": "PWA"})
        request = self.opener.open.call_args.args[0]
        self.assertEqual((request.get_method(), request.full_url), ("POST", URL))
        self.assertEqual(request.data, b'{"a": 1}')
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(request.get_header("X-requested-with"), "PWA")
        self.assertEqual(self.opener.open.call_args.kwargs, {"timeout": TIMEOUT_SECONDS})
        self.assertEqual((response.status_code, response.json()), (200, {"ok": True}))

    def test_rechaza_esquemas_no_https(self):
        """DSM: Vulnerabilidad_de_escucha_en_canales_de_red_abiertos."""
        for url in ("http://api.example.com", "file:///etc/passwd", "ftp://x", "", None):
            with self.subTest(url=url):
                with self.assertRaises(ContratoError) as ctx:
                    self.transport.post(url)
                self.assertEqual(ctx.exception.code, INSECURE_TRANSPORT)
        self.opener.open.assert_not_called()

    def test_no_sigue_redirecciones(self):
        """DSM: Service_Worker_Hijacking / Scope_Isolation; el token no cambia de origen."""
        self.assertIsNone(NoRedirectHandler().redirect_request(
            Mock(), Mock(), 302, "Found", {}, "https://malicioso.example"
        ))

    def test_error_http_se_devuelve_como_respuesta(self):
        """Contrato 6 y 8: 401 y 429 son respuestas, no fallos del transporte."""
        self.opener.open.side_effect = HTTPError(URL, 401, "x", {}, io.BytesIO(b"{}"))
        self.assertEqual(self.transport.post(URL).status_code, 401)

    def test_fallos_de_red_se_traducen_sin_detalles(self):
        """Tropos: Tirar_el_sistema; el cliente falla cerrado."""
        for error in (URLError("detalle-interno"), TimeoutError(), ssl.SSLError("x")):
            with self.subTest(error=error):
                self.opener.open.side_effect = error
                with self.assertRaises(ContratoError) as ctx:
                    self.transport.post(URL)
                self.assertEqual(ctx.exception.code, TRANSPORT_FAILURE)
                self.assertNotIn("detalle-interno", str(ctx.exception))

    def test_limita_el_tamano_de_la_respuesta(self):
        """Tropos: Tirar_el_sistema; evita agotar la memoria del cliente."""
        self.opener.open.return_value = fake_response(b" " * (MAX_RESPONSE_BYTES + 1))
        with self.assertRaises(ContratoError) as ctx:
            self.transport.post(URL)
        self.assertEqual(ctx.exception.code, TRANSPORT_FAILURE)

    def test_json_invalido_produce_valueerror(self):
        """DSM: Validaci_n_de_entradas; interfaz que ya espera AuthService.login."""
        for body in (b"", b"<html>", b"\xff", b"[" * 60_000):
            with self.subTest(body=body[:10]):
                self.opener.open.return_value = fake_response(body)
                with self.assertRaises(ValueError):
                    self.transport.post(URL).json()


if __name__ == "__main__":
    unittest.main()
