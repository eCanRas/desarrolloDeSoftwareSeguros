"""Transporte HTTPS basado en la biblioteca estándar.

DSM Cliente_API -> Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones -> Man_in_theMiddle.
La cookie del refresh token se conserva solo en memoria (CookieJar sin fichero).
"""
import json as jsonlib
import ssl
from http.client import HTTPException
from http.cookiejar import CookieJar
from typing import Any
from urllib.error import HTTPError
from urllib.request import (
    HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, OpenerDirector, Request, build_opener,
)

from auth.SecureHttpClient import _is_https_url
from auth.errores import INSECURE_TRANSPORT, TRANSPORT_FAILURE, ContratoError

TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 65_536


class NoRedirectHandler(HTTPRedirectHandler):
    """No sigue redirecciones: el token y las credenciales no cambian de destino."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibResponse:
    """Respuesta mínima compatible con el protocolo HttpResponse."""

    def __init__(self, status_code: int, body: bytes) -> None:
        self.status_code = status_code
        self._body = body

    def json(self) -> Any:
        try:
            return jsonlib.loads(self._body)
        except RecursionError:
            raise ValueError("JSON con anidamiento excesivo") from None


def create_tls_context() -> ssl.SSLContext:
    """Verifica certificado y nombre de host, y exige TLS 1.2 o superior."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _create_opener() -> OpenerDirector:
    return build_opener(
        HTTPSHandler(context=create_tls_context()),
        HTTPCookieProcessor(CookieJar()),
        NoRedirectHandler(),
    )


class UrllibTransport:
    """Implementa HttpTransport con tiempo de espera y tamaño de respuesta limitados."""

    def __init__(self, opener: OpenerDirector | None = None) -> None:
        self._opener = opener if opener is not None else _create_opener()

    def post(
        self, url: str, *, json: Any = None, headers: dict[str, str] | None = None
    ) -> UrllibResponse:
        if not isinstance(url, str) or not _is_https_url(url):
            raise ContratoError(INSECURE_TRANSPORT, "El transporte debe ser HTTPS.")
        request_headers = {"Accept": "application/json", **(headers or {})}
        body = b""
        if json is not None:
            body = jsonlib.dumps(json).encode()
            request_headers["Content-Type"] = "application/json"
        request = Request(url, data=body, headers=request_headers, method="POST")
        try:
            return self._send(request)
        except (OSError, HTTPException):
            raise ContratoError(TRANSPORT_FAILURE, "No se ha podido contactar con el backend.") from None

    def _send(self, request: Request) -> UrllibResponse:
        try:
            response = self._opener.open(request, timeout=TIMEOUT_SECONDS)
        except HTTPError as error:
            response = error  # 3xx, 4xx y 5xx también son respuestas del contrato
        with response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ContratoError(TRANSPORT_FAILURE, "La respuesta supera el tamaño permitido.")
        return UrllibResponse(response.status, body)
