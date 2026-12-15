"""Transporte HTTPS basado en la biblioteca estándar para la CLI."""
import json as json_module
import ssl
from dataclasses import dataclass, field
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError
from urllib.request import (
    HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, Request, build_opener,
)

from auth.errores import INSECURE_TRANSPORT, TRANSPORT_FAILURE, ContratoError

TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 1_048_576


@dataclass(frozen=True)
class TransportResponse:
    """Respuesta HTTP ya leída. El cuerpo se excluye de repr por contener tokens."""

    status_code: int
    body: bytes = field(repr=False)

    def json(self) -> Any:
        """Interpreta el cuerpo; lanza ValueError si no es JSON válido."""
        try:
            return json_module.loads(self.body)
        except RecursionError as exc:
            raise ValueError("JSON con demasiados niveles de anidamiento.") from exc


class _NoRedirects(HTTPRedirectHandler):
    """Evita reenviar credenciales o tokens al destino de una redirección."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def create_tls_context() -> ssl.SSLContext:
    """Contexto que verifica certificado y host y exige TLS 1.2 o superior."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class UrllibTransport:
    """Implementa HttpTransport y conserva las cookies solo en memoria."""

    def __init__(self, https_handler: HTTPSHandler | None = None) -> None:
        if https_handler is None:
            https_handler = HTTPSHandler(context=create_tls_context())
        self._opener = build_opener(https_handler, _NoRedirects(), HTTPCookieProcessor())

    def post(
        self, url: str, *, json: Any = None, headers: dict[str, str] | None = None
    ) -> TransportResponse:
        """Envía un POST y devuelve cualquier estado HTTP como respuesta."""
        if not url.lower().startswith("https://"):
            raise ContratoError(INSECURE_TRANSPORT, "El transporte debe ser HTTPS.")
        all_headers = {"Accept": "application/json", **(headers or {})}
        data = b""
        if json is not None:
            data = json_module.dumps(json).encode()
            all_headers["Content-Type"] = "application/json"
        try:
            request = Request(url, data=data, headers=all_headers, method="POST")
            try:
                response = self._opener.open(request, timeout=TIMEOUT_SECONDS)
            except HTTPError as error:
                response = error
            with response:
                status, body = response.status, response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, HTTPException, ValueError) as exc:
            raise ContratoError(
                TRANSPORT_FAILURE, "No se ha podido completar la conexión con el backend."
            ) from exc
        if len(body) > MAX_RESPONSE_BYTES:
            raise ContratoError(
                TRANSPORT_FAILURE, "La respuesta del backend supera el tamaño permitido."
            )
        return TransportResponse(status, body)
