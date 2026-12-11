from typing import Any
from urllib.parse import urlparse

from icontract import ensure

from auth.errores import ContratoError, INSECURE_TRANSPORT
from auth.interfaces import HttpResponse, HttpTransport


def _is_https_url(url: str) -> bool:
    """Comprueba que la URL utiliza HTTPS y contiene una autoridad."""
    parsed = urlparse(url)
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


class SecureHttpClient:
    """Cliente HTTP que exige el esquema HTTPS en sus peticiones."""

    def __init__(self, base_url: str, http_client: HttpTransport) -> None:
        self.base_url = base_url
        self.http_client = http_client

    def _validate_https_url(self, url: str) -> None:
        """Rechaza las URLs que no cumplen las condiciones de HTTPS."""
        if not isinstance(url, str):
            raise ContratoError(
                INSECURE_TRANSPORT,
                "La URL debe ser una cadena HTTPS válida.",
            )
        if not _is_https_url(url):
            raise ContratoError(
                INSECURE_TRANSPORT,
                "El transporte debe ser HTTPS con un host válido.",
            )

    def _validate_endpoint(self, endpoint: str) -> None:
        """Comprueba que el endpoint es una ruta relativa al servidor."""
        if (
            not isinstance(endpoint, str)
            or not endpoint.startswith("/")
            or endpoint.startswith("//")
        ):
            raise ContratoError(
                INSECURE_TRANSPORT,
                "El endpoint debe ser una ruta relativa que comience por '/'.",
            )

    @ensure(
        lambda result: _is_https_url(result),
        error=lambda: ContratoError(
            INSECURE_TRANSPORT,
            "La URL construida debe utilizar HTTPS.",
        ),
    )
    def _build_url(self, endpoint: str) -> str:
        """Valida y construye la URL de destino."""
        self._validate_https_url(self.base_url)
        self._validate_endpoint(endpoint)
        return self.base_url.rstrip("/") + endpoint

    def post(
        self,
        endpoint: str,
        json: Any = None,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> HttpResponse:
        """Construye y delega una petición POST mediante HTTPS."""
        url = self._build_url(endpoint)
        if json is not None:
            kwargs["json"] = json
        if headers is not None:
            kwargs["headers"] = headers
        return self.http_client.post(url, **kwargs)
