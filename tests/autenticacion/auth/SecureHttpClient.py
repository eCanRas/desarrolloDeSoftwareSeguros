from urllib.parse import urlparse

from auth.errores import ContratoError, INSECURE_TRANSPORT


class SecureHttpClient:
    """Cliente HTTP que exige transporte HTTPS en todas las peticiones."""

    def __init__(self, base_url, http_client):
        self.base_url = base_url
        self.http_client = http_client

    def _validate_https_url(self, url: str) -> None:
        if not isinstance(url, str):
            raise ContratoError(
                INSECURE_TRANSPORT,
                "La URL debe ser una cadena HTTPS válida.",
            )
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ContratoError(
                INSECURE_TRANSPORT,
                "El transporte debe ser HTTPS con un host válido; se rechaza la comunicación insegura.",
            )

    def _validate_endpoint(self, endpoint: str) -> None:
        if not isinstance(endpoint, str) or not endpoint.startswith("/") or endpoint.startswith("//"):
            raise ContratoError(
                INSECURE_TRANSPORT,
                "El endpoint debe ser una ruta relativa que comience por '/'.",
            )

    def post(self, endpoint, json=None, headers=None, **kwargs):
        # Precondición del contrato (RS-03): URL base HTTPS y endpoint relativo seguro.
        self._validate_https_url(self.base_url)
        self._validate_endpoint(endpoint)

        url = self.base_url.rstrip("/") + endpoint

        request_kwargs = dict(kwargs)
        if json is not None:
            request_kwargs["json"] = json
        if headers is not None:
            request_kwargs["headers"] = headers

        return self.http_client.post(url, **request_kwargs)
