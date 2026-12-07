from urllib.parse import urlparse

from errores import ContratoError, INSECURE_TRANSPORT


class SecureHttpClient:

    def __init__(self, base_url, http_client):
        self.base_url = base_url
        self.http_client = http_client

    def post(self, endpoint, json):
        # Precondición del contrato (RS-03): el transporte debe ser HTTPS.
        if urlparse(self.base_url).scheme.lower() != "https":
            raise ContratoError(
                INSECURE_TRANSPORT,
                "El transporte debe ser HTTPS; se rechaza la comunicación HTTP."
            )

        # Transporte seguro: se delega en el cliente HTTP subyacente.
        url = self.base_url.rstrip("/") + endpoint
        return self.http_client.post(url, json=json)
