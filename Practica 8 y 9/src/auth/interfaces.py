"""Contratos estructurales de comunicación del componente cliente."""
from typing import Any, Protocol


class HttpResponse(Protocol):
    @property
    def status_code(self) -> int: ...

    def json(self) -> Any: ...


class ApiClient(Protocol):
    """Interfaz que consume AuthService: recibe rutas, no URLs absolutas."""

    def post(
        self,
        endpoint: str,
        *,
        json: Any = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse: ...


class HttpTransport(Protocol):
    """Interfaz del transporte subyacente: recibe una URL absoluta."""

    def post(self, url: str, **kwargs: Any) -> HttpResponse: ...
