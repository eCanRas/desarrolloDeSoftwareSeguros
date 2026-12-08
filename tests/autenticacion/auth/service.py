
from dataclasses import dataclass
from auth.session import SessionManager


@dataclass
class LoginResult:
    success: bool
    error_code: str | None = None


class AuthService:

    def __init__(self, http_client, session_manager=None):
        self.http_client = http_client
        self.session_manager = (
            session_manager
            if session_manager is not None
            else SessionManager()
        )

    def register(self, email, password, username=None):
        pass

    def login(self, email, password):

        response = self.http_client.post(
            "/auth/login",
            json={
                "email": email,
                "password": password
            }
        )

        if response.status_code == 401:
            return LoginResult(
                success=False,
                error_code="AUTH_INVALID_CREDENTIALS"
            )

        raise NotImplementedError(
            "Respuesta de login pendiente de implementar"
        )
