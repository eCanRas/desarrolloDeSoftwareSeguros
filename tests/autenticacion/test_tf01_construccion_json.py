"""TF-01 — Construcción del JSON de login (Requisito RF-03)."""

import unittest
from unittest.mock import Mock

from auth.service import AuthService


LOGIN_ENDPOINT = "/api/v1/auth/login"
IDENTIFIER = "usuario123"
PASSWORD = "Ejemplo123!"
EXPECTED_LOGIN_DATA = {
    "identifier": IDENTIFIER,
    "password": PASSWORD,
}


class TestTF01ConstruccionJSON(unittest.TestCase):
    def setUp(self):
        self.http_client = Mock(spec=["post"])
        self.http_client.post.return_value = Mock(status_code=200)
        self.service = AuthService(http_client=self.http_client)

    def test_login_construye_json_con_los_campos_y_valores_del_contrato(self):
        self.service.login(identifier=IDENTIFIER, password=PASSWORD)

        self.http_client.post.assert_called_once_with(
            LOGIN_ENDPOINT,
            json=EXPECTED_LOGIN_DATA,
        )


if __name__ == "__main__":
    unittest.main()
