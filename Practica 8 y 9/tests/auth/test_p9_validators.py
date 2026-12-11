"""Pruebas aisladas de las validaciones extraídas de AuthService."""

import unittest

from auth.errores import (
    EMPTY_CREDENTIALS,
    PASSWORD_POLICY_VIOLATION,
    ContratoError,
)
from auth.validators import (
    validate_login_credentials,
    validate_register_password,
)


class TestP9Validators(unittest.TestCase):
    def test_conserva_politica_de_registro(self):
        validate_register_password("usuario@example.com", "Abcdefgh123!")
        invalid_passwords = (
            "Abcdefg123!",
            "abcdefgh123!",
            "ABCDEFGH123!",
            "Abcdefghijk!",
            "Abcdefgh1234",
            "Abc defgh123!",
            "Usuario123!abc",
            "Abcdefgh123!" + "x" * 117,
        )
        for password in invalid_passwords:
            with self.subTest(password=password):
                with self.assertRaises(ContratoError) as ctx:
                    validate_register_password("usuario@example.com", password)
                self.assertEqual(ctx.exception.code, PASSWORD_POLICY_VIOLATION)

    def test_rechaza_fragmento_del_nombre_de_usuario(self):
        with self.assertRaises(ContratoError) as ctx:
            validate_register_password(
                "usuario@example.com",
                "Nombre123!abc",
                "nombre",
            )
        self.assertEqual(ctx.exception.code, PASSWORD_POLICY_VIOLATION)

    def test_login_no_aplica_complejidad_de_registro(self):
        validate_login_credentials("usuario", "a")
        for identifier, password in (("", "a"), ("usuario", ""), (None, "a")):
            with self.subTest(identifier=identifier, password=password):
                with self.assertRaises(ContratoError) as ctx:
                    validate_login_credentials(identifier, password)
                self.assertEqual(ctx.exception.code, EMPTY_CREDENTIALS)

    def test_conserva_rechazo_de_control_ascii_y_digitos_no_ascii(self):
        invalid_passwords = (
            "Abcdefgh١٢٣!",
            "Abcdefgh123!\x1c",
            "Abcdefgh123!\x07",
        )
        for password in invalid_passwords:
            with self.subTest(password=password):
                with self.assertRaises(ContratoError) as ctx:
                    validate_register_password("usuario@example.com", password)
                self.assertEqual(ctx.exception.code, PASSWORD_POLICY_VIOLATION)


if __name__ == "__main__":
    unittest.main()
