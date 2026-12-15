"""P10 — Validación del access token antes de confiar en sus roles.

DSM: Cliente_API -> Canal seguro obligatorio y sesiones -> Man-in-the-Middle
-> Token-Based Authentication (OAuth/JWT).
"""
import json
import unittest

from auth.access_token import MAX_TOKEN_LENGTH, parse_access_token
from auth.errores import ACCESS_TOKEN_EXPIRED, INVALID_ACCESS_TOKEN, ContratoError
from auth.rbac import Role
from p10_helpers import (
    AUDIENCE, HEADER, ISSUER, NOW, SUBJECT, TOKEN_ID, encode, make_claims, make_token,
)


def parse(token, now=NOW):
    return parse_access_token(token, issuer=ISSUER, audience=AUDIENCE, now=now)


class TestP10AccessToken(unittest.TestCase):
    def assert_rejected(self, token, code=INVALID_ACCESS_TOKEN, now=NOW):
        with self.assertRaises(ContratoError) as ctx:
            parse(token, now)
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception

    def test_extrae_los_claims_del_contrato(self):
        """DSM: Token_Based_Authentication (caso conforme)."""
        claims = parse(make_token(make_claims(roles=["usuario", "administrador"])))
        self.assertEqual((claims.subject, claims.token_id), (SUBJECT, TOKEN_ID))
        self.assertEqual((claims.token_version, claims.expires_at), (1, NOW + 900))
        self.assertEqual(claims.roles, {Role.USER, Role.ADMINISTRATOR})

    def test_acepta_rs256_y_usuario_sin_roles(self):
        """DSM: Token_Based_Authentication; RS256 es la alternativa del contrato 4.1."""
        token = make_token(make_claims(roles=[]), {**HEADER, "alg": "RS256"})
        self.assertEqual(parse(token).roles, frozenset())

    def test_rechaza_cabeceras_inseguras(self):
        """DSM: Man_in_theMiddle; confusión de algoritmo o de tipo de token."""
        for change in (
            {"alg": "none"}, {"alg": "HS256"}, {"alg": "eddsa"}, {"alg": ["EdDSA"]},
            {"typ": "JWT"}, {"kid": ""}, {"kid": 1}, {"crit": ["exp"]},
        ):
            with self.subTest(change=change):
                self.assert_rejected(make_token(header={**HEADER, **change}))
        for name in HEADER:
            with self.subTest(missing=name):
                header = {key: value for key, value in HEADER.items() if key != name}
                self.assert_rejected(make_token(header=header))

    def test_exige_todos_los_claims(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones."""
        for name in make_claims():
            with self.subTest(missing=name):
                claims = make_claims()
                del claims[name]
                self.assert_rejected(make_token(claims))

    def test_rechaza_claims_de_otro_contexto_o_mal_tipados(self):
        """DSM: Control_estricto_de_scope; emisor, audiencia, ámbito y tipos exactos."""
        for change in (
            {"iss": "https://malicioso.example"}, {"aud": "otra-app"}, {"aud": [AUDIENCE]},
            {"sub": "admin"}, {"sub": SUBJECT.upper()}, {"jti": "1"}, {"jti": None},
            {"tv": 0}, {"tv": True}, {"tv": "1"}, {"iat": float(NOW)}, {"exp": NOW + 901},
            {"exp": NOW + 10**6}, {"nbf": NOW - 1}, {"scope": "otro"}, {"scope": ["pwa:access"]},
            {"scope": "xpwa:access"}, {"roles": "administrador"}, {"roles": ["superadmin"]},
            {"roles": ["usuario", "usuario"]}, {"roles": None},
        ):
            with self.subTest(change=change):
                self.assert_rejected(make_token(make_claims(**change)))

    def test_rechaza_token_caducado_en_el_limite_exacto(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones; caducidad de la sesión."""
        parse(make_token(), NOW + 899)
        self.assert_rejected(make_token(), ACCESS_TOKEN_EXPIRED, NOW + 900)

    def test_tolera_solo_un_desfase_de_reloj_acotado(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones; token aún no válido."""
        parse(make_token(), NOW - 30)
        self.assert_rejected(make_token(), now=NOW - 31)

    def test_rechaza_estructura_o_codificacion_invalida(self):
        """DSM: Validaci_n_de_entradas; Tropos: Tirar_el_sistema (tamaño y anidamiento)."""
        header, payload, signature = make_token().split(".")
        claims = json.dumps(make_claims())
        duplicated = encode(f'{claims[:-1]}, "roles": ["administrador"]}}'.encode())
        for token in (
            None, b"a.b.c", "", "a.b", f"{header}.{payload}.", f"{header}.{payload}",
            f"{header}.{payload}.{signature}.x", f"{header}.{payload}.{signature}\n",
            f"{header}.{payload}=.{signature}", f"{header}.{duplicated}.{signature}",
            f"{header}.{encode([1])}.{signature}", f"{header}.{encode(b'no-json')}.{signature}",
            f"{header}.{encode(bytes([255, 254]))}.{signature}",
            f"{header}.{encode(b'[' * 5000)}.{signature}",
            make_token(make_claims(extra="a" * MAX_TOKEN_LENGTH)),
        ):
            with self.subTest(token=str(token)[:60]):
                self.assert_rejected(token)

    def test_rechaza_base64url_no_canonico(self):
        """DSM: Vulnerabilidad_de_escucha...; dos textos no pueden representar el mismo token."""
        header, payload, _ = make_token().split(".")
        self.assert_rejected(f"{header}.{payload}.QR")  # equivale a "QQ" con bits sobrantes

    def test_el_error_no_revela_el_token(self):
        """DSM: Exposici_n_de_datos_sensibles_cacheados; sin fugas en mensajes."""
        token = make_token(make_claims(roles=["superadmin"]))
        error = self.assert_rejected(token)
        self.assertNotIn(token, str(error))
        self.assertNotIn("superadmin", str(error))


if __name__ == "__main__":
    unittest.main()
