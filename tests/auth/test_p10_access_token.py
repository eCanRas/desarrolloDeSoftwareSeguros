"""Validación estructural y temporal de los claims del access token."""
import unittest

from auth.access_token import parse_access_token
from auth.errores import ACCESS_TOKEN_EXPIRED, INVALID_ACCESS_TOKEN, ContratoError
from p10_helpers import JTI, NOW, SUB, b64url, make_claims, make_token


class TestP10AccessToken(unittest.TestCase):
    def assert_rejected(self, token, code=INVALID_ACCESS_TOKEN, now=NOW):
        with self.assertRaises(ContratoError) as ctx:
            parse_access_token(token, now)
        self.assertEqual(ctx.exception.code, code)
        if isinstance(token, str) and token:
            self.assertNotIn(token, str(ctx.exception))

    def test_extrae_identidad_y_roles(self):
        for alg in ("EdDSA", "RS256"):
            with self.subTest(alg=alg):
                token = make_token(header={"alg": alg, "typ": "at+jwt", "kid": "k1"})
                claims = parse_access_token(token, NOW)
                self.assertEqual((claims.subject, claims.token_id), (SUB, JTI))
                self.assertEqual(claims.roles, frozenset({"editor", "viewer"}))

    def test_acepta_usuario_sin_roles(self):
        claims = parse_access_token(make_token(make_claims(roles=[])), NOW)
        self.assertEqual(claims.roles, frozenset())

    def test_rechaza_cabeceras_no_admitidas(self):
        valid = {"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}
        for change in (
            {"alg": "none"}, {"alg": "HS256"}, {"alg": ["EdDSA"]}, {"alg": None},
            {"typ": "JWT"}, {"kid": ""}, {"kid": 1},
        ):
            with self.subTest(change=change):
                self.assert_rejected(make_token(header=valid | change))

    def test_rechaza_claims_obligatorios_ausentes(self):
        for name in make_claims():
            with self.subTest(claim=name):
                claims = make_claims()
                del claims[name]
                self.assert_rejected(make_token(claims))

    def test_rechaza_claims_con_tipo_o_valor_invalido(self):
        for change in (
            {"iss": ""}, {"aud": ["pwa-client"]}, {"scope": None},
            {"sub": "admin"}, {"sub": SUB.upper()}, {"sub": SUB + "\n"}, {"jti": 7},
            {"iat": str(NOW)}, {"nbf": NOW + 1}, {"exp": NOW + 901},
            {"exp": float(NOW + 900)}, {"tv": 0}, {"tv": True},
            {"roles": "editor"}, {"roles": {"editor": True}}, {"roles": None},
            {"roles": ["editor", "editor"]}, {"roles": [["editor"]]}, {"roles": ["*"]},
            {"roles": ["Editor"]}, {"roles": ["ed\x1b[2J"]}, {"roles": ["editor\n"]},
            {"roles": [f"r{i}" for i in range(65)]},
        ):
            with self.subTest(change=change):
                self.assert_rejected(make_token(make_claims(**change)))

    def test_rechaza_tokens_malformados(self):
        header, payload, signature = make_token().split(".")
        for token in (
            None, "", "a.b", f"{header}.{payload}", f"{header}.{payload}.{signature}.x",
            f"{header}.{b64url(b'no-json')}.{signature}",
            f"{header}.{b64url(b'[]')}.{signature}",
            f"{header}.{b64url(bytes([0xff, 0xfe]))}.{signature}",
            f"{header}.{b64url(b'[' * 5000)}.{signature}",
            f"{header}.A.{signature}", "a" * 20_000 + ".b.c",
        ):
            with self.subTest(token=str(token)[:30]):
                self.assert_rejected(token)

    def test_limites_temporales(self):
        token = make_token()
        parse_access_token(token, NOW + 899)
        self.assert_rejected(token, ACCESS_TOKEN_EXPIRED, NOW + 900)
        # Se tolera un minuto de desfase del reloj local, nunca en la expiración.
        parse_access_token(token, NOW - 60)
        self.assert_rejected(token, now=NOW - 61)


if __name__ == "__main__":
    unittest.main()
