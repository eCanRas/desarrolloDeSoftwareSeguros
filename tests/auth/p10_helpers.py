"""Datos y constructores compartidos por las pruebas RBAC de la práctica 10.

Los tokens tienen la estructura exacta del contrato, pero su firma es ficticia:
la verificación criptográfica corresponde al backend (CONTRATO.md, sección 8).
"""
import base64
import json

ISSUER = "https://auth.example.com"
AUDIENCE = "pwa-client"
BASE_URL = "https://api.example.com"
NOW = 1_800_000_000
SUBJECT = "550e8400-e29b-41d4-a716-446655440000"
TOKEN_ID = "7d444840-9dc0-41d1-b245-5ffdce74fad2"
HEADER = {"alg": "EdDSA", "typ": "at+jwt", "kid": "clave-prueba"}

# Matriz esperada, escrita a mano a propósito: si alguien amplía la política de
# producción sin justificarlo en secure-tropos.puml, las pruebas fallan.
EXPECTED_POLICY = {
    "usuario": {"productos:consultar", "productos:valorar"},
    "gestor_ia": {
        "anomalias:detectar", "fuentes_externas:consultar", "informacion_extra:aportar",
    },
    "administrador": {"productos:definir", "puntuaciones:revisar"},
}


def encode(value) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_claims(**changes) -> dict:
    claims = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": SUBJECT, "jti": TOKEN_ID,
        "iat": NOW, "nbf": NOW, "exp": NOW + 900, "tv": 1,
        "scope": "pwa:access", "roles": ["usuario"],
    }
    claims.update(changes)
    return claims


def make_token(claims=None, header=None) -> str:
    return ".".join((
        encode(HEADER if header is None else header),
        encode(make_claims() if claims is None else claims),
        encode(b"f" * 64),
    ))


def make_auth_response(token: str) -> dict:
    return {
        "access_token": token, "token_type": "Bearer",
        "expires_in_seconds": 900, "user": {"user_id": SUBJECT},
    }


def make_authorization(**changes) -> dict:
    body = {
        "sub": SUBJECT, "jti": TOKEN_ID, "tv": 1, "roles": ["usuario"],
        "permissions": ["productos:consultar", "productos:valorar"],
    }
    body.update(changes)
    return body
