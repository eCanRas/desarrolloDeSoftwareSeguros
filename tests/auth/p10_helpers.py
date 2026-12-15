"""Datos ficticios compartidos por las pruebas RBAC de la práctica 10."""
import base64
import json
from unittest.mock import Mock

NOW = 1_800_000_000
SUB = "123e4567-e89b-42d3-a456-426614174000"
JTI = "9b2f1c34-5d6e-4f70-8a91-b2c3d4e5f607"
OTHER_UUID = "00000000-0000-4000-8000-000000000001"
GRANTS = [
    {"name": "editor", "permissions": ["documents:read", "documents:write"]},
    {"name": "viewer", "permissions": ["documents:read"]},
]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_claims(**changes) -> dict:
    claims = {
        "iss": "https://auth.example.com", "aud": "pwa-client",
        "sub": SUB, "jti": JTI, "iat": NOW, "nbf": NOW, "exp": NOW + 900,
        "tv": 1, "scope": "pwa:access", "roles": ["editor", "viewer"],
    }
    claims.update(changes)
    return claims


def make_token(claims=None, header=None) -> str:
    """Crea un JWT con firma ficticia: el cliente no verifica la firma."""
    if header is None:
        header = {"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}
    if claims is None:
        claims = make_claims()
    return ".".join((
        b64url(json.dumps(header).encode()),
        b64url(json.dumps(claims).encode()),
        b64url(b"firma-ficticia"),
    ))


def auth_response(token: str) -> dict:
    return {
        "access_token": token, "token_type": "Bearer",
        "expires_in_seconds": 900, "user": {"user_id": SUB},
    }


def access_body(**changes) -> dict:
    body = {"sub": SUB, "jti": JTI, "roles": GRANTS}
    body.update(changes)
    return body


def http_response(status: int, body=None) -> Mock:
    response = Mock(status_code=status)
    response.json.return_value = body
    return response
