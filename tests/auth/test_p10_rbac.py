"""Resolución y comprobación de permisos, con transporte simulado."""
import unittest
from unittest.mock import Mock

from auth.endpoints import PERMISSIONS_ENDPOINT
from auth.errores import (
    ACCESS_DENIED, ACCESS_TOKEN_EXPIRED, ACCESS_TOKEN_REJECTED, AUTHORIZATION_HEADER_REQUIRED,
    INSECURE_TRANSPORT, INVALID_ACCESS_TOKEN, INVALID_AUTHORIZATION_RESPONSE,
    NOT_AUTHENTICATED, ContratoError,
)
from auth.factory import create_auth_service, create_authorization_service
from auth.proxy import AuthApiProxy
from p10_helpers import (
    GRANTS, JTI, NOW, OTHER_UUID, SUB, access_body, auth_response, http_response,
    make_claims, make_token,
)

BASE_URL = "https://api.example.com"


class RbacTestCase(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.transport = Mock(spec=["post"])
        self.transport.post.return_value = http_response(200, access_body())
        self.auth = create_auth_service(BASE_URL, self.transport)
        self.rbac = create_authorization_service(self.auth, clock=lambda: self.now)

    def open_session(self, token=None):
        token = make_token() if token is None else token
        self.auth.session_manager.process_auth_response(auth_response(token))
        return token

    def assert_code(self, code, operation, *args):
        with self.assertRaises(ContratoError) as ctx:
            operation(*args)
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception


class TestP10Resolucion(RbacTestCase):
    def test_resuelve_union_de_permisos_y_envia_bearer(self):
        token = self.open_session()
        context = self.rbac.get_access_context()
        self.assertEqual(context.subject, SUB)
        self.assertEqual(dict(context.roles), {
            "editor": frozenset({"documents:read", "documents:write"}),
            "viewer": frozenset({"documents:read"}),
        })
        self.assertEqual(
            context.permissions, frozenset({"documents:read", "documents:write"})
        )
        self.transport.post.assert_called_once_with(
            BASE_URL + PERMISSIONS_ENDPOINT,
            headers={"Authorization": f"Bearer {token}"},
        )

    def test_contexto_inmutable(self):
        self.open_session()
        context = self.rbac.get_access_context()
        with self.assertRaises(TypeError):
            context.roles["admin"] = frozenset({"users:delete"})
        with self.assertRaises(AttributeError):
            context.roles = {}

    def test_usuario_sin_roles_no_tiene_permisos(self):
        self.open_session(make_token(make_claims(roles=[])))
        self.transport.post.return_value = http_response(200, access_body(roles=[]))
        self.assertEqual(self.rbac.get_access_context().permissions, frozenset())
        self.assertFalse(self.rbac.has_permission("documents:read"))

    def test_sin_sesion_no_envia_peticion(self):
        self.assert_code(NOT_AUTHENTICATED, self.rbac.get_access_context)
        self.transport.post.assert_not_called()

    def test_token_invalido_no_se_envia(self):
        self.open_session("header.payload.signature")
        self.assert_code(INVALID_ACCESS_TOKEN, self.rbac.get_access_context)
        self.transport.post.assert_not_called()

    def test_http_se_rechaza_antes_de_enviar_el_token(self):
        auth = create_auth_service("http://api.example.com", self.transport)
        auth.session_manager.process_auth_response(auth_response(make_token()))
        rbac = create_authorization_service(auth, clock=lambda: NOW)
        self.assert_code(INSECURE_TRANSPORT, rbac.get_access_context)
        self.transport.post.assert_not_called()

    def test_firma_rechazada_por_el_backend(self):
        # El cliente no verifica la firma: un token alterado recibe 401 del backend.
        token = self.open_session(make_token(make_claims(roles=["admin"])))
        self.transport.post.return_value = http_response(401)
        error = self.assert_code(ACCESS_TOKEN_REJECTED, self.rbac.get_access_context)
        self.assertNotIn(token, str(error))
        self.assert_code(ACCESS_TOKEN_REJECTED, self.rbac.has_permission, "users:delete")

    def test_estados_http_inesperados(self):
        self.open_session()
        for status in (201, 204, 302, 403, 429, 500):
            with self.subTest(status=status):
                self.transport.post.return_value = http_response(status, access_body())
                self.assert_code(
                    INVALID_AUTHORIZATION_RESPONSE, self.rbac.get_access_context
                )

    def test_cuerpo_no_json(self):
        self.open_session()
        response = Mock(status_code=200)
        response.json.side_effect = ValueError("cuerpo")
        self.transport.post.return_value = response
        self.assert_code(INVALID_AUTHORIZATION_RESPONSE, self.rbac.get_access_context)

    def test_respuestas_que_incumplen_el_contrato(self):
        self.open_session()
        viewer = {"name": "viewer", "permissions": ["documents:read"]}

        def with_editor(permissions):
            return access_body(roles=[{"name": "editor", "permissions": permissions}, viewer])

        bodies = {
            "no es objeto": [],
            "vacía": {},
            "otro usuario": access_body(sub=OTHER_UUID),
            "otro token": access_body(jti=OTHER_UUID),
            "roles no es lista": access_body(roles={"editor": []}),
            "rol no es objeto": access_body(roles=["editor", "viewer"]),
            "rol añadido": access_body(
                roles=GRANTS + [{"name": "admin", "permissions": ["users:delete"]}]
            ),
            "rol ausente": access_body(roles=GRANTS[:1]),
            "rol duplicado": access_body(roles=GRANTS + GRANTS[:1]),
            "rol sustituido": access_body(
                roles=[{"name": "admin", "permissions": ["users:delete"]}, viewer]
            ),
            "rol duplicado que oculta otro": access_body(roles=[viewer, viewer]),
            "nombre no hashable": access_body(roles=[{"name": [], "permissions": []}, viewer]),
            "sin permisos": access_body(roles=[{"name": "editor"}, viewer]),
            "permisos no es lista": with_editor("documents:read"),
            "comodín total": with_editor(["*"]),
            "comodín parcial": with_editor(["documents:*"]),
            "sin acción": with_editor(["documents"]),
            "mayúsculas": with_editor(["Documents:read"]),
            "salto de línea": with_editor(["documents:read\n"]),
            "secuencia de terminal": with_editor(["documents:read\x1b[2J"]),
            "permiso no textual": with_editor([1]),
            "permiso duplicado": with_editor(["documents:read", "documents:read"]),
            "demasiados permisos": with_editor([f"documents:a{i}" for i in range(257)]),
        }
        for name, body in bodies.items():
            with self.subTest(name):
                self.transport.post.return_value = http_response(200, body)
                self.assert_code(
                    INVALID_AUTHORIZATION_RESPONSE, self.rbac.get_access_context
                )


class TestP10Cache(RbacTestCase):
    def test_reutiliza_contexto_del_mismo_token(self):
        self.open_session()
        self.rbac.get_access_context()
        self.rbac.has_role("editor")
        self.transport.post.assert_called_once()

    def test_expiracion_invalida_permisos_ya_resueltos(self):
        self.open_session()
        self.assertTrue(self.rbac.has_permission("documents:read"))
        self.now = NOW + 900
        self.assert_code(ACCESS_TOKEN_EXPIRED, self.rbac.has_permission, "documents:read")

    def test_logout_invalida_permisos_ya_resueltos(self):
        self.open_session()
        self.rbac.get_access_context()
        self.transport.post.return_value = http_response(204)
        self.auth.logout()
        self.assert_code(NOT_AUTHENTICATED, self.rbac.require_permission, "documents:read")

    def test_token_nuevo_no_hereda_permisos(self):
        self.open_session()
        self.assertTrue(self.rbac.has_permission("documents:write"))
        self.open_session(make_token(make_claims(jti=OTHER_UUID, roles=["viewer"])))
        self.transport.post.return_value = http_response(
            200, access_body(jti=OTHER_UUID, roles=GRANTS[1:])
        )
        self.assertFalse(self.rbac.has_permission("documents:write"))
        self.assertTrue(self.rbac.has_permission("documents:read"))

    def test_fallo_no_recupera_permisos_anteriores(self):
        self.open_session()
        self.rbac.get_access_context()
        self.open_session(make_token(make_claims(jti=OTHER_UUID)))
        self.transport.post.return_value = http_response(500)
        self.assert_code(
            INVALID_AUTHORIZATION_RESPONSE, self.rbac.has_permission, "documents:read"
        )

    def test_descarta_respuesta_si_la_sesion_cambia_durante_la_peticion(self):
        self.open_session()

        def cerrar_sesion(*args, **kwargs):
            self.auth.session_manager.clear_session()
            return http_response(200, access_body())

        self.transport.post.side_effect = cerrar_sesion
        self.assert_code(NOT_AUTHENTICATED, self.rbac.get_access_context)

    def test_descarta_respuesta_si_entra_otro_usuario_durante_la_peticion(self):
        self.open_session()

        def cambiar_sesion(*args, **kwargs):
            self.open_session(make_token(make_claims(sub=OTHER_UUID, jti=OTHER_UUID)))
            return http_response(200, access_body())

        self.transport.post.side_effect = cambiar_sesion
        self.assert_code(NOT_AUTHENTICATED, self.rbac.get_access_context)

    def test_no_conserva_el_token_fuera_de_la_sesion(self):
        token = self.open_session()
        context = self.rbac.get_access_context()
        self.assertNotIn(token, repr(vars(self.rbac)))
        self.assertNotIn(token, repr(context))


class TestP10Comprobacion(RbacTestCase):
    def setUp(self):
        super().setUp()
        self.open_session()

    def test_comprueba_roles_y_permisos_concedidos(self):
        self.assertTrue(self.rbac.has_role("editor"))
        self.assertTrue(self.rbac.has_permission("documents:write"))
        self.assertIsNone(self.rbac.require_permission("documents:write"))

    def test_deniega_por_defecto(self):
        for value in (
            "documents:delete", "documents", "documents:*", "*", "", "DOCUMENTS:READ",
            "documents:read ", "editor", None, 1, ["documents:read"],
        ):
            with self.subTest(value=value):
                self.assertFalse(self.rbac.has_permission(value))
                self.assert_code(ACCESS_DENIED, self.rbac.require_permission, value)
        for value in ("admin", "Editor", "*", "", None, ["editor"]):
            with self.subTest(role=value):
                self.assertFalse(self.rbac.has_role(value))


class TestP10Proxy(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=["post"])
        self.proxy = AuthApiProxy(self.client)

    def test_exige_una_unica_cabecera_bearer(self):
        token = make_token()
        for headers in (
            None, {}, {"Authorization": token}, {"Authorization": "Bearer "},
            {"Authorization": "Basic dXN1YXJpbw"}, {"Authorization": None},
            {"Authorization": f"Bearer {token}\r\nX-Otro: 1"},
            {"Authorization": f"Bearer {token}\n"},
            {"Authorization": f"Bearer {token}", "authorization": f"Bearer {token}"},
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(ContratoError) as ctx:
                    self.proxy.post(PERMISSIONS_ENDPOINT, headers=headers)
                self.assertEqual(ctx.exception.code, AUTHORIZATION_HEADER_REQUIRED)
                self.client.post.assert_not_called()

    def test_delega_con_bearer_valido(self):
        headers = {"Authorization": f"Bearer {make_token()}"}
        self.proxy.post(PERMISSIONS_ENDPOINT, headers=headers)
        self.client.post.assert_called_once_with(PERMISSIONS_ENDPOINT, headers=headers)


if __name__ == "__main__":
    unittest.main()
