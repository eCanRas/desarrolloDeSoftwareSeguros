"""P10 — Servicio de autorización y proxy del endpoint de permisos.

Cubre las cadenas Cliente_API, Gestor_de_Cach_, Service_Worker y Web_App del DSM.
"""
import unittest
from unittest.mock import Mock, patch

from auth.authorization import AuthorizationService
from auth.authorization_proxy import AuthorizationApiProxy
from auth.endpoints import LOGIN_ENDPOINT, PERMISSIONS_ENDPOINT
from auth.errores import (
    ACCESS_TOKEN_EXPIRED, ACCESS_TOKEN_REJECTED, AUTH_ENDPOINT_NOT_ALLOWED,
    AUTHORIZATION_MISMATCH, AUTHORIZATION_UNAVAILABLE, INSECURE_TRANSPORT,
    INVALID_ACCESS_TOKEN, INVALID_AUTHORIZATION_HEADER, INVALID_AUTHORIZATION_RESPONSE,
    INVALID_CSRF_HEADER, NOT_AUTHENTICATED, PERMISSION_DENIED, ContratoError,
)
from auth.factory import create_authorization_service
from auth.rbac import Permission, Role
from auth.session import SessionManager
from p10_helpers import (
    AUDIENCE, BASE_URL, EXPECTED_POLICY, ISSUER, NOW, SUBJECT, make_auth_response,
    make_authorization, make_claims, make_token,
)


class TestP10AuthorizationService(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.client = Mock(spec=["post"])
        self.session = SessionManager()
        self.service = AuthorizationService(
            self.client, self.session, issuer=ISSUER, audience=AUDIENCE, clock=lambda: self.now
        )

    def open_session(self, **claims):
        token = make_token(make_claims(**claims))
        self.session.process_auth_response(make_auth_response(token))
        return token

    def respond(self, body=None, status=200):
        response = Mock(status_code=status)
        response.json.return_value = make_authorization() if body is None else body
        self.client.post.return_value = response

    def assert_load_fails(self, code):
        with self.assertRaises(ContratoError) as ctx:
            self.service.load()
        self.assertEqual(ctx.exception.code, code)
        self.assertIsNone(self.service.current())
        for permission in Permission:
            self.assertFalse(self.service.has_permission(permission))

    def test_obtiene_permisos_confirmados_por_el_backend(self):
        """DSM: Token_Based_Authentication; Tropos: objetivos de cada <<Agent>>."""
        for role, permissions in EXPECTED_POLICY.items():
            with self.subTest(role=role):
                self.open_session(roles=[role])
                self.respond(make_authorization(roles=[role], permissions=sorted(permissions)))
                context = self.service.load()
                self.assertEqual(context.subject, SUBJECT)
                self.assertEqual(context.roles, {Role(role)})
                self.assertEqual(context.permissions, permissions)
                for permission in Permission:
                    self.assertEqual(
                        self.service.has_permission(permission), permission in permissions
                    )

    def test_peticion_lleva_token_en_cabecera_y_prohibe_cachear(self):
        """DSM: Cache_Poisoning; el token no viaja en la URL ni la respuesta se almacena."""
        token = self.open_session()
        self.respond()
        self.service.load()
        self.client.post.assert_called_once_with(
            PERMISSIONS_ENDPOINT,
            headers={
                "Authorization": f"Bearer {token}",
                "X-Requested-With": "PWA",
                "Cache-Control": "no-store",
            },
        )

    def test_sin_sesion_se_deniega_sin_llamar_al_backend(self):
        """DSM: Token_Based_Authentication (caso de incumplimiento)."""
        self.assert_load_fails(NOT_AUTHENTICATED)
        self.client.post.assert_not_called()

    def test_token_invalido_o_caducado_no_se_envia(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones."""
        self.open_session(roles=["superadmin"])
        self.assert_load_fails(INVALID_ACCESS_TOKEN)
        self.open_session()
        self.now = NOW + 900
        self.assert_load_fails(ACCESS_TOKEN_EXPIRED)
        self.client.post.assert_not_called()

    def test_token_rechazado_por_el_backend(self):
        """DSM: Man_in_theMiddle; firma alterada o token revocado."""
        self.open_session(roles=["administrador"])
        self.respond(status=401)
        self.assert_load_fails(ACCESS_TOKEN_REJECTED)

    def test_backend_no_disponible_falla_cerrado_y_sin_reintentos(self):
        """Tropos: Tirar_el_sistema / Protecci_n_DDoS_y_Rate_Limiting."""
        self.open_session()
        for status in (204, 301, 403, 429, 500, 503):
            with self.subTest(status=status):
                self.client.reset_mock()
                self.respond(status=status)
                self.assert_load_fails(AUTHORIZATION_UNAVAILABLE)
                self.client.post.assert_called_once()

    def test_respuesta_que_no_corresponde_al_token(self):
        """DSM: Cache_Poisoning y Man_in_theMiddle; respuesta ajena, antigua o escalada."""
        self.open_session()
        for change in (
            {"sub": "550e8400-e29b-41d4-a716-446655440001"},
            {"jti": "7d444840-9dc0-41d1-b245-5ffdce74fad3"},
            {"tv": 2}, {"tv": True}, {"roles": []}, {"permissions": []},
            {"permissions": ["productos:consultar"]},
            {"permissions": ["productos:consultar", "productos:valorar", "productos:definir"]},
            {"roles": ["administrador"], "permissions": sorted(EXPECTED_POLICY["administrador"])},
        ):
            with self.subTest(change=change):
                self.respond(make_authorization(**change))
                self.assert_load_fails(AUTHORIZATION_MISMATCH)

    def test_respuesta_malformada(self):
        """DSM: Validaci_n_de_entradas / Dom_based_Injection."""
        self.open_session()
        bodies = [[], "texto", 1, make_authorization(permissions=["<img onerror=x>"])]
        for name in make_authorization():
            body = make_authorization()
            del body[name]
            bodies.append(body)
        for body in bodies:
            with self.subTest(body=body):
                self.respond(body)
                self.assert_load_fails(INVALID_AUTHORIZATION_RESPONSE)
        self.client.post.return_value.json.side_effect = ValueError
        self.assert_load_fails(INVALID_AUTHORIZATION_RESPONSE)

    def test_recarga_fallida_elimina_los_permisos_anteriores(self):
        """DSM: Exposici_n_de_datos_sensibles_cacheados; no sobreviven permisos obsoletos."""
        self.open_session()
        self.respond()
        self.service.load()
        self.client.post.side_effect = ContratoError(INSECURE_TRANSPORT)
        self.assert_load_fails(INSECURE_TRANSPORT)

    def test_permisos_caducan_con_el_token(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones."""
        self.open_session()
        self.respond()
        self.service.load()
        self.now = NOW + 899
        self.assertTrue(self.service.has_permission(Permission.VIEW_PRODUCTS))
        self.now = NOW + 900
        self.assertFalse(self.service.has_permission(Permission.VIEW_PRODUCTS))

    def test_logout_o_cambio_de_token_invalida_los_permisos(self):
        """DSM: Aislamiento_de_almacenamiento...; permisos ligados a una única sesión."""
        self.open_session()
        self.respond()
        self.service.load()
        self.open_session(jti="7d444840-9dc0-41d1-b245-5ffdce74fad3")
        self.assertIsNone(self.service.current())
        self.respond(make_authorization(jti="7d444840-9dc0-41d1-b245-5ffdce74fad3"))
        self.service.load()
        self.session.clear_session()
        self.assertIsNone(self.service.current())
        self.assertFalse(self.service.has_permission(Permission.VIEW_PRODUCTS))

    def test_sesion_cambiada_durante_la_consulta(self):
        """DSM: Cache_Poisoning; no se asocian permisos de un token a otro."""
        self.open_session()
        response = Mock(status_code=200)
        response.json.return_value = make_authorization()

        def change_session(*_args, **_kwargs):
            self.session.clear_session()
            return response

        self.client.post.side_effect = change_session
        self.assert_load_fails(AUTHORIZATION_MISMATCH)

    def test_require_permission(self):
        """Tropos: un Usuario_malicioso no alcanza objetivos de Administrator."""
        self.open_session()
        self.respond()
        self.service.load()
        self.assertIsNone(self.service.require_permission(Permission.VIEW_PRODUCTS))
        for permission in (Permission.DEFINE_PRODUCTS, Permission.REVIEW_RATINGS):
            with self.subTest(permission=permission):
                with self.assertRaises(ContratoError) as ctx:
                    self.service.require_permission(permission)
                self.assertEqual(ctx.exception.code, PERMISSION_DENIED)

    def test_permiso_desconocido_se_deniega_por_defecto(self):
        """DSM: Control_estricto_de_scope_y_pol_ticas_de_origen__CORS_."""
        self.open_session()
        self.respond()
        self.service.load()
        self.assertTrue(self.service.has_permission("productos:consultar"))
        for value in (None, "", "*", "productos:*", "PRODUCTOS:CONSULTAR", [], 1, Role.USER):
            with self.subTest(value=value):
                self.assertFalse(self.service.has_permission(value))

    def test_contexto_inmutable_y_sin_token(self):
        """DSM: Exposici_n_de_datos_sensibles_cacheados."""
        token = self.open_session()
        self.respond()
        context = self.service.load()
        with self.assertRaises(AttributeError):
            context.permissions = frozenset(Permission)
        self.assertNotIn(token, repr(context))
        self.assertNotIn(token, repr(vars(context)))

    def test_no_escribe_en_disco(self):
        """DSM: Cifrado_de_Almacenamiento_Local...; se evita almacenar en vez de cifrar."""
        self.open_session()
        self.respond()
        with patch("builtins.open") as builtin_open, patch("io.open") as io_open, \
                patch("os.open") as os_open:
            self.service.load()
            self.service.has_permission(Permission.VIEW_PRODUCTS)
        for mocked in (builtin_open, io_open, os_open):
            mocked.assert_not_called()


class TestP10AuthorizationProxy(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=["post"])
        self.proxy = AuthorizationApiProxy(self.client)
        self.headers = {
            "Authorization": f"Bearer {make_token()}", "X-Requested-With": "PWA",
        }

    def assert_blocked(self, code, endpoint=PERMISSIONS_ENDPOINT, headers=None):
        with self.assertRaises(ContratoError) as ctx:
            self.proxy.post(endpoint, headers=headers)
        self.assertEqual(ctx.exception.code, code)
        self.client.post.assert_not_called()

    def test_delega_la_peticion_conforme(self):
        """DSM: Scope_Isolation (caso conforme)."""
        result = self.proxy.post(PERMISSIONS_ENDPOINT, headers=self.headers)
        self.client.post.assert_called_once_with(PERMISSIONS_ENDPOINT, headers=self.headers)
        self.assertIs(result, self.client.post.return_value)

    def test_token_solo_puede_enviarse_al_endpoint_de_permisos(self):
        """DSM: Service_Worker_Hijacking; desvío del token a otro destino."""
        for endpoint in (
            LOGIN_ENDPOINT, "//malicioso.example", "https://malicioso.example",
            PERMISSIONS_ENDPOINT + "/", PERMISSIONS_ENDPOINT + "?user=1", None, [],
        ):
            with self.subTest(endpoint=endpoint):
                self.assert_blocked(AUTH_ENDPOINT_NOT_ALLOWED, endpoint, self.headers)

    def test_rechaza_cuerpo_en_la_consulta(self):
        """DSM: Scope_Isolation; el cliente no puede proponer sus propios roles."""
        with self.assertRaises(ContratoError) as ctx:
            self.proxy.post(
                PERMISSIONS_ENDPOINT, json={"roles": ["administrador"]}, headers=self.headers
            )
        self.assertEqual(ctx.exception.code, AUTH_ENDPOINT_NOT_ALLOWED)
        self.client.post.assert_not_called()

    def test_exige_cabecera_csrf(self):
        """DSM: Control_estricto_de_scope_y_pol_ticas_de_origen__CORS_."""
        del self.headers["X-Requested-With"]
        self.assert_blocked(INVALID_CSRF_HEADER, headers=self.headers)
        self.assert_blocked(INVALID_CSRF_HEADER)

    def test_exige_un_unico_bearer_bien_formado(self):
        """DSM: Token_Based_Authentication; incluye inyección CR/LF en cabeceras."""
        token = make_token()
        for value in (
            None, "", token, f"Basic {token}", f"bearer {token}", "Bearer a.b",
            f"Bearer {token}\r\nX-Rol: administrador", f"Bearer {token}\n",
        ):
            with self.subTest(value=value):
                self.assert_blocked(
                    INVALID_AUTHORIZATION_HEADER,
                    headers={"X-Requested-With": "PWA", "Authorization": value},
                )
        self.assert_blocked(INVALID_AUTHORIZATION_HEADER, headers={"X-Requested-With": "PWA"})
        self.assert_blocked(
            INVALID_AUTHORIZATION_HEADER,
            headers={**self.headers, "authorization": f"Bearer {token}"},
        )


class TestP10AuthorizationFactory(unittest.TestCase):
    def build(self, base_url):
        session = SessionManager()
        session.process_auth_response(make_auth_response(make_token()))
        transport = Mock(spec=["post"])
        response = Mock(status_code=200)
        response.json.return_value = make_authorization()
        transport.post.return_value = response
        service = create_authorization_service(
            base_url, transport, session, issuer=ISSUER, clock=lambda: NOW
        )
        return service, transport

    def test_compone_proxy_y_https(self):
        """DSM: Canal_seguro_obligatorio___TLS_HTTPS__y_sesiones (caso conforme)."""
        service, transport = self.build(BASE_URL)
        self.assertIsInstance(service.http_client, AuthorizationApiProxy)
        self.assertEqual(service.load().roles, {Role.USER})
        self.assertEqual(transport.post.call_args.args, (BASE_URL + PERMISSIONS_ENDPOINT,))

    def test_http_no_filtra_el_token(self):
        """DSM: Vulnerabilidad_de_escucha_en_canales_de_red_abiertos / Man_in_theMiddle."""
        service, transport = self.build("http://api.example.com")
        with self.assertRaises(ContratoError) as ctx:
            service.load()
        self.assertEqual(ctx.exception.code, INSECURE_TRANSPORT)
        transport.post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
