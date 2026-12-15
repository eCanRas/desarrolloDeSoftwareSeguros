"""P10 — Política RBAC: catálogo, resolución y validación de roles y permisos.

Secure Tropos: los roles son los tres <<Agent>> y los permisos, sus <<Goal>>.
DSM: Web_App -> Validación de entradas y protección contra XSS -> Dom-based Injection.
"""
import unittest

from auth.errores import INVALID_AUTHORIZATION_RESPONSE, ContratoError
from auth.rbac import (
    ROLE_PERMISSIONS, Permission, Role, parse_permissions, parse_roles, resolve_permissions,
)
from p10_helpers import EXPECTED_POLICY


class TestP10Rbac(unittest.TestCase):
    def test_politica_coincide_con_los_agentes_y_objetivos(self):
        """Tropos: Usuario_leg_timo, Gestor_de_Administrador_de_IA y Administrator."""
        actual = {
            role.value: {permission.value for permission in permissions}
            for role, permissions in ROLE_PERMISSIONS.items()
        }
        self.assertEqual(actual, EXPECTED_POLICY)

    def test_actor_y_objetivos_maliciosos_no_existen_en_el_catalogo(self):
        """Tropos: Usuario_malicioso, Falsear_la_informaci_n_de_puntuaci_n, Tirar_el_sistema."""
        self.assertEqual({role.value for role in Role}, set(EXPECTED_POLICY))
        self.assertEqual(
            {permission.value for permission in Permission},
            set().union(*EXPECTED_POLICY.values()),
        )

    def test_quien_revisa_puntuaciones_no_puede_valorar_con_el_mismo_rol(self):
        """Tropos: Control_manual_administradores frente a Falsear_la_informaci_n_de_puntuaci_n."""
        for role, permissions in ROLE_PERMISSIONS.items():
            with self.subTest(role=role):
                self.assertFalse(
                    {Permission.RATE_PRODUCTS, Permission.REVIEW_RATINGS} <= permissions
                )

    def test_resolucion_por_rol_union_y_sin_roles(self):
        """Tropos: cada agente obtiene solo sus objetivos; sin rol no hay permisos."""
        for role, expected in EXPECTED_POLICY.items():
            with self.subTest(role=role):
                self.assertEqual(resolve_permissions({Role(role)}), expected)
        self.assertEqual(
            resolve_permissions({Role.USER, Role.ADMINISTRATOR}),
            EXPECTED_POLICY["usuario"] | EXPECTED_POLICY["administrador"],
        )
        self.assertEqual(resolve_permissions(()), frozenset())

    def test_politica_inmutable_en_ejecucion(self):
        """DSM: Control_estricto_de_scope; impide la autoconcesión de privilegios en memoria."""
        with self.assertRaises(TypeError):
            ROLE_PERMISSIONS[Role.USER] = frozenset(Permission)
        with self.assertRaises(AttributeError):
            ROLE_PERMISSIONS[Role.USER].add(Permission.DEFINE_PRODUCTS)

    def test_acepta_listas_validas(self):
        """DSM: Validaci_n_de_entradas (caso conforme)."""
        self.assertEqual(parse_roles(["usuario", "gestor_ia"]), {Role.USER, Role.AI_MANAGER})
        self.assertEqual(parse_roles([]), frozenset())
        self.assertEqual(
            parse_permissions(["productos:definir"]), {Permission.DEFINE_PRODUCTS}
        )

    def test_rechaza_listas_malformadas_desconocidas_o_con_inyeccion(self):
        """DSM: Dom_based_Injection; Tropos: Usuario_malicioso (caso de incumplimiento)."""
        invalid = (
            None, "usuario", {"usuario": True}, ("usuario",), [None], [1], [["usuario"]],
            ["usuario", "usuario"], ["USUARIO"], ["usuario "], ["superadmin"], ["*"],
            ["<script>alert(1)</script>"], ["usuario\x1b[2J"], ["usuario", "superadmin"],
        )
        for parser in (parse_roles, parse_permissions):
            for value in invalid:
                with self.subTest(parser=parser.__name__, value=value):
                    with self.assertRaises(ContratoError) as ctx:
                        parser(value)
                    self.assertEqual(ctx.exception.code, INVALID_AUTHORIZATION_RESPONSE)


if __name__ == "__main__":
    unittest.main()
