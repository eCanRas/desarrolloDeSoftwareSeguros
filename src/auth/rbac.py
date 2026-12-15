"""Catálogo de roles y permisos, y su resolución.

Trazabilidad con secure-tropos.puml: cada rol es un <<Agent>> y cada permiso, un
objetivo asociado directamente a ese agente. Las dependencias entre objetivos
(flechas ..>) no conceden permisos (mínimo privilegio). Usuario_malicioso y sus
<<Malicious Goal>> no tienen representación, y todo lo ausente se deniega.
"""
from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Any, TypeVar

from auth.errores import INVALID_AUTHORIZATION_RESPONSE, ContratoError


class Role(StrEnum):
    USER = "usuario"                  # Usuario_leg_timo
    AI_MANAGER = "gestor_ia"          # Gestor_de_Administrador_de_IA
    ADMINISTRATOR = "administrador"   # Administrator


class Permission(StrEnum):
    VIEW_PRODUCTS = "productos:consultar"              # Consultar_productos
    RATE_PRODUCTS = "productos:valorar"                # Valorar_producto_con_opini_n
    DEFINE_PRODUCTS = "productos:definir"              # Definir_productos_y_c_lculo_inicial
    REVIEW_RATINGS = "puntuaciones:revisar"            # Control_manual_administradores
    DETECT_ANOMALIES = "anomalias:detectar"            # Detecci_n_automatizada_de_anomal_as_con_IA
    QUERY_EXTERNAL_SOURCES = "fuentes_externas:consultar"  # Consultar_fuentes_externas
    ADD_EXTRA_INFORMATION = "informacion_extra:aportar"    # Aportar_informaci_n_extra


# Solo lectura: el código cliente no puede ampliar privilegios en ejecución.
ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType({
    Role.USER: frozenset({Permission.VIEW_PRODUCTS, Permission.RATE_PRODUCTS}),
    Role.AI_MANAGER: frozenset({
        Permission.DETECT_ANOMALIES,
        Permission.QUERY_EXTERNAL_SOURCES,
        Permission.ADD_EXTRA_INFORMATION,
    }),
    Role.ADMINISTRATOR: frozenset({Permission.DEFINE_PRODUCTS, Permission.REVIEW_RATINGS}),
})

_CatalogItem = TypeVar("_CatalogItem", Role, Permission)


def _parse_catalog_list(value: Any, catalog: type[_CatalogItem]) -> frozenset[_CatalogItem]:
    """Admite solo listas JSON de valores exactos del catálogo y sin duplicados.

    DSM Web_App -> Validaci_n_de_entradas_y_protecci_n_contra_XSS: al convertir el
    texto remoto en enumerados propios, nunca llega a la interfaz texto del servidor.
    """
    try:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError
        items = frozenset(catalog(item) for item in value)
        if len(items) != len(value):
            raise ValueError
    except ValueError:
        raise ContratoError(
            INVALID_AUTHORIZATION_RESPONSE,
            "La lista de roles o permisos no cumple el contrato.",
        ) from None
    return items


def parse_roles(value: Any) -> frozenset[Role]:
    """Valida una lista de roles recibida del backend."""
    return _parse_catalog_list(value, Role)


def parse_permissions(value: Any) -> frozenset[Permission]:
    """Valida una lista de permisos recibida del backend."""
    return _parse_catalog_list(value, Permission)


def resolve_permissions(roles: Iterable[Role]) -> frozenset[Permission]:
    """Devuelve la unión de los permisos de los roles indicados."""
    return frozenset().union(*(ROLE_PERMISSIONS[role] for role in roles))
