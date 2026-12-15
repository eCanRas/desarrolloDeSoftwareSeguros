# Práctica 10 — Control de acceso basado en roles (RBAC)

## 1. Uso

Desde la raíz del repositorio, con Python 3.11 o superior e `icontract` instalado:

```bash
python main.py --demo                            # backend simulado en memoria
python main.py --base-url https://api.ejemplo    # backend real que cumpla CONTRATO.md, sección 8
python tests/auth/run_tests.py                   # todas las pruebas
```

El modo demo muestra sus usuarios ficticios: `usuario`, `gestor_ia`, `administrador`, `multirrol` y `sin_roles`. Códigos de salida: `0` correcto, `1` error, `2` argumentos inválidos y `130` cancelado.

## 2. Alcance real de los diagramas

- **`security-dsm-1.puml` no contiene casos de prueba ni un patrón RBAC.** Define cinco cadenas *activo → requisito → propiedad → amenaza → ataque → patrón*, sin atributos ni restricciones. Los casos de incumplimiento de la sección 5 **se han derivado** del ataque de cada cadena; no son una transcripción.
- **`secure-tropos.puml` no define roles ni permisos.** Se han derivado de sus agentes y objetivos.
- **Fuera de alcance:** la cadena del Gestor de notificaciones (VAPID) y las cabeceras CSP. El submódulo no gestiona notificaciones, ni HTML, ni un Service Worker.

## 3. Diseño

```text
main.py → auth/cli.py ─┬─ AuthService ────────── AuthApiProxy ──────────┐
                       │       └─ SessionManager (compartido)           ├─ SecureHttpClient ─ transporte
                       └─ AuthorizationService ─ AuthorizationApiProxy ─┘
                               ├─ access_token.py   valida estructura y contexto del token
                               └─ rbac.py           catálogo y resolución
```

| Decisión | Motivo |
| :--- | :--- |
| Un permiso exige que coincidan token, confirmación del backend y política local | Los roles leídos del token sin verificar su firma no son de fiar |
| La firma la verifica el backend | La única dependencia es `icontract`; implementar Ed25519 a mano sería más peligroso |
| `AuthorizationApiProxy` es una clase nueva | No modifica el `AuthApiProxy` existente ni amplía sus destinos |
| Las flechas `..>` entre objetivos no conceden permisos | Mínimo privilegio: quien necesite ambos objetivos recibe ambos roles |
| Las comprobaciones críticas son `if`, e `icontract` es un refuerzo | `python -O` desactiva los contratos |
| `transport.py` usa la biblioteca estándar | El repositorio no incluía un transporte real y no se añaden dependencias |

**Código existente modificado, solo con añadidos:** `endpoints.py` (una ruta), `errores.py` (códigos) y `factory.py` (una función).

## 4. Trazabilidad con Secure Tropos

| Agente | Rol | Objetivo asociado → permiso |
| :--- | :--- | :--- |
| `Usuario_leg_timo` | `usuario` | `Consultar_productos` → `productos:consultar`; `Valorar_producto_con_opini_n` → `productos:valorar` |
| `Gestor_de_Administrador_de_IA` | `gestor_ia` | `Detecci_n_automatizada_de_anomal_as_con_IA` → `anomalias:detectar`; `Consultar_fuentes_externas` → `fuentes_externas:consultar`; `Aportar_informaci_n_extra` → `informacion_extra:aportar` |
| `Administrator` | `administrador` | `Definir_productos_y_c_lculo_inicial` → `productos:definir`; `Control_manual_administradores` → `puntuaciones:revisar` |
| `Usuario_malicioso` | Ninguno | Sin rol ni permisos |

`Control_manual_administradores` no está unido a `Administrator` en el diagrama; se le asigna por su nombre. `C_lculo_de_BeSo` y `Validar_puntuaciones` son procesos del sistema y no generan permisos.

| Amenaza | Respuesta en este submódulo | Pruebas |
| :--- | :--- | :--- |
| `Falsear_la_informaci_n_de_puntuaci_n` | Roles alterados rechazados; ningún rol por sí solo valora y revisa | `test_backend_detecta_roles_alterados_en_el_token`, `test_quien_revisa_puntuaciones_no_puede_valorar_con_el_mismo_rol`, `test_require_permission` |
| `Tirar_el_sistema` (`Protecci_n_DDoS_y_Rate_Limiting`) | Tres intentos de login, sin reintentos automáticos, tiempo y tamaño limitados. **El límite efectivo corresponde al backend** | `test_login_fallido_es_opaco_y_limitado`, `test_backend_no_disponible_falla_cerrado_y_sin_reintentos`, `test_limita_el_tamano_de_la_respuesta` |
| Entradas falsas (`Validar_los_datos_del_usuario`) | Credenciales vacías bloqueadas y validación estricta | `test_credenciales_vacias_no_llegan_al_backend`, `test_rechaza_claims_de_otro_contexto_o_mal_tipados` |

## 5. Trazabilidad con el DSM

| Cadena (activo → ataque → patrón) | Propiedad implementada | Casos de incumplimiento probados |
| :--- | :--- | :--- |
| `Cliente_API` → `Man_in_theMiddle__MitM_` → `Token_Based_Authentication__OAuth_JWT__` | HTTPS con verificación de certificado y TLS 1.2+; token validado, confirmado y con caducidad | `test_http_no_filtra_el_token`, `test_rechaza_esquemas_no_https`, `test_tls_verifica_certificado_host_y_version`, `test_rechaza_cabeceras_inseguras`, `test_rechaza_token_caducado_en_el_limite_exacto`, `test_token_rechazado_por_el_backend`, `test_token_revocado_tras_logout` |
| `Gestor_de_Cach_` → `Cache_Poisoning` → `Cifrado_de_Almacenamiento_Local_y_Same_Origin_Policy__SOP_` | No se almacena nada de forma persistente, en lugar de cifrarlo; `no-store`; permisos ligados al token | `test_no_escribe_en_disco`, `test_respuesta_que_no_corresponde_al_token`, `test_recarga_fallida_elimina_los_permisos_anteriores`, `test_logout_o_cambio_de_token_invalida_los_permisos`, `test_sesion_cambiada_durante_la_consulta`, `test_contexto_inmutable_y_sin_token` |
| `Service_Worker` → `Service_Worker_Hijacking` → `Scope_Isolation` | El token solo sale hacia una ruta exacta; anti-CSRF; sin redirecciones | `test_token_solo_puede_enviarse_al_endpoint_de_permisos`, `test_exige_cabecera_csrf`, `test_rechaza_cuerpo_en_la_consulta`, `test_no_sigue_redirecciones`, `test_permiso_desconocido_se_deniega_por_defecto` |
| `Web_App` → `Dom_based_Injection` → `Content_Security_Policy__CSP_` | Solo se muestran valores del catálogo; nunca texto remoto. Equivale a CSP en el objetivo, no en el mecanismo | `test_rechaza_listas_malformadas_desconocidas_o_con_inyeccion`, `test_respuesta_malformada`, `test_error_del_servidor_no_llega_a_la_terminal` |
| `Gestor_de_notificaciones` → `Notification_Spoofing` → `Autenticaci_n_VAPID` | **No aplicable, no implementada** | — |

Cada prueba cita en su docstring el elemento al que responde.

## 6. Ciclo STDD

| Fase | Resultado |
| :--- | :--- |
| Inicio | 31 pruebas existentes en verde |
| RED | Los 5 módulos de prueba nuevos fallan al importar código inexistente; las 31 anteriores siguen en verde |
| GREEN | 89 pruebas en verde |
| REFACTOR | Limpieza de la CLI. Una comprobación con 38 mutaciones reveló 6 huecos en las pruebas; tras corregirlos hay **91 pruebas en verde** |

Sobrevive una mutación: no capturar `RecursionError` en el token. En Python 3.13 no tiene efecto con el tamaño máximo admitido; se conserva como defensa para otras versiones.

Además, el transporte se comprobó manualmente contra un servidor TLS local: rechazó un certificado no confiable y un host incorrecto, y no siguió una redirección. No forma parte de las pruebas automatizadas porque estas no abren conexiones.

## 7. Limitaciones

- El backend real debe implementar la sección 8 del contrato; solo se ha probado contra el simulado.
- La firma del backend simulado es aleatoria, no Ed25519. Detecta alteraciones por comparación con los tokens emitidos.
- `AuthService` **no tiene operación de refresh**: solo estaba permitido su endpoint en el proxy. Esta práctica no lo añade, pero los permisos ya se invalidan si cambia el token.
- Un usuario con los roles `usuario` y `administrador` puede valorar y revisar. Prohibir esa combinación es una decisión del backend que los modelos no recogen.
