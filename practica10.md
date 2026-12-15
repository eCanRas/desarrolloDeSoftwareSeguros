# Práctica 10 — Gestión de roles y permisos (RBAC)

## 1. Objetivo

Ampliar el componente cliente de autenticación para conocer los roles y permisos del usuario a partir del token recibido tras el login, y ofrecer una aplicación de consola que los muestre. Se ha seguido STDD y se ha modificado lo mínimo del código existente.

## 2. Punto de partida

Al revisar el repositorio se encontraron tres hechos que condicionaron el diseño:

| Hecho | Consecuencia |
| --- | --- |
| El contrato no definía roles ni permisos. | Había que ampliarlo. |
| No existía ningún transporte HTTP real, solo mocks. | La consola necesitaba uno. |
| `refresh` solo existe como ruta permitida en el proxy; `AuthService` no tiene ese método. | No se ha implementado; queda como trabajo pendiente. |

## 3. Qué se ha hecho y por qué

### 3.1. Extensión del contrato

**Qué:** se añade el claim `roles` al access token y el endpoint `POST /api/v1/auth/permissions`, que devuelve los permisos de cada rol. La especificación está en la [sección 8 de CONTRATO.md](CONTRATO.md).

**Por qué:**

- El cliente no verifica la firma del token, ya que necesitaría una dependencia criptográfica nueva. Un token alterado podría declarar cualquier rol, así que sus claims no bastan para conceder permisos: el backend debe validar el token y responder.
- Se usa `POST` porque es la única operación de la interfaz `ApiClient`. Así no se modifica esa interfaz.
- La extensión es aditiva: el login y los endpoints anteriores no cambian.

### 3.2. Validación del token (`access_token.py`)

**Qué:** se comprueban el formato, el algoritmo, los claims obligatorios y la vigencia antes de consultar permisos.

**Por qué:** un token incorrecto o expirado se descarta sin enviarlo. La validación no se ha incorporado al login para conservar su comportamiento y sus pruebas.

### 3.3. Resolución y comprobación de permisos (`rbac.py`)

**Qué:** `AuthorizationService` obtiene los roles y ofrece `has_role`, `has_permission` y `require_permission`. Los permisos efectivos son la unión de los de todos los roles.

**Por qué de cada decisión de seguridad:**

| Decisión | Motivo |
| --- | --- |
| Denegar por defecto | Un error o una respuesta incorrecta nunca debe conceder acceso. |
| Comparación exacta, sin comodines | Evita conceder más permisos de los previstos. |
| Contrastar usuario, token y roles de la respuesta | Impide aplicar los permisos de otra sesión. |
| Vincular la caché al token y a su vigencia | Los permisos no sobreviven al logout, a la expiración ni a un cambio de usuario. |
| Guardar la huella del token, no el token | Evita conservarlo fuera de `SessionManager`. |
| Resultado inmutable | Impide añadir permisos accidentalmente después de validarlos. |

### 3.4. Transporte HTTPS (`transport.py`)

**Qué:** un transporte basado en la biblioteca estándar, con verificación de certificado y host, TLS 1.2 o superior, tiempo de espera y límite de tamaño. No sigue redirecciones y guarda las cookies solo en memoria.

**Por qué:** era necesario para usar la consola con un backend real. Se evita añadir dependencias. Seguir redirecciones podría enviar el token a otro servidor, y la cookie es necesaria para el logout.

### 3.5. Aplicación de consola (`src/main.py` y `cli.py`)

**Qué:** pide las credenciales, muestra roles y permisos y cierra la sesión.

**Por qué:**

- La contraseña se pide sin mostrarla y no se admite como argumento, ya que quedaría en el historial y en la lista de procesos.
- La sesión se cierra aunque falle la consulta, para no dejarla abierta en el servidor.
- `--demo` usa un backend simulado (`demo_backend.py`) porque el repositorio no incluye uno real. Solo se activa de forma explícita.

```bash
python src/main.py --demo
python src/main.py --base-url https://api.example.com
```

## 4. Cambios en el código existente

| Archivo | Cambio | Motivo |
| --- | --- | --- |
| `endpoints.py` | Nueva ruta y nombre de la cabecera | Centralizar las constantes, como hasta ahora |
| `errores.py` | Nuevos códigos de error | Distinguir los fallos de autorización |
| `proxy.py` | Permite la nueva ruta y exige una única cabecera Bearer válida | El proxy bloqueaba cualquier ruta no prevista |
| `factory.py` | Nueva función `create_authorization_service` | Reutilizar el mismo cliente protegido y la misma sesión |

`AuthService`, `SessionManager`, `SecureHttpClient` y las pruebas anteriores no se han modificado. También se han ampliado `CONTRATO.md` y `README.md`.

## 5. Proceso STDD

1. **RED:** se escribieron primero las pruebas. Fallaron al importarse, porque los módulos y constantes aún no existían; no llegaron a fallar comprobación a comprobación.
2. **GREEN:** se implementó el código hasta superarlas.
3. **REFACTOR y refuerzo:** se introdujeron 13 fallos a propósito para evaluar las pruebas. Dos no se detectaron, por lo que se añadieron los casos que faltaban. Después se detectaron los 13. No hizo falta una reestructuración relevante del código.

| Pruebas | Qué cubren |
| --- | --- |
| `test_p10_access_token.py` | Claims ausentes o incorrectos, algoritmos no admitidos y vigencia |
| `test_p10_rbac.py` | Resolución, caché, comprobación de permisos y proxy |
| `test_p10_transport.py` | TLS, redirecciones, límites, errores y cookies |
| `test_p10_cli.py` | Flujo completo, errores y ausencia de secretos en pantalla |

## 6. Resultados

- 82 pruebas superadas: 31 anteriores y 51 nuevas (`python tests/auth/run_tests.py`).
- Consola probada en una terminal contra un servidor HTTPS local. Con un certificado no confiable no se enviaron las credenciales.
- Bandit no muestra avisos. Se marcaron con `nosec` varios falsos positivos: códigos de error, el tipo `Bearer` y la contraseña ficticia de la demo.
- No se ha probado con el backend real ni se ha repetido el análisis de SonarQube.

## 7. Limitaciones y trabajo pendiente

- El backend debe implementar la sección 8 del contrato. Hasta entonces, la consulta de permisos falla y no concede ninguno.
- Falta implementar `refresh` en `AuthService`. Cuando exista, los permisos se volverán a consultar al cambiar el token.
- Un cambio de roles puede tardar hasta 15 minutos en verse en el cliente, la duración del token.
- Estas comprobaciones adaptan el comportamiento del cliente. El backend debe autorizar cada operación.
