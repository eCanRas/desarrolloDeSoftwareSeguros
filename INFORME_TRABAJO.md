# Informe de Trabajo — Metodología S-TDD

Registro de las contribuciones del grupo en el desarrollo del componente cliente de autenticación siguiendo el flujo **S-TDD (*Security Test-Driven Development*)**:

$$\text{Definición de contrato y tests} \longrightarrow \text{Test (RED)} \longrightarrow \text{Implementación (GREEN)} \longrightarrow \text{Refactorización (REFACTOR)}$$

---

## 1. Trabajo conjunto inicial

- **Contrato API y Diseño por Contrato** ([CONTRATO.md](CONTRATO.md)): Definido entre todos los miembros del grupo (publicación inicial en el repositorio por Eduardo Cantero).
- **Definición de tests funcionales y de seguridad** ([DEFINICIÓN_TEST_A_REALIZAR.md](DEFINICIÓN_TEST_A_REALIZAR.md)): Especificado de forma conjunta entre todos los miembros del grupo (creación inicial por PabloE, revisión y ajuste de requisitos por David Fernández Moreno, e incorporación de `TS-06` por PabloE).

---

## 2. Trazabilidad S-TDD por prueba

| Prueba | Objetivo | Test (`RED`) | Implementación (`GREEN`) | Refactorización / Mejora (`REFACTOR`)                                                         |
|---|---|---|---|-----------------------------------------------------------------------------------------------|
| **TF-01** | Construcción correcta del JSON de login (`RF-03`) | JMFrz | — | — |
| **TF-02** | Procesamiento de autenticación exitosa (`RF-04`) | — | JMFrz | — |
| **TS-01** | Rechazo de contraseñas cortas `< 12` chars (`RS-01`) | Antonio Trujillo Reino | Eduardo Cantero | JMFrz |
| **TS-02** | Rechazo de comunicaciones HTTP (`RS-03`) | PabloE | Antonio Trujillo Reino | Eduardo Cantero (validación de URL/endpoint y casos borde) y PabloE (`@ensure` con `icontract`) |
| **TS-03** | Rechazo de autenticación fallida `401` (`RS-07`) | David Fernández Moreno | PabloE | Antonio Trujillo Reino |
| **TS-04** | Eliminación del *access token* al cerrar sesión (`RS-08`) | dabuten | *(Pendiente de implementar `AuthService.logout()`)* | — |
| **TS-05** | Almacenamiento seguro del token en memoria (`RS-04`) | Eduardo Cantero | Eduardo Cantero | fervm139 (postcondición del contrato en `process_auth_response`) |
| **TS-06** | Rechazo de credenciales vacías (`RS-02`) | fervm139 | *(Pendiente de implementar validación en `AuthService.login()`)* | — |

---

## 3. Registro detallado por miembro del grupo

### Eduardo Cantero
- Subida de la especificación inicial del contrato API ([CONTRATO.md](CONTRATO.md)).
- **TS-05 (`RED` + `GREEN`):** Creación del test [test_ts05_almacenamiento_token.py](tests/auth/test_ts05_almacenamiento_token.py), implementación inicial de `SessionManager` en [session.py](src/auth/session.py) y códigos de error en [errores.py](src/auth/errores.py).
- **TS-01 (`GREEN`):** Implementación de la validación de contraseñas y `AuthService.register()` en [service.py](src/auth/service.py) para cumplir la política estricta de contraseñas antes de realizar la petición HTTP.
- **TS-02 (`REFACTOR`):** Mejora de [SecureHttpClient.py](src/auth/SecureHttpClient.py) (validación de `endpoint` relativo, host no vacío y soporte de `headers`) y ampliación de aserciones y casos inválidos en [test_ts02_rechazo_comunicaciones_http.py](tests/auth/test_ts02_rechazo_comunicaciones_http.py).
- **Organización y documentación:** Reorganización del proyecto a la estructura `src/auth/` y `tests/auth/` junto con [pyproject.toml](pyproject.toml), limpieza de `.gitignore` y creación inicial de [README.md](README.md) e [INFORME_TRABAJO.md](INFORME_TRABAJO.md).
- **Práctica 9 (`REFACTOR`):** Adaptación de [service.py](src/auth/service.py) aplicando **DIP** (`ApiClient`, `HttpResponse`), **SRP** (delegación en `endpoints.py` y `validators.py`), **Diseño por Contrato** con `icontract` (`@require`, `@snapshot`, `@ensure`) e implementación de `logout()` con cabecera anti-CSRF.

### Antonio Trujillo Reino
- **TS-01 (`RED`):** Creación del test inicial de rechazo de contraseñas cortas (renombrado a [test_ts01_rechazo_contrasenas_cortas.py](tests/autenticacion/test_ts01_rechazo_contrasenas_cortas.py)) junto con la estructura inicial de [service.py](src/auth/service.py) y [errores.py](src/auth/errores.py).
- **TS-02 (`GREEN`):** Implementación de la validación HTTPS en [SecureHttpClient.py](src/auth/SecureHttpClient.py).
- **TS-03 (`REFACTOR`):** Refactorización modular de `AuthService` y validaciones mediante `icontract`.

### PabloE
- **Definición de tests y automatización:** Creación inicial de la lista de tests S-TDD, incorporación de **TS-06** en [DEFINICIÓN_TEST_A_REALIZAR.md](DEFINICIÓN_TEST_A_REALIZAR.md) y creación del ejecutor automático [run_tests.py](tests/autenticacion/run_tests.py).
- **TS-02 (`RED` + `REFACTOR`):** Creación de [test_ts02_rechazo_comunicaciones_http.py](tests/autenticacion/test_ts02_rechazo_comunicaciones_http.py), estructura base de `SecureHttpClient` y posterior refactorización con postcondición `@ensure` de `icontract` en [SecureHttpClient.py](src/auth/SecureHttpClient.py).
- **TS-03 (`GREEN`):** Implementación del manejo de respuesta `401 Unauthorized` (`AUTH_INVALID_CREDENTIALS`) en [service.py](src/auth/service.py), [errores.py](src/auth/errores.py) y [session.py](src/auth/session.py).

### David Fernández Moreno
- Preparación de la estructura inicial de archivos de pruebas y mocks ([backend_mock.py](tests/autenticacion/mocks/backend_mock.py)) y revisión de la definición de tests S-TDD.
- **TS-03 (`RED`):** Desarrollo del test [test_ts03_rechazo_autenticacion_fallida.py](tests/autenticacion/test_ts03_rechazo_autenticacion_fallida.py) verificando que un `401` no crea sesión ni escribe en el almacenamiento del navegador.
- **TS-04 y TS-06 (revisión):** Comprobación de que la implementación supera ambos tests, sin necesidad de cambios.
- **Análisis estático (`REFACTOR`):** Análisis de `src/auth` con SonarQube for IDE y Bandit, corrección de los avisos `S6353` y `S5869` en [service.py](src/auth/service.py) y `service_refactor.py` (archivo antiguo), y revisión del falso positivo `B105` en [errores.py](src/auth/errores.py) (véase el apartado 5).
- **Unificación de `AuthService` (`REFACTOR`):** Integración de `service_refactor.py` en [service.py](src/auth/service.py), con una postcondición `@ensure` en `login()` que garantiza que un login fallido no establece una sesión nueva.

### JMFrz
- **TF-01 (`RED`):** Creación del test [test_tf01_construccion_json.py](tests/auth/test_tf01_construccion_json.py), que verifica los campos y valores del JSON enviado al endpoint de login.
- **TF-02 (`GREEN`):** Implementación del procesamiento de respuestas `200 OK` en [service.py](src/auth/service.py) y [session.py](src/auth/session.py), comprobado mediante [test_tf02_login_exitoso.py](tests/auth/test_tf02_login_exitoso.py).
- **TS-01 (`REFACTOR`):** Refactorización de [test_ts01_rechazo_contrasenas_cortas.py](tests/auth/test_ts01_rechazo_contrasenas_cortas.py), manteniendo las comprobaciones del rechazo de contraseñas cortas y del caso válido de 12 caracteres.

### Ignacio Prieto Orozco
- **TS-04 (`RED` + `GREEN`):** Desarrollo del test [test_ts04_logout_elimina_token.py](tests/autenticacion/test_ts04_logout_elimina_token.py) verificando la petición `POST /api/v1/auth/logout` con cabecera anti-CSRF `X-Requested-With: PWA` y la limpieza del token en memoria.
- **TS-06 (`REFACTOR`):** Reinicio del mock del cliente HTTP (reset_mock()) en cada iteración de subTest para garantizar el aislamiento entre casos de prueba.

### fervm139
- **TS-06 (`RED`):** Creación del test de rechazo de credenciales vacías ([test_ts6_rechazo_credenciales_vacios.py](tests/autenticacion/test_ts6_rechazo_credenciales_vacios.py)).
- **TS-06 (`GREEN`):** Implementación de `validate_login_credentials()` en [service.py](src/auth/service.py) y llamada desde `AuthService.login()` antes de enviar la petición, rechazando `identifier` o `password` vacíos con `ContratoError(EMPTY_CREDENTIALS)` sin llamar al cliente HTTP. Incorporación del código de error `EMPTY_CREDENTIALS` en [errores.py](src/auth/errores.py). Ajuste del mock de `setUp` en el test para devolver una respuesta `200` válida (como en TF-01). Corrección de `AuthService.__init__` (estaba escrito como `_init_`, lo que impedía instanciar el servicio).
- **TS-05 (`REFACTOR`):** Incorporación de la postcondición explícita del contrato en `SessionManager.process_auth_response()` dentro de [session.py](src/auth/session.py).

---
## 4. Decisiones de diseño

Durante el desarrollo del componente de autenticación de BeSo se han tomado distintas decisiones para mejorar la seguridad, la mantenibilidad y la facilidad de realizar pruebas. A continuación, se documentan siguiendo un formato ADR simplificado, en el que se describe el contexto, la decisión adoptada, su justificación y sus consecuencias.

### ADR-01 — Separación de responsabilidades

**Contexto:** El componente de autenticación debe gestionar el registro, el inicio y cierre de sesión, las comunicaciones con el backend y el estado de autenticación del usuario.

**Decisión:** Distribuir estas responsabilidades entre tres clases:

- `AuthService`: gestiona las operaciones de autenticación.
- `SecureHttpClient`: valida las condiciones de comunicación y delega el envío de las peticiones.
- `SessionManager`: gestiona el estado de sesión y el token de acceso.

**Justificación:** Aplicar el principio de responsabilidad única de SOLID, evitando concentrar toda la lógica del componente en una sola clase.

**Consecuencias:** Se facilita el mantenimiento, la reutilización del código y la realización de pruebas independientes sobre cada clase.

### ADR-02 — Inyección de dependencias

**Contexto:** El componente debe poder probarse sin depender de la disponibilidad del backend ni de una implementación concreta del transporte HTTP.

**Decisión:** Proporcionar el cliente HTTP mediante el constructor de `AuthService` y `SecureHttpClient`. También se permite proporcionar un gestor de sesión a `AuthService`.

**Justificación:** Reducir el acoplamiento entre las clases y facilitar la sustitución de sus dependencias por objetos simulados durante las pruebas unitarias.

**Consecuencias:** Las pruebas pueden ejecutarse sin establecer comunicaciones reales. Además, es posible sustituir la implementación del transporte sin modificar la lógica de autenticación, siempre que se respete la interfaz esperada.

### ADR-03 — Validación previa de las credenciales

**Requisitos asociados:** RS-01 y RS-02.

**Pruebas asociadas:** TS-01 y TS-06.

**Contexto:** El usuario puede introducir credenciales que incumplan las condiciones establecidas en el contrato de la API.

**Decisión:** Validar las credenciales antes de enviar la petición al backend. Durante el registro se comprueba la política de contraseñas definida en el contrato. Durante el inicio de sesión se comprueba que los campos obligatorios no estén vacíos, sin exigir de nuevo la política de creación de contraseñas.

**Justificación:** Rechazar entradas inválidas de forma temprana y aplicar defensa en profundidad. La distinción entre registro e inicio de sesión evita bloquear a usuarios legítimos cuyas contraseñas se hayan creado bajo una política anterior.

**Consecuencias:** Se reducen las peticiones innecesarias y se facilita la gestión de errores. Las validaciones del cliente complementan las del backend, pero no las sustituyen.

### ADR-04 — Centralización de las comunicaciones seguras

**Requisito asociado:** RS-03.

**Prueba asociada:** TS-02.

**Contexto:** Las operaciones de autenticación transmiten información sensible que no debe enviarse mediante comunicaciones sin cifrar.

**Decisión:** Centralizar las comprobaciones de las peticiones en `SecureHttpClient`. Se exige que la URL utilice HTTPS, contenga una autoridad no vacía y que el endpoint sea una ruta relativa. Si alguna de estas condiciones no se cumple, se genera una excepción `ContratoError` con el código `INSECURE_TRANSPORT` y no se envía la petición.

Durante la refactorización se ha separado la construcción de la URL en el método `_build_url` y se ha incorporado una postcondición mediante `@ensure` de la biblioteca `icontract`. Esta comprueba que la URL resultante utiliza HTTPS y contiene una autoridad no vacía, como complemento a las validaciones explícitas.

**Justificación:** Aplicar el principio de seguridad ante fallos, rechazando por defecto las peticiones que no cumplan las condiciones de comunicación establecidas. Centralizar este control evita duplicar las validaciones en cada operación de autenticación.

**Consecuencias:** Se facilita la reutilización de los controles de seguridad y su mantenimiento. La validación del esquema HTTPS no garantiza por sí sola la seguridad de TLS, que deberá comprobarse con el transporte definitivo.

### ADR-05 — Establecimiento de sesión condicionado a una autenticación válida

**Requisitos asociados:** RF-04 y RS-07.

**Pruebas asociadas:** TF-02 y TS-03.

**Contexto:** El componente cliente recibe diferentes respuestas del backend durante el proceso de autenticación. No todas ellas deben dar lugar al establecimiento de una sesión.

**Decisión:** Delegar en `SessionManager` la creación de una nueva sesión únicamente cuando se recibe una respuesta HTTP 200 y los datos cumplen la estructura esperada. Ante una respuesta HTTP 401 se devuelve un resultado de autenticación fallida con el código `AUTH_INVALID_CREDENTIALS`. Las respuestas fallidas o inesperadas no establecen una nueva sesión.

**Justificación:** Evitar que el cliente considere autenticado a un usuario sin haber recibido una respuesta satisfactoria y válida del backend, aplicando el principio de seguridad ante fallos.

**Consecuencias:** Se reduce el riesgo de establecer estados de autenticación incorrectos y se facilita la gestión diferenciada de respuestas válidas, credenciales incorrectas y errores inesperados.

### ADR-06 — Almacenamiento del access token en memoria volátil

**Requisito asociado:** RS-04.

**Prueba asociada:** TS-05.

**Contexto:** El almacenamiento de tokens de acceso en mecanismos de almacenamiento del navegador puede aumentar su exposición y prolongar su disponibilidad más allá del tiempo necesario.

**Decisión:** Conservar el access token exclusivamente en memoria mediante `SessionManager`, sin utilizar `localStorage` ni `sessionStorage`. Para el refresh token, el contrato establece el uso de una cookie con los atributos `HttpOnly`, `Secure` y `SameSite=Strict`, gestionada por el backend y el navegador.

**Justificación:** Reducir la exposición del token de acceso y evitar su almacenamiento persistente. El uso de una cookie `HttpOnly` para el refresh token impide su lectura directa desde JavaScript.

**Consecuencias:** El estado de autenticación local se pierde al reiniciar el componente. La recuperación de la sesión dependerá del mecanismo de renovación establecido en el contrato. Esta medida no elimina por sí sola los riesgos asociados a ataques XSS.

### ADR-07 — Eliminación del estado de sesión durante el logout

**Requisito asociado:** RS-08.

**Prueba asociada:** TS-04.

**Contexto:** Tras cerrar sesión, el cliente no debe continuar utilizando el token de acceso almacenado.

**Decisión:** Enviar la petición de cierre de sesión al backend incluyendo la cabecera anti-CSRF `X-Requested-With: PWA`. Tras recibir una respuesta HTTP 204, eliminar el token de acceso mediante `SessionManager`.

**Justificación:** Mantener la coherencia entre el cierre de sesión confirmado por el backend y el estado de autenticación del cliente.

**Consecuencias:** Tras un cierre de sesión exitoso, el componente deja de considerar al usuario autenticado. La revocación del refresh token corresponde al backend. Queda pendiente revisar el comportamiento ante errores de comunicación durante el cierre de sesión.

### ADR-08 — Centralización de la gestión de incumplimientos del contrato

**Contexto:** Las diferentes clases del componente pueden detectar incumplimientos de los requisitos de seguridad que deben gestionarse de manera consistente.

**Decisión:** Definir una excepción propia, `ContratoError`, y centralizar los códigos de error en el módulo `errores.py`. Cada excepción dispone de un código identificativo independiente de su mensaje descriptivo.

**Justificación:** Evitar el uso indiscriminado de excepciones genéricas, facilitar la identificación de los incumplimientos de seguridad y proporcionar un mecanismo uniforme de gestión de errores.

**Consecuencias:** Se mejora la mantenibilidad del componente y se facilita la implementación de pruebas de seguridad que comprueban los códigos de error sin depender del contenido exacto de los mensajes descriptivos.

### Limitaciones

La seguridad de las conexiones TLS reales, la validación de certificados, el tratamiento de redirecciones, la gestión de cookies, la protección CSRF efectiva y la renovación de sesiones deberán verificarse durante la integración de la PWA con el backend. Las comprobaciones del cliente no sustituyen la autenticación ni la autorización realizadas en el servidor.

## 5. Análisis estático y refactorización

Una vez superadas las pruebas, se analizó el código de `src/auth` con **SonarQube for IDE** (en PyCharm) y **Bandit**.

### 5.1. SonarQube for IDE

El primer análisis detectó 4 avisos, correspondientes a 2 reglas repetidas en `service.py` y `service_refactor.py`. No se mostró ningún *Security Hotspot* ni *Taint Vulnerability*.

![SonarQube antes de la refactorización](capturas/sonarqube_antes.png)

| Regla | Aviso | Antes | Después |
|---|---|---|---|
| `python:S6353` | Usar `\d` en lugar de `[0-9]` | `r"[0-9]"` | `r"\d", re.ASCII` |
| `python:S5869` | Caracteres duplicados en la clase | `r"[\s\x00-\x1f\x7f]"` | `r"[\s\x00-\x08\x0e-\x1b\x7f]"` |

**Decisión de seguridad:** en Python, `\d` también acepta dígitos Unicode de otros alfabetos, lo que habría relajado la política de contraseñas. Por eso se añadió `re.ASCII`, que limita la expresión a `0-9`. Se comprobó sobre todos los caracteres Unicode que ambas expresiones aceptan exactamente los mismos caracteres que las originales.

Tras aplicar los cambios, el segundo análisis ya no mostró estos avisos:

![SonarQube después de la refactorización](capturas/sonarqube_despues.png)

### 5.2. Bandit

Se ejecutó `python3 -m bandit -r src/auth` sobre 399 líneas de código, con un único aviso:

| Regla | Ubicación | Severidad | Confianza | Valoración |
|---|---|---|---|---|
| `B105` (*hardcoded password*, CWE-259) | `src/auth/errores.py:1` | Baja | Media | Falso positivo |

El aviso se debe a que el nombre de la constante `PASSWORD_POLICY_VIOLATION` contiene `PASSWORD`, pero su valor es un código de error, no una credencial. Se suprimió solo esa regla en esa línea con `# nosec B105`, para que Bandit siga detectando otros casos.

---

## 6. Conclusiones sobre la experiencia con S-TDD

- **Seguridad desde el diseño:** Escribir los tests de seguridad (`TS-01` a `TS-06`) antes de la implementación obligó a definir precondiciones y postcondiciones claras (validación previa al transporte, rechazo de HTTP, ausencia de persistencia en `localStorage`/`sessionStorage`).
- **Trabajo por pares / rotación de roles:** Separar la autoría del test (`RED`), la implementación mínima (`GREEN`) y la refactorización (`REFACTOR`) permitió detectar incoherencias de contrato de forma temprana (por ejemplo, nombres de campos en el JSON de login o validación de endpoints en `SecureHttpClient`).
- **Puntos abiertos detectados:** Quedan pendientes de completar `AuthService.logout()` (para `TS-04`) y la unificación definitiva de `service.py` y `service_refactor.py` junto con la instalación de `icontract` en el entorno virtual.
