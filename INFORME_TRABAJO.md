# Informe de Trabajo — Metodología S-TDD

Registro de las contribuciones del grupo en el desarrollo del componente cliente de autenticación siguiendo el flujo **S-TDD (*Security Test-Driven Development*)**:

$$\text{Definición de contrato y tests} \longrightarrow \text{Test (RED)} \longrightarrow \text{Implementación (GREEN)} \longrightarrow \text{Refactorización (REFACTOR)}$$

---

## 1. Trabajo conjunto inicial

- **Contrato API y Diseño por Contrato** ([CONTRATO.md](CONTRATO.md)): Definido entre todos los miembros del grupo (publicación inicial en el repositorio por Eduardo Cantero).
- **Definición de tests funcionales y de seguridad** ([DEFINICIÓN_TEST_A_REALIZAR.md](DEFINICIÓN_TEST_A_REALIZAR.md)): Especificado de forma conjunta entre todos los miembros del grupo (creación inicial por PabloE, revisión y ajuste de requisitos por David Fernández Moreno, e incorporación de `TS-06` por PabloE).

---

## 2. Trazabilidad S-TDD por prueba

| Prueba | Objetivo | Test (`RED`) | Implementación (`GREEN`) | Refactorización / Mejora (`REFACTOR`) |
|---|---|---|---|---|
| **TF-01** | Construcción correcta del JSON de login (`RF-03`) | JMFrz | JMFrz | JMFrz (`test_tf01_construccion_json.py`, `src/auth/service.py`) |
| **TF-02** | Procesamiento de autenticación exitosa (`RF-04`) | JMFrz | JMFrz | — |
| **TS-01** | Rechazo de contraseñas cortas `< 12` chars (`RS-01`) | Antonio Trujillo Reino | Eduardo Cantero | - |
| **TS-02** | Rechazo de comunicaciones HTTP (`RS-03`) | PabloE | Antonio Trujillo Reino | Eduardo Cantero (validación de URL/endpoint y casos borde) y PabloE (`@ensure` con `icontract`) |
| **TS-03** | Rechazo de autenticación fallida `401` (`RS-07`) | David Fernández Moreno | PabloE | Antonio Trujillo Reino |
| **TS-04** | Eliminación del *access token* al cerrar sesión (`RS-08`) | dabuten | *(Pendiente de implementar `AuthService.logout()`)* | — |
| **TS-05** | Almacenamiento seguro del token en memoria (`RS-04`) | Eduardo Cantero | Eduardo Cantero | fervm139 (postcondición del contrato en `process_auth_response`) |
| **TS-06** | Rechazo de credenciales vacías (`RS-02`) | fervm139 | *(Pendiente de implementar validación en `AuthService.login()`)* | — |

---

## 3. Registro detallado por miembro del grupo

### Eduardo Cantero
- Subida de la especificación inicial del contrato API ([contrato.md](contrato.md)).
- **TS-05 (`RED` + `GREEN`):** Creación del test [test_ts05_almacenamiento_token.py](tests/autenticacion/test_ts05_almacenamiento_token.py), implementación inicial de `SessionManager` en [session.py](src/auth/session.py) y códigos de error en [errores.py](src/auth/errores.py).
- **TS-01 (`GREEN`):** Implementación de `validate_register_password()` y `AuthService.register()` en [service.py](src/auth/service.py) para cumplir la política estricta de contraseñas antes de realizar la petición HTTP.
- **TS-02 (`REFACTOR`):** Mejora de [SecureHttpClient.py](src/auth/SecureHttpClient.py) (validación de `endpoint` relativo, host no vacío y soporte de `headers`) y ampliación de aserciones y casos inválidos en [test_ts02_rechazo_comunicaciones_http.py](tests/autenticacion/test_ts02_rechazo_comunicaciones_http.py).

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

### JMFrz
- **TF-01 (`RED` + `GREEN`):** Creación del test [test_tf01_construccion_json.py](tests/autenticacion/test_tf01_construccion_json.py) y ajuste de `AuthService.login()` para construir el payload `{"identifier", "password"}` hacia `/api/v1/auth/login`.
- **TF-02 (`RED` + `GREEN`):** Creación del test [test_tf02_login_exitoso.py](tests/autenticacion/test_tf02_login_exitoso.py) e implementación del procesamiento de respuestas `200 OK` en [service.py](src/auth/service.py) y [session.py](src/auth/session.py).

### dabuten
- **TS-04 (`RED`):** Desarrollo del test [test_ts04_logout_elimina_token.py](tests/autenticacion/test_ts04_logout_elimina_token.py) verificando la petición `POST /api/v1/auth/logout` con cabecera anti-CSRF `X-Requested-With: PWA` y la limpieza del token en memoria.

### fervm139
- **TS-06 (`RED`):** Creación del test de rechazo de credenciales vacías ([test_ts6_rechazo_credenciales_vacios.py](tests/autenticacion/test_ts6_rechazo_credenciales_vacios.py)).
- **TS-05 (`REFACTOR`):** Incorporación de la postcondición explícita del contrato en `SessionManager.process_auth_response()` dentro de [session.py](src/auth/session.py).

---

## 4. Análisis estático y refactorización

Una vez superadas las pruebas, se analizó el código de `src/auth` con **SonarQube for IDE** (en PyCharm) y **Bandit**.

### 4.1. SonarQube for IDE

El primer análisis detectó 4 avisos, correspondientes a 2 reglas repetidas en `service.py` y `service_refactor.py`. No se mostró ningún *Security Hotspot* ni *Taint Vulnerability*.

![SonarQube antes de la refactorización](capturas/sonarqube_antes.png)

| Regla | Aviso | Antes | Después |
|---|---|---|---|
| `python:S6353` | Usar `\d` en lugar de `[0-9]` | `r"[0-9]"` | `r"\d", re.ASCII` |
| `python:S5869` | Caracteres duplicados en la clase | `r"[\s\x00-\x1f\x7f]"` | `r"[\s\x00-\x08\x0e-\x1b\x7f]"` |

**Decisión de seguridad:** en Python, `\d` también acepta dígitos Unicode de otros alfabetos, lo que habría relajado la política de contraseñas. Por eso se añadió `re.ASCII`, que limita la expresión a `0-9`. Se comprobó sobre todos los caracteres Unicode que ambas expresiones aceptan exactamente los mismos caracteres que las originales.

Tras aplicar los cambios, el segundo análisis ya no mostró estos avisos:

![SonarQube después de la refactorización](capturas/sonarqube_despues.png)

### 4.2. Bandit

Se ejecutó `python3 -m bandit -r src/auth` sobre 399 líneas de código, con un único aviso:

| Regla | Ubicación | Severidad | Confianza | Valoración |
|---|---|---|---|---|
| `B105` (*hardcoded password*, CWE-259) | `src/auth/errores.py:1` | Baja | Media | Falso positivo |

El aviso se debe a que el nombre de la constante `PASSWORD_POLICY_VIOLATION` contiene `PASSWORD`, pero su valor es un código de error, no una credencial. Se suprimió solo esa regla en esa línea con `# nosec B105`, para que Bandit siga detectando otros casos.

---

## 5. Conclusiones sobre la experiencia con S-TDD

- **Seguridad desde el diseño:** Escribir los tests de seguridad (`TS-01` a `TS-06`) antes de la implementación obligó a definir precondiciones y postcondiciones claras (validación previa al transporte, rechazo de HTTP, ausencia de persistencia en `localStorage`/`sessionStorage`).
- **Trabajo por pares / rotación de roles:** Separar la autoría del test (`RED`), la implementación mínima (`GREEN`) y la refactorización (`REFACTOR`) permitió detectar incoherencias de contrato de forma temprana (por ejemplo, nombres de campos en el JSON de login o validación de endpoints en `SecureHttpClient`).
- **Puntos abiertos detectados:** Quedan pendientes de completar `AuthService.logout()` (para `TS-04`), la validación de credenciales vacías en `AuthService.login()` (para `TS-06`), y la unificación definitiva de `service.py` y `service_refactor.py` junto con la instalación de `icontract` en el entorno virtual.
