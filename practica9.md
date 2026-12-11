# Práctica 9 — Aplicación de principios y patrones de diseño seguro

## 1. Objetivo

A partir del componente cliente de autenticación desarrollado mediante S-TDD en la práctica 8, se mejora su diseño para separar responsabilidades, definir interfaces explícitas y centralizar el control de las peticiones de autenticación. Se mantienen los requisitos funcionales y de seguridad ya definidos en el contrato de BeSo.

## 2. Principios SOLID

### 2.1. SRP — Principio de responsabilidad única

**Situación inicial:** `service.py` concentraba la coordinación de las operaciones y las reglas de validación de contraseñas y credenciales. La unificación de `AuthService` realizada al finalizar la práctica 8 ya había consolidado sus operaciones y la postcondición del login.

**Aplicación:** Se extraen las validaciones al módulo `validators.py` y se conserva una única implementación de `AuthService` en `service.py`. Se parte de la versión unificada por el grupo, sin volver a crear `service_refactor.py`. Se mantienen las reglas de validación y las firmas públicas de registro, login y logout. `AuthService` coordina las operaciones, `SecureHttpClient` comprueba las condiciones de la URL, `SessionManager` mantiene el estado local de sesión y `AuthApiProxy` aplica las restricciones propias de las operaciones de autenticación.

**Justificación:** Los cambios en la política de contraseñas no requieren modificar la coordinación de las operaciones. Las validaciones pueden probarse de forma independiente y desaparece la duplicación de la lógica del servicio.

**Verificación:** Se conservan TS-01 y TS-06 y se añaden pruebas aisladas en `test_p9_validators.py`. Las pruebas de composición comprueban que la fábrica construye el servicio con el proxy y el cliente HTTPS.

### 2.2. DIP — Principio de inversión de dependencias

**Situación inicial:** Las dependencias se recibían mediante los constructores, pero la interfaz del cliente HTTP no estaba expresada de forma explícita.

**Aplicación:** Se definen los protocolos `ApiClient`, `HttpTransport` y `HttpResponse` en `interfaces.py`. `AuthService` y `AuthApiProxy` dependen de la abstracción `ApiClient`, mientras que `SecureHttpClient` depende de `HttpTransport`. Se distingue así entre las rutas relativas de la API y las URLs absolutas del transporte de red.

**Justificación:** La lógica de autenticación no necesita conocer la biblioteca HTTP utilizada. Los componentes pueden sustituirse por implementaciones compatibles o por objetos simulados sin cambiar el código del servicio. Los protocolos describen la interfaz esperada y facilitan el análisis estático; no garantizan por sí solos la seguridad del objeto inyectado.

**Verificación:** Las pruebas de la práctica 8 mantienen la inyección de dependencias mediante mocks. Las nuevas pruebas del proxy y de composición comprueban que las dependencias reciben las llamadas esperadas.

## 3. Principios de seguridad

### 3.1. Seguridad ante fallos por defecto — Fail-safe defaults

**Situación inicial:** `SecureHttpClient` rechazaba comunicaciones que no cumplieran las condiciones de HTTPS. Sin embargo, no existía un control común sobre las rutas de autenticación ni sobre la cabecera exigida en las operaciones basadas en cookies.

**Aplicación:** Se añade `AuthApiProxy`, que admite únicamente los cuatro endpoints definidos para registro, login, renovación y logout. Las rutas no contempladas en el contrato se rechazan antes de invocar el cliente delegado. En las operaciones de renovación y logout se exige la cabecera `X-Requested-With: PWA`. También se rechazan cabeceras duplicadas con distinta capitalización.

**Justificación:** Las peticiones que no cumplen las condiciones previstas no llegan al transporte. Los códigos `AUTH_ENDPOINT_NOT_ALLOWED` e `INVALID_CSRF_HEADER` permiten distinguir estos incumplimientos locales de los errores devueltos por el servidor.

**Verificación:** `test_p9_proxy.py` comprueba el rechazo de rutas no permitidas y de operaciones basadas en cookies sin la cabecera válida, verificando que el cliente delegado no recibe ninguna llamada.

### 3.2. Mediación de peticiones en el cliente

**Situación inicial:** El constructor de `AuthService` permitía inyectar directamente un cliente HTTP. La aplicación de las validaciones dependía de que el servicio estuviera correctamente configurado.

**Aplicación:** Se incorpora la función `create_auth_service` en `factory.py` como punto común de composición para el uso normal del componente. Esta función configura el proxy de autenticación y el cliente HTTPS antes de proporcionar el servicio.

Todas las peticiones emitidas a través de este servicio compuesto atraviesan los controles del proxy y de `SecureHttpClient`. La comprobación de la ruta y de las condiciones de comunicación se realiza en cada petición.

**Justificación:** Se reducen las posibilidades de omitir accidentalmente las validaciones al instanciar el servicio. Se conserva la inyección directa para las pruebas unitarias, por lo que la mediación se limita al flujo creado mediante la fábrica. No se afirma que exista mediación completa de todos los accesos del sistema.

**Verificación:** `test_p9_composicion.py` comprueba el bloqueo de HTTP desde `AuthService` y la delegación correcta de las operaciones permitidas usando un transporte simulado.

## 4. Patrón de diseño y seguridad

### Proxy de protección aplicado al cliente de la API

**Situación inicial:** El cliente HTTPS ya ejercía una función de intermediación, pero su interfaz de entrada utilizaba endpoints relativos y la del transporte subyacente utilizaba URLs absolutas. Tampoco existía una capa específica para filtrar las operaciones de autenticación.

**Aplicación:** Se introduce `AuthApiProxy` como proxy de protección. El proxy y el cliente al que delega respetan la misma abstracción `ApiClient`. El proxy comprueba las rutas permitidas y la cabecera exigida para las operaciones basadas en cookies. Solo si supera estas comprobaciones delega la petición en `SecureHttpClient`, que construye y comprueba la URL antes de invocar el transporte.

```mermaid
flowchart TD
    A[AuthService] --> P[AuthApiProxy]
    P --> V{Ruta y cabecera permitidas}
    V -- No --> E[ContratoError]
    V -- Sí --> S[SecureHttpClient]
    S --> T{URL HTTPS y endpoint válidos}
    T -- No --> E
    T -- Sí --> H[Transporte HTTP]
    H --> B[Backend de autenticación]
```

**Participantes del patrón:** `AuthService` actúa como cliente, `ApiClient` define la interfaz común, `AuthApiProxy` es el proxy y `SecureHttpClient` es el objeto delegado. La función `create_auth_service` compone estos participantes.

**Justificación:** Los controles de las operaciones de autenticación quedan separados de la construcción de URLs y de la lógica de negocio. El proxy es local al componente cliente y no autentica ni autoriza a los usuarios; esas responsabilidades siguen perteneciendo al backend. Por ello, se trata de una adaptación del proxy de protección al diseño de BeSo, no de un gateway de autenticación del servidor.

**Verificación:** Las pruebas aisladas del proxy comprueban tanto las operaciones permitidas como las rechazadas. Las pruebas de composición verifican el encadenamiento de las clases y la conservación del contenido de las peticiones.

## 5. Diseño por Contrato como técnica complementaria

Se conserva la implementación unificada de `AuthService` y el contrato de conservación del token previo incorporado por el grupo. La práctica 9 separa la validación del registro y del login y formaliza las interfaces sin perder las funcionalidades existentes. La precondición de `_build_login_payload` exige credenciales no vacías después de las validaciones explícitas. Se mantiene `snapshot` con el nombre `token_previo` para verificar que un login fallido no modifica el estado anterior. Se amplía la postcondición para comprobar también que un login satisfactorio deja una sesión local.

La postcondición de `logout` comprueba que no queda un token en memoria cuando la operación termina correctamente. También se conserva la postcondición de `SecureHttpClient` sobre la URL construida.

Los contratos complementan las validaciones explícitas, pero no sustituyen los controles de seguridad. Las excepciones de los nuevos contratos utilizan mensajes fijos y códigos definidos en `errores.py`, sin incorporar el contenido de las credenciales ni de los tokens.

## 6. Verificación y trazabilidad

| Mejora | Evidencia en el código | Pruebas |
| --- | --- | --- |
| SRP | `validators.py` y servicio único | TS-01, TS-06, `test_p9_validators.py` |
| DIP | `interfaces.py` e inyección de dependencias | Suite anterior y pruebas de composición |
| Seguridad ante fallos | `AuthApiProxy.post` y `SecureHttpClient.post` | TS-02, `test_p9_proxy.py` |
| Mediación local | `create_auth_service` | `test_p9_composicion.py` |
| Proxy de protección | `AuthApiProxy` y `ApiClient` | `test_p9_proxy.py`, `test_p9_composicion.py` |
| Contratos de sesión | `service.py` | TS-03, TS-04, `test_p9_composicion.py` |

### Resultados

La comprobación aislada de las nuevas validaciones y del proxy ha obtenido 9 pruebas superadas en un entorno de revisión. La ejecución de la suite completa con `icontract`, el análisis final con Bandit y SonarQube y las capturas correspondientes deben completarse en el repositorio del grupo antes de la entrega.

## 7. Limitaciones

La seguridad de las conexiones TLS reales, la validación de certificados, el tratamiento de redirecciones, la gestión de cookies, la protección CSRF efectiva y la renovación de sesiones deberán verificarse durante la integración de la PWA con el backend. Las comprobaciones del cliente no sustituyen la autenticación ni la autorización realizadas en el servidor.

La URL base debe proceder de una configuración de confianza. El cliente no valida criptográficamente el JWT ni comprueba su expiración efectiva. La presencia de un token en memoria representa únicamente el estado local de la sesión. La validación de la respuesta de autenticación es estructural y parcial, y el comportamiento ante errores de comunicación durante el logout conserva el de la práctica anterior.
