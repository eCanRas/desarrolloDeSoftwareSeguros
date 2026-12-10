# Justificación de Principios y Patrones aplicados

Análisis del código ya desarrollado (`SecureHttpClient`, `SessionManager` y el módulo de
`AuthService` / validación de contraseñas) e identificación de los principios SOLID, los
principios de seguridad y los patrones de diseño y seguridad presentes en él.

---

## 1. Principios SOLID

### 1.1. SRP — Principio de Responsabilidad Única
Cada componente tiene una única razón para cambiar:

- `SecureHttpClient` se ocupa **solo** del transporte HTTPS.
- `SessionManager` se ocupa **solo** del *access token* en memoria.
- `AuthService` se ocupa **solo** del registro y la autenticación.
- La validación está troceada en funciones de misión única: `_validate_password_rules`
  (reglas de complejidad), `_validate_forbidden_fragments` (que la contraseña no contenga
  el email ni el usuario) y `_extract_error_code` (parsear el código de error de la respuesta).

> **Justificación:** cada clase y función tiene una responsabilidad clara y una única razón
> para cambiar, lo que facilita el mantenimiento y las pruebas de forma aislada.

### 1.2. DIP — Principio de Inversión de Dependencias
Ni `AuthService` ni `SecureHttpClient` dependen de una librería HTTP concreta: reciben
`http_client: Any` por el constructor y lo usan únicamente a través de su método `.post()`
(abstracción por *duck typing*). Lo mismo ocurre con `session_manager`, que se inyecta en
`AuthService` (y, si no se proporciona, se crea uno por defecto).

```python
def __init__(self, http_client: Any, session_manager: SessionManager | None = None):
    self.http_client = http_client
    self.session_manager = session_manager if session_manager is not None else SessionManager()
```

> **Justificación:** dependemos de una abstracción (un cliente con `.post`), no de una
> implementación concreta, aplicando además inyección de dependencias en los constructores.

### 1.3. OCP — Principio Abierto/Cerrado
Gracias a la inyección anterior, el comportamiento se puede **extender** envolviendo el
cliente real con `SecureHttpClient` **sin modificar** `AuthService`: se añade transporte
seguro sin tocar el código existente.

> **Justificación:** el módulo queda abierto a extensión (nuevos clientes/transportes) y
> cerrado a modificación.
>
> *Nota de alcance:* este principio se apoya en la parte del cliente HTTP. La validación de
> contraseñas no es OCP puro (añadir una regla implica editar `_validate_password_rules`).

### 1.4. LSP e ISP (apoyo adicional)
- **LSP (Sustitución de Liskov):** `SecureHttpClient` es sustituible en cualquier punto que
  espere un cliente con `.post()`, respetando su contrato.
- **ISP (Segregación de interfaces):** de ese cliente solo se utiliza `.post()`, una
  interfaz mínima, sin obligar a implementar métodos innecesarios.

---

## 2. Principios de Seguridad

### 2.1. A prueba de fallos por defecto (*fail-safe defaults*)
El estado por defecto es siempre el seguro:

- `login()` **no abre sesión** si las credenciales son inválidas: devuelve
  `LoginResult(success=False)` y la postcondición `@ensure` garantiza
  `result.success or not self.session_manager.is_authenticated()`.
- `SessionManager` arranca con `_access_token = None` (sin sesión por defecto).
- `SecureHttpClient` **rechaza por defecto** cualquier URL que no sea HTTPS válida
  (`ContratoError(INSECURE_TRANSPORT)`).
- `_extract_error_code` devuelve un **código por defecto seguro** si no puede parsear la respuesta.

> **Justificación:** ante el error o la duda, el sistema queda en el estado más restrictivo
> (sin sesión, petición rechazada), nunca en uno permisivo.

### 2.2. Mediación completa (*complete mediation*)
Cada `post()` pasa por `_build_url`, que **revalida HTTPS y el endpoint en todas y cada una
de las llamadas** (no se cachea la decisión), y la postcondición `@ensure` de `_build_url`
vuelve a comprobar que la URL construida es HTTPS. Además, `process_auth_response` valida
todos los campos del contrato cada vez antes de guardar el token.

```python
@ensure(lambda result: _is_https_url(result),
        error=lambda: ContratoError(INSECURE_TRANSPORT, "La URL construida debe utilizar HTTPS."))
def _build_url(self, endpoint: str) -> str:
    self._validate_https_url(self.base_url)
    self._validate_endpoint(endpoint)
    return self.base_url.rstrip("/") + endpoint
```

> **Justificación:** cada acceso se verifica en el momento de producirse, sin confiar en
> comprobaciones anteriores.

### 2.3. Mínimo privilegio (*least privilege*)
`SessionManager` recibe `local_storage` y `session_storage` pero **deliberadamente no guarda
referencia a ellos**, para impedir estructuralmente cualquier escritura en almacenamiento
web; el token vive únicamente en memoria volátil.

```python
def __init__(self, local_storage=None, session_storage=None):
    _ = (local_storage, session_storage)   # no se retienen referencias
    self._access_token: str | None = None
```

> **Justificación:** el componente no retiene más capacidades de las estrictamente
> necesarias; al no conservar el almacenamiento, no puede persistir el token aunque quisiera.

### 2.4. Economía de mecanismos (*economy of mechanism*)
Diseño mínimo y simple: `SecureHttpClient` es un *wrapper* fino, `SessionManager` mantiene
un único atributo de estado y la validación se compone de funciones pequeñas y legibles.

> **Justificación:** a menor complejidad, menor superficie de ataque y menos errores.

### 2.5. Trazabilidad / registro (apoyo parcial)
No hay *logging* explícito, pero el uso de **códigos de error estructurados**
(`PASSWORD_POLICY_VIOLATION`, `INSECURE_TRANSPORT`, `INVALID_AUTH_RESPONSE`,
`SESSION_CONTRACT_VIOLATION`) aporta trazabilidad de las violaciones.

> **Justificación:** las violaciones del contrato quedan identificadas con un código
> concreto, lo que facilita su detección y seguimiento.
>
> *Nota de alcance:* es un apoyo a la trazabilidad, no un registro de eventos completo.

---

## 3. Patrones de Diseño y Seguridad

### 3.1. Secure Proxy for API (patrón principal)
`SecureHttpClient` es un **proxy de protección**: se interpone delante del cliente HTTP real,
valida y filtra la petición (exige HTTPS, valida el endpoint y construye la URL) y solo
entonces la redirige al servicio.

```python
def post(self, endpoint, json=None, headers=None, **kwargs):
    url = self._build_url(endpoint)       # validación/filtrado
    if json is not None:    kwargs["json"] = json
    if headers is not None: kwargs["headers"] = headers
    return self.http_client.post(url, **kwargs)   # redirección al servicio real
```

> **Justificación:** coincide con la definición del enunciado: un proxy que autentica/filtra
> las peticiones de forma apropiada al contexto antes de redirigirlas a un servicio concreto.

### 3.2. Diseño por Contrato (*Design by Contract*)
Mediante `icontract` se declaran **precondiciones** (`@require`, p. ej. que `email` y
`password` sean `str` en `login`) y **postcondiciones** (`@ensure`, p. ej. que la URL
construida sea HTTPS, o que no quede sesión abierta si el login falla).

> **Justificación:** se defienden activamente los invariantes del sistema, reforzando la
> robustez y la seguridad.

### 3.3. Strategy (vía inyección de dependencias)
Al inyectar `http_client` (y `session_manager`), se puede cambiar la forma de realizar la
petición de manera transparente para quien usa `AuthService`, que es la idea de Strategy:
distintos métodos de hacer algo de forma transparente a quien lo consume.

> **Justificación:** la inyección habilita la sustitución de estrategias de transporte/sesión
> sin que cambie el código cliente.

### 3.4. Otros elementos de apoyo
- **Value object:** `LoginResult` (dataclass) encapsula el resultado del login de forma clara.
- **Guard clauses:** validaciones tempranas en `_validate_endpoint`, `_validate_https_url` y
  `process_auth_response` que cortan el flujo ante entradas no válidas.

---

## 4. Avisos de coherencia (antes de la entrega)

1. **`clear_session()` tiene el cuerpo en `pass`** pero su *docstring* afirma que elimina el
   token de memoria. En realidad no borra nada. Si se apoya el argumento de *fail-safe* o
   *mínimo privilegio* en la gestión de sesión, conviene ser consciente de esto (lo coherente
   sería `self._access_token = None`).

2. **No forzar principios.** Con SRP, DIP, *fail-safe defaults*, mediación completa, mínimo
   privilegio, Secure Proxy y Design by Contract hay material sólido de sobra. Afirmaciones
   débiles (OCP en las reglas, "registro de compromiso" como tal, o Secure Strategy Factory)
   restan credibilidad.

3. **Secure Strategy Factory NO está implementado** en el código. No debe justificarse como
   presente; en todo caso, se menciona como posible ampliación.
