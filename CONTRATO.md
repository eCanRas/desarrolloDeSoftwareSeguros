# Especificación y Diseño por Contrato: API de Autenticación PWA ↔ Backend (STDD)

## 1. Propósito y Alcance

Este documento define el contrato formal bajo la metodología **STDD** (*Specification-Driven Test-Driven Development*) entre la **aplicación cliente PWA** y el **Backend de Autenticación** (implementado en Python).

La capa de persistencia es completamente transparente para este contrato: el documento especifica únicamente la frontera HTTP/JSON, la validación previa en interfaz, las precondiciones de entrada, las postcondiciones de respuesta, el formato estricto de los tokens y los criterios de aceptación verificables mediante pruebas automatizadas.

---

## 2. Principios e Invariantes de Seguridad (Reglas Inquebrantables)

1. **Transporte cifrado obligatorio:** Toda comunicación entre la PWA y el Backend ocurre exclusivamente sobre **HTTPS (TLS 1.2+)**.
2. **Credenciales en texto plano sobre TLS (sin pre-hashing en cliente):** La PWA envía la contraseña tal cual la introduce el usuario sobre HTTPS. El Backend es el único responsable de aplicar hashing seguro (**Argon2id**) y verificación en servidor.
3. **Defensa en profundidad en validación de contraseñas:** La PWA ejecuta validación estricta antes de enviar la petición para ofrecer feedback inmediato y evitar llamadas inválidas; el Backend aplica exactamente las mismas reglas de forma autoritativa (nunca se confía únicamente en la validación del cliente).
4. **Almacenamiento seguro de sesión en la PWA:**
   * **Refresh Token en Cookie `HttpOnly`:** El Backend entrega el `refresh_token` mediante cookie con atributos `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth`, inaccesible desde JavaScript (`localStorage`/`sessionStorage`).
   * **Access Token en memoria:** La PWA conserva el `access_token` únicamente en memoria volátil y lo envía en `Authorization: Bearer <access_token>`.
5. **Respuestas opacas en Login (Anti-enumeración):** Ante usuario inexistente, contraseña incorrecta o cuenta bloqueada/inactiva, el Backend responde siempre con `401 Unauthorized` (`AUTH_INVALID_CREDENTIALS`) en tiempo constante.
6. **Protección CSRF y CORS estricto:** `Access-Control-Allow-Origin` restringido al origen exacto de la PWA (`Allow-Credentials: true`) y validación de cabecera personalizada anti-CSRF (`X-Requested-With: PWA`) en endpoints basados en cookies.

---

## 3. Política Estricta de Contraseñas (Contrato PWA + Backend)

Tanto la **interfaz de la PWA** (antes de disparar la petición HTTP) como el **Backend** (al recibir `RegisterRequest` o cambio de contraseña) deben exigir el cumplimiento de **todas** las siguientes reglas:

| Regla | Especificación Exacta | Comportamiento en PWA (Pre-envío) | Comportamiento en Backend (Autoritativo) |
| :--- | :--- | :--- | :--- |
| **Longitud mínima** | $\ge 12$ caracteres Unicode (`len(password) >= 12`). | Bloquea el botón de envío y muestra requisito incumplido. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Longitud máxima** | $\le 128$ caracteres (`len(password) <= 128`). | Limita entrada / bloquea envío (previene DoS por CPU en Argon2id). | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Mayúsculas** | Al menos $1$ letra mayúscula (`[A-Z]`). | Indicador visual en tiempo real; impide envío. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Minúsculas** | Al menos $1$ letra minúscula (`[a-z]`). | Indicador visual en tiempo real; impide envío. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Dígitos** | Al menos $1$ dígito numérico (`[0-9]`). | Indicador visual en tiempo real; impide envío. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Carácter especial** | Al menos $1$ símbolo de `!@#$%^&*()_+-=[]{}|;:,.<>?/~`. | Indicador visual en tiempo real; impide envío. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Sin espacios ni control** | No contiene espacios en blanco (`\s`) ni caracteres de control ASCII. | Bloquea envío si detecta espacios o saltos de línea. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |
| **Sin datos del usuario** | No contiene la parte local del `email` ni el `username` (insensible a mayúsculas). | Valida contra los campos del formulario antes de enviar. | Rechaza con `422` (`PASSWORD_POLICY_VIOLATION`). |

> **Nota sobre Login:** En `POST /api/v1/auth/login`, la PWA verifica que `identifier` y `password` no estén vacíos antes de enviar, pero **no** aplica las reglas de complejidad de creación para no bloquear usuarios legítimos ante futuras evoluciones de política ni filtrar información; el Backend aplica únicamente los límites técnicos de longitud (`1..128`).

---

## 4. Formato Específico de los Tokens

### 4.1. Access Token (`access_token`)

El `access_token` emitido por el Backend y consumido por la PWA debe seguir estrictamente el formato **JWT Compact Serialization firmado con `EdDSA` (Ed25519)** (o `RS256` como alternativa explícita) con estructura `<header_b64url>.<payload_b64url>.<signature_b64url>`:

* **Header JWT obligatorio:**
  ```json
  {
    "alg": "EdDSA",
    "typ": "at+jwt",
    "kid": "<key_id_activo>"
  }
  ```
  * `typ` debe ser exactamente `"at+jwt"` (RFC 9068) para evitar confusión con otros tipos de tokens.
  * `alg` nunca puede ser `"none"` ni simétrico (`HS256`) en la frontera pública.

* **Payload / Claims obligatorios (todos requeridos y tipados estrictamente):**

| Claim | Tipo JSON | Formato / Restricción Exacta | Descripción |
| :--- | :--- | :--- | :--- |
| `iss` | `string` | URI exacta (ej. `"https://auth.example.com"`) | Emisor autorizado del token. |
| `aud` | `string` | Identificador exacto (ej. `"pwa-client"`) | Audiencia destino del token. |
| `sub` | `string` | UUID v4/v7 en minúsculas | Identificador único e inmutable del usuario. |
| `jti` | `string` | UUID v4/v7 en minúsculas | Identificador único del token para revocación/auditoría. |
| `iat` | `integer` | Timestamp Unix UTC (segundos) | Instante de emisión. |
| `nbf` | `integer` | Timestamp Unix UTC (`nbf == iat`) | Instante desde el cual es válido. |
| `exp` | `integer` | Timestamp Unix UTC (`exp == iat + 900`) | Expiración estricta ($15$ minutos). |
| `tv` | `integer` | Entero $\ge 1$ | Versión de credencial/sesión (*Token Version*). |
| `scope` | `string` | Lista separada por espacios (ej. `"pwa:access"`) | Permisos concedidos al cliente PWA. |

### 4.2. Refresh Token (`refresh_token`)

El `refresh_token` viajando en la cookie `HttpOnly` debe seguir un formato **opaco con prefijo tipado y entropía criptográfica**:

* **Formato exacto:** `rt_v1.<token_id_uuid>.<secret_base64url_43chars>`
  * Prefijo fijo: `rt_v1.` (identifica versión y propósito del token).
  * `<token_id_uuid>`: UUID v4 en minúsculas ($36$ caracteres).
  * `<secret_base64url_43chars>`: $256$ bits ($32$ bytes) generados con `secrets.token_urlsafe(32)` ($43$ caracteres Base64URL sin relleno `=`).
* **Expresión regular de validación estructural:**
  ```regex
  ^rt_v1\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$
  ```
* **Invariante:** El `refresh_token` **no es un JWT** y no contiene datos decodificables del usuario; es un identificador opaco de un solo uso (*Refresh Token Rotation*).

---

## 5. Modelos de Datos del Contrato API (Esquemas Python / Pydantic)

```python
import re
from datetime import datetime
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

SPECIAL_CHARS_REGEX = re.compile(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]")
UPPER_REGEX = re.compile(r"[A-Z]")
LOWER_REGEX = re.compile(r"[a-z]")
DIGIT_REGEX = re.compile(r"[0-9]")
WHITESPACE_OR_CTRL_REGEX = re.compile(r"[\s\x00-\x1f\x7f]")


class AccountStatus(str, Enum):
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    ACTIVE = "ACTIVE"
    LOCKED = "LOCKED"
    DISABLED = "DISABLED"


class RegisterRequest(BaseModel):
    email: EmailStr = Field(..., max_length=254)
    password: str = Field(..., min_length=12, max_length=128)
    username: str | None = Field(
        default=None,
        pattern=r"^[a-zA-Z0-9_.-]{3,32}$",
    )

    @field_validator("password")
    @classmethod
    def validate_strict_password(cls, value: str) -> str:
        if WHITESPACE_OR_CTRL_REGEX.search(value):
            raise ValueError("Password must not contain whitespace or control characters")
        if not UPPER_REGEX.search(value):
            raise ValueError("Password must contain at least one uppercase letter")
        if not LOWER_REGEX.search(value):
            raise ValueError("Password must contain at least one lowercase letter")
        if not DIGIT_REGEX.search(value):
            raise ValueError("Password must contain at least one digit")
        if not SPECIAL_CHARS_REGEX.search(value):
            raise ValueError("Password must contain at least one special character")
        return value

    @model_validator(mode="after")
    def validate_password_no_user_data(self) -> "RegisterRequest":
        pw_lower = self.password.lower()
        email_local = self.email.split("@", 1)[0].lower()
        if len(email_local) >= 3 and email_local in pw_lower:
            raise ValueError("Password must not contain the email local part")
        if self.username and self.username.lower() in pw_lower:
            raise ValueError("Password must not contain the username")
        return self


class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=1, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class UserProfileResponse(BaseModel):
    user_id: UUID
    email: EmailStr
    username: str | None = None
    status: AccountStatus
    created_at_utc: datetime


class AuthSuccessResponse(BaseModel):
    access_token: str = Field(..., pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
    token_type: Literal["Bearer"] = "Bearer"
    expires_in_seconds: Literal[900] = 900
    user: UserProfileResponse


class ApiErrorDetail(BaseModel):
    code: str
    message: str
    violations: list[str] | None = None


class ApiErrorResponse(BaseModel):
    error: ApiErrorDetail
```

---

## 6. Contratos de Endpoints (PWA ↔ Backend)

### 6.1. Registro de Usuario: `POST /api/v1/auth/register`

* **Precondición en PWA:** La interfaz valida que `email`, `username` (si se aporta) y `password` cumplan el 100 % de la sección 3 antes de habilitar/ejecutar el envío.
* **Cabeceras requeridas:** `Content-Type: application/json`, `Accept: application/json`.
* **Postcondiciones en Éxito (`201 Created`):**
  * Devuelve `UserProfileResponse` con `email` normalizado en minúsculas y `created_at_utc` en UTC.
* **Postcondiciones en Error:**
  * `422 Unprocessable Entity` (`PASSWORD_POLICY_VIOLATION` o `VALIDATION_ERROR`): Si la petición llega al Backend incumpliendo la política estricta de contraseñas o el esquema JSON.
  * `409 Conflict` (`USER_ALREADY_EXISTS`): Si el `email` o `username` ya existen.
  * `429 Too Many Requests` (`RATE_LIMIT_EXCEEDED`): Superado el límite de peticiones por IP.

### 6.2. Autenticación / Login: `POST /api/v1/auth/login`

* **Precondición en PWA:** Campos `identifier` y `password` no vacíos.
* **Cabeceras requeridas:** `Content-Type: application/json`, `Accept: application/json`.
* **Postcondiciones en Éxito (`200 OK`):**
  * Devuelve `AuthSuccessResponse` donde `access_token` cumple estrictamente el formato JWT `at+jwt` de la sección 4.1 (`expires_in_seconds == 900`).
  * Cabeceras obligatorias: `Cache-Control: no-store` y `Pragma: no-cache`.
  * Cabecera `Set-Cookie` con `refresh_token` cumpliendo el formato `rt_v1.<uuid>.<secret>` de la sección 4.2:
    ```http
    Set-Cookie: refresh_token=rt_v1.<uuid>.<secret>; HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth; Max-Age=604800
    ```
* **Postcondiciones en Error:**
  * `401 Unauthorized` (`AUTH_INVALID_CREDENTIALS`): Credenciales inválidas, usuario inexistente, cuenta bloqueada o no activa. Respuesta idéntica en estructura y tiempo de ejecución; sin cabecera `Set-Cookie`.
  * `422 Unprocessable Entity` (`VALIDATION_ERROR`): Payload malformado o fuera de límites (`1..128` chars).
  * `429 Too Many Requests` (`RATE_LIMIT_EXCEEDED`): Incluye `Retry-After`.

### 6.3. Renovación de Token: `POST /api/v1/auth/refresh`

* **Precondiciones:** Cookie `refresh_token` presente con formato válido `rt_v1.*` + cabecera `X-Requested-With: PWA`.
* **Postcondiciones en Éxito (`200 OK`):**
  * Devuelve nuevo `AuthSuccessResponse` (`at+jwt` fresco) y rota la cookie `refresh_token` con un nuevo valor `rt_v1.*`, invalidando el anterior.
  * Cabecera `Cache-Control: no-store`.
* **Postcondiciones en Error (`401 Unauthorized`):**
  * Si la cookie falta, no cumple el formato `rt_v1.*`, ha expirado o ya fue utilizada (detección de reuso), revoca toda la familia de tokens y limpia la cookie (`Max-Age=0`).

### 6.4. Cierre de Sesión: `POST /api/v1/auth/logout`

* **Precondiciones:** Cookie `refresh_token` presente + cabecera `X-Requested-With: PWA`.
* **Postcondiciones (`204 No Content`):**
  * Revoca el `refresh_token` y envía `Set-Cookie: refresh_token=; HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth; Max-Age=0`.

---

## 7. Criterios de Aceptación STDD (Suite de Pruebas de Contrato)

| ID | Capa | Caso de Prueba (STDD) | Entrada / Acción | Resultado Esperado |
| :--- | :--- | :--- | :--- | :--- |
| **STDD-UI-01** | PWA | Validación previa de contraseña débil | Usuario escribe contraseña de 11 chars o sin símbolo/mayúscula/dígito o con espacios. | La interfaz bloquea el envío y no realiza petición `POST /register`. |
| **STDD-UI-02** | PWA | Validación previa con datos del usuario | Contraseña contiene el `username` o la parte local del `email`. | La interfaz bloquea el envío e indica que no puede incluir datos personales. |
| **STDD-API-01** | Backend | Rechazo autoritativo de contraseña débil | Llamada directa `POST /register` saltándose la PWA con contraseña sin carácter especial o $< 12$ chars. | HTTP `422`, `error.code == "PASSWORD_POLICY_VIOLATION"`. |
| **STDD-API-02** | Backend | Registro válido | `POST /register` con email válido y contraseña conforme a política. | HTTP `201`, devuelve `UserProfileResponse` con email normalizado. |
| **STDD-API-03** | Backend | Registro duplicado | `POST /register` con email existente (distintas mayúsculas). | HTTP `409`, `error.code == "USER_ALREADY_EXISTS"`. |
| **STDD-API-04** | Backend | Formato estricto de `access_token` | `POST /login` con credenciales válidas. | HTTP `200`; `access_token` es JWT válido con header `typ == "at+jwt"`, `alg == "EdDSA"` y todos los claims (`iss`, `aud`, `sub`, `jti`, `iat`, `nbf`, `exp == iat + 900`, `tv`, `scope`). |
| **STDD-API-05** | Backend | Formato estricto de `refresh_token` | `POST /login` con credenciales válidas. | Cookie `refresh_token` cumple regex `^rt_v1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$` con flags `HttpOnly; Secure; SameSite=Strict`. |
| **STDD-API-06** | Backend | Login fallido opaco | `POST /login` con usuario inexistente o contraseña incorrecta. | HTTP `401`, `error.code == "AUTH_INVALID_CREDENTIALS"`, sin `Set-Cookie`. |
| **STDD-API-07** | Backend | Rotación y rechazo de formato inválido en Refresh | `POST /refresh` con `refresh_token` válido vs. alterado. | Válido: HTTP `200` + nuevo `at+jwt` + nueva cookie `rt_v1.*`. Alterado o reusado: HTTP `401` + limpieza de cookie (`Max-Age=0`). |
| **STDD-API-08** | Backend | Logout explícito | `POST /logout` con cookie activa y cabecera `X-Requested-With: PWA`. | HTTP `204` y cookie `refresh_token` expirada (`Max-Age=0`). |

---

## 8. Extensión RBAC: Roles y Permisos

Esta extensión es aditiva: no altera los endpoints de la sección 6. El Backend debe implementarla para que el cliente pueda resolver permisos.

### 8.1. Claim adicional del `access_token`

| Claim | Tipo JSON | Formato / Restricción Exacta | Descripción |
| :--- | :--- | :--- | :--- |
| `roles` | `array<string>` | Obligatorio; de 0 a 64 nombres sin duplicados que cumplan `^[a-z][a-z0-9_-]{0,63}$` | Roles del usuario en el momento de la emisión. |

Un token sin `roles` sigue siendo válido para el login, pero no permite resolver permisos.

### 8.2. Consulta de permisos: `POST /api/v1/auth/permissions`

* **Precondiciones:** cabecera única `Authorization: Bearer <access_token>`. Sin cuerpo. Se usa `POST` porque es la única operación de la interfaz `ApiClient`; la consulta no modifica estado.
* **Obligaciones del Backend:** verificar firma, `iss`, `aud`, vigencia, revocación y `tv` **antes** de responder. La autenticación se basa exclusivamente en el token Bearer; debe ignorarse la cookie.
* **Postcondiciones en Éxito (`200 OK`)**, con `Cache-Control: no-store`:
  ```json
  {
    "sub": "123e4567-e89b-42d3-a456-426614174000",
    "jti": "9b2f1c34-5d6e-4f70-8a91-b2c3d4e5f607",
    "roles": [
      {"name": "editor", "permissions": ["documents:read", "documents:write"]}
    ]
  }
  ```
  * `sub` y `jti` son los del token presentado.
  * Los nombres de `roles` coinciden exactamente con el claim `roles`, sin duplicados.
  * `permissions` contiene de 0 a 256 valores sin duplicados con formato `recurso:acción` (`^[a-z][a-z0-9_-]{0,63}:[a-z][a-z0-9_-]{0,63}$`). No existen comodines.
* **Postcondiciones en Error:** `401 Unauthorized` si el token no es válido, ha expirado o está revocado.
* **Cambio de roles:** el Backend incrementa `tv`, de modo que los tokens anteriores reciben `401` y el usuario debe obtener uno nuevo.

### 8.3. Invariantes del cliente

1. **Denegación por defecto:** sin sesión, con token no válido o con una respuesta que incumpla el contrato se lanza `ContratoError`; nunca se conceden permisos parciales.
2. **El token no concede permisos por sí solo:** el cliente no verifica la firma. Sus claims se usan para descartar tokens incorrectos y contrastar la respuesta del Backend.
3. **Permisos efectivos:** unión de los permisos de todos los roles, con comparación exacta.
4. **Vinculación al token:** los permisos se reutilizan solo mientras el token de la sesión sea el mismo y no haya expirado. Un cambio de roles puede tardar hasta 15 minutos en reflejarse en el cliente.
5. **Autoridad del Backend:** la comprobación en cliente adapta la interfaz; el Backend debe autorizar cada operación.

### 8.4. Códigos de error locales

| Código | Situación |
| :--- | :--- |
| `NOT_AUTHENTICATED` | No hay sesión o ha cambiado durante la consulta. |
| `INVALID_ACCESS_TOKEN` / `ACCESS_TOKEN_EXPIRED` | El token incumple 4.1 u 8.1 / ha expirado. |
| `ACCESS_TOKEN_REJECTED` | El Backend responde `401`. |
| `INVALID_AUTHORIZATION_RESPONSE` | Estado o cuerpo distinto del acordado en 8.2. |
| `ACCESS_DENIED` | El usuario no tiene el permiso exigido. |
| `AUTHORIZATION_HEADER_REQUIRED` | El proxy bloquea la consulta por falta de una cabecera Bearer válida. |
| `TRANSPORT_FAILURE` | Fallo de red, TLS o tamaño de respuesta. |

### 8.5. Criterios de aceptación

| ID | Caso | Pruebas |
| :--- | :--- | :--- |
| **STDD-RBAC-01** | Estructura, claims y vigencia del token | `test_p10_access_token.py` |
| **STDD-RBAC-02** | Resolución, contraste con el token y respuestas no válidas | `TestP10Resolucion` |
| **STDD-RBAC-03** | Expiración, logout y cambio de usuario | `TestP10Cache` |
| **STDD-RBAC-04** | Comprobación exacta y denegación por defecto | `TestP10Comprobacion` |
| **STDD-RBAC-05** | Cabecera Bearer única antes de delegar | `TestP10Proxy` |
| **STDD-RBAC-06** | TLS, redirecciones, límites y cookies | `test_p10_transport.py` |
| **STDD-RBAC-07** | Aplicación de consola | `test_p10_cli.py` |
