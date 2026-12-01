# Tests S-TDD — Componente cliente de autenticación de BeSo

## TF-01 — Construcción correcta del JSON

**Requisito:** RF-03  
**Tipo:** Funcional  
**Clases propuestas:** `ApiClient` / `AuthService`

**Objetivo:** comprobar que la petición de login respeta el modelo de datos del contrato API.

**Datos de entrada:**

```json
{
  "identifier": "usuario123",
  "password": "Ejemplo123!"
}
```

**Indicaciones:**

1. Definir la función que construye los datos de la petición, inicialmente con `pass`.
2. Crear un test mediante `unittest` que compare el objeto generado con el JSON esperado (una vez deserializado, si procede).
3. Comprobar que los nombres de los campos son exactamente `identifier` y `password` y que sus valores no se modifican.
4. Ejecutar el test y comprobar que falla (RED).
5. Implementar la funcionalidad mínima para superar el test (GREEN).
6. Revisar y refactorizar el código, ejecutando nuevamente las pruebas (REFACTOR).

**Resultado esperado:** se construye correctamente el JSON acordado.

**Diseño por Contrato:** postcondición que garantice que la petición contiene exactamente los campos y valores esperados.

---

## TF-02 — Procesamiento de una autenticación correcta

**Requisito:** RF-04  
**Tipo:** Funcional  
**Clases propuestas:** `AuthService` / `SessionManager`

**Objetivo:** comprobar que el componente procesa correctamente una respuesta de autenticación exitosa.

**Entrada:** respuesta HTTP `200 OK` simulada, con un cuerpo conforme a `AuthSuccessResponse`. Utilizar un token de prueba y un perfil ficticio, sin necesidad de firmar un JWT real para este test del cliente.

**Indicaciones:**

1. Simular el Backend mediante `unittest.mock`.
2. Configurar el mock para devolver la respuesta exitosa.
3. Ejecutar `login()` y comprobar que se realiza la petición al endpoint correspondiente.
4. Comprobar que el access token recibido se conserva en memoria y que el estado local pasa a autenticado.
5. Verificar que el test falla antes de implementar el comportamiento, implementarlo y refactorizar (RED → GREEN → REFACTOR).

**Resultado esperado:** se procesa correctamente el inicio de sesión.

**Diseño por Contrato:** postcondición del procesamiento exitoso que garantice que el token recibido está disponible en la sesión local.

---

## TS-01 — Rechazo de contraseñas demasiado cortas

**Requisito:** RS-01  
**Tipo:** Seguridad  
**Clases propuestas:** `Validator` / `AuthService`

**Objetivo:** impedir que se envíe una petición de registro con una contraseña inferior a 12 caracteres.

**Datos de entrada:**

```json
{
  "email": "usuario@example.com",
  "password": "Abcdefg123!"
}
```

La contraseña tiene 11 caracteres y cumple las restantes reglas de complejidad.

**Indicaciones:**

1. Simular el cliente HTTP mediante un mock.
2. Ejecutar `register()` con los datos anteriores.
3. Comprobar explícitamente que se produce el error de validación acordado y que no se llama al cliente HTTP.
4. Añadir, como comprobación complementaria, un caso válido de exactamente 12 caracteres (`Abcdefgh123!`).
5. Ejecutar el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** se rechaza la contraseña de 11 caracteres y no se envía la petición.

**Diseño por Contrato:** precondición de la construcción de la petición de registro que exija datos previamente validados. La función de validación debe poder recibir contraseñas incorrectas.

---

## TS-02 — Rechazo de contraseña vacía

**Requisito:** RS-02  
**Tipo:** Seguridad  
**Clases propuestas:** `Validator` / `AuthService`

**Objetivo:** impedir el envío de una petición de login con una contraseña vacía.

**Datos de entrada:**

```json
{
  "identifier": "usuario123",
  "password": ""
}
```

**Indicaciones:**

1. Simular el cliente HTTP.
2. Ejecutar `login()` con una contraseña vacía.
3. Comprobar explícitamente que se produce un error de validación y que no se llama al cliente HTTP.
4. Implementar la validación siguiendo el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** no se envía la petición de login.

**Diseño por Contrato:** precondición de la construcción de la petición que exija credenciales no vacías.

**Observación:** no deben aplicarse al login las reglas de complejidad propias del registro.

---

## TS-03 — Rechazo de comunicaciones HTTP

**Requisito:** RS-03  
**Tipo:** Seguridad  
**Clase propuesta:** `ApiClient`

**Objetivo:** evitar el envío de credenciales mediante un canal no cifrado.

| URL de prueba | Resultado esperado |
|---|---|
| `http://api.example.com` | Rechazada |
| `https://api.example.com` | Permitida |

**Indicaciones:**

1. Configurar el cliente API con una URL HTTP y simular el transporte.
2. Intentar realizar una petición de autenticación.
3. Comprobar que se produce un error de seguridad o validación y que no se llama al transporte HTTP.
4. Comprobar adicionalmente que una URL HTTPS válida se acepta.
5. Ejecutar el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** se rechaza la comunicación HTTP.

**Diseño por Contrato:** precondición del envío de peticiones que exija el esquema HTTPS, complementada con una validación explícita de seguridad.

**Limitación:** comprobar la URL no demuestra por sí solo la seguridad de TLS. La validación de certificados y el rechazo de redirecciones inseguras deberán comprobarse adicionalmente.

---

## TS-04 — Inclusión de la cabecera anti-CSRF

**Requisito:** RS-06  
**Tipo:** Seguridad  
**Clases propuestas:** `ApiClient` / `AuthService`

**Objetivo:** comprobar que las peticiones de renovación incluyen la cabecera anti-CSRF establecida en el contrato.

**Petición esperada:**

```http
POST /api/v1/auth/refresh
X-Requested-With: PWA
```

**Indicaciones:**

1. Simular el cliente HTTP y la sesión necesaria para la renovación.
2. Ejecutar `refresh()`.
3. Comprobar que se realiza una petición POST al endpoint de renovación.
4. Inspeccionar los argumentos del mock y comprobar que la cabecera `X-Requested-With` tiene el valor `PWA`.
5. Ejecutar el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** la petición incluye la cabecera anti-CSRF acordada.

**Diseño por Contrato:** postcondición de la construcción de las cabeceras de renovación que garantice su inclusión.

**Observación:** la validación efectiva de la cabecera corresponde al Backend.

---

## TS-05 — Rechazo de una autenticación fallida

**Requisito:** RS-07  
**Tipo:** Seguridad  
**Clases propuestas:** `AuthService` / `SessionManager`

**Objetivo:** garantizar que no se establece una sesión cuando el Backend rechaza las credenciales.

**Respuesta simulada:** HTTP `401 Unauthorized`.

```json
{
  "error": {
    "code": "AUTH_INVALID_CREDENTIALS",
    "message": "Credenciales incorrectas"
  }
}
```

**Indicaciones:**

1. Inicializar el componente sin sesión activa.
2. Simular la respuesta HTTP 401 del Backend.
3. Ejecutar `login()` con credenciales de formato válido.
4. Comprobar que se realiza la petición y que el resultado indica un fallo de autenticación.
5. Comprobar que no se almacena ningún access token y que `is_authenticated()` devuelve `False`.
6. Ejecutar el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** el usuario no se considera autenticado.

**Diseño por Contrato:** postcondición que garantice que un login fallido, partiendo de una sesión no autenticada, no establece una nueva sesión.

---

## TS-06 — Eliminación del access token al cerrar sesión

**Requisito:** RS-08  
**Tipo:** Seguridad  
**Clases propuestas:** `SessionManager` / `AuthService`

**Objetivo:** garantizar que el access token se elimina de la memoria del cliente al cerrar sesión.

| Estado | Access token | Autenticado |
|---|---|---|
| Antes del logout | Token de prueba | `True` |
| Después del logout | `None` | `False` |

**Indicaciones:**

1. Inicializar una sesión con un token ficticio y comprobar que está activo.
2. Simular una respuesta HTTP `204 No Content` del Backend.
3. Ejecutar `logout()`.
4. Comprobar que se realiza la petición de cierre de sesión y que se elimina el token de memoria.
5. Comprobar que `is_authenticated()` devuelve `False`.
6. Ejecutar el ciclo RED → GREEN → REFACTOR.

**Resultado esperado:** se elimina el access token de memoria y se cierra la sesión local.

**Diseño por Contrato:** postcondición de `clear_session()` que garantice la ausencia del access token en el estado local.

**Observación:** la revocación del refresh token en el servidor corresponde al Backend.

---

## TS-07 — Almacenamiento seguro del access token

**Requisito:** RS-04  
**Tipo:** Seguridad  
**Clase propuesta:** `SessionManager`

**Objetivo:** comprobar que el access token se conserva únicamente en memoria volátil, nunca en `localStorage` ni en `sessionStorage`.

**Indicaciones:**

1. Simular una respuesta de autenticación exitosa con un access token ficticio.
2. Simular, mediante mocks, las interfaces de almacenamiento del navegador si el diseño del cliente contempla dichas dependencias.
3. Procesar la respuesta y comprobar positivamente que el token recibido está disponible en memoria.
4. Comprobar que no se realizan escrituras en `localStorage` ni en `sessionStorage`.
5. Ejecutar el ciclo RED → GREEN → REFACTOR.
6. Verificar posteriormente en la PWA real que el token no aparece en dichos mecanismos de almacenamiento.

**Resultado esperado:** el access token se conserva en memoria volátil y no se almacena en `localStorage` ni `sessionStorage`.

**Diseño por Contrato:** postcondición de la operación que establece el token, garantizando que el valor recibido se conserva en el estado en memoria. La ausencia de escrituras externas se comprueba mediante pruebas y revisión de código.

**Limitación:** Python no dispone directamente de las API de almacenamiento del navegador. Los mocks comprueban el comportamiento del cliente simulado, pero no demuestran por sí solos la seguridad de la PWA real.
