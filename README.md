# Componente de Autenticación — Prácticas 8 y 9 (S-TDD y Patrones de Diseño)

Repositorio correspondiente a las **Prácticas 8 y 9** de la asignatura *Diseño y Desarrollo de Software Seguro* (Máster en Ciberseguridad), aplicando la metodología **S-TDD (*Security Test-Driven Development*)**, **Diseño por Contrato** y **Principios y Patrones de Diseño Seguro en Python** sobre el componente cliente de autenticación de BeSo.

---

## Objetivo de la práctica

1. **Parte I — Ciclo S-TDD (Práctica 8):** Implementar el componente cliente de autenticación siguiendo de forma iterativa y en grupo el ciclo **Test (`RED`) → Implementación (`GREEN`) → Refactorización (`REFACTOR`)**, cubriendo tanto pruebas funcionales (`TF`) como pruebas de seguridad (`TS`) y validaciones por contrato (precondiciones y postcondiciones).
2. **Parte II — Principios y Patrones de Diseño (Práctica 9):** Analizar y extender el componente aplicando principios **SOLID**, principios de **seguridad** y patrones de diseño y seguridad en Python (*Secure Proxy for API*, *Design by Contract*, *Strategy* mediante inyección de dependencias).

---

## Documentación de referencia

- **Contrato de la API y Diseño por Contrato:** [CONTRATO.md](CONTRATO.md). Define los invariantes de seguridad, la política estricta de contraseñas, el formato de tokens (`at+jwt` y `rt_v1.*`), los esquemas de datos y los contratos de los endpoints PWA ↔ Backend.
- **Definición de los tests S-TDD:** [DEFINICIÓN_TEST_A_REALIZAR.md](DEFINICIÓN_TEST_A_REALIZAR.md). Especifica los casos de prueba funcionales (`TF-01`, `TF-02`) y de seguridad (`TS-01` a `TS-06`), sus entradas, resultados esperados y cláusulas de Diseño por Contrato.
- **Práctica 9 (Principios y Patrones):** [practica9.md](practica9.md). Recoge la justificación de los principios SOLID, principios de seguridad y patrones de diseño aplicados sobre el código desarrollado.
- **Informe de trabajo del grupo:** [INFORME_TRABAJO.md](INFORME_TRABAJO.md). Registro detallado de las aportaciones de cada miembro siguiendo el flujo S-TDD.

---

## Organización del repositorio

```text
desarrolloDeSoftwareSeguros/
├── pyproject.toml                                    # Configuración del proyecto y dependencias (icontract)
├── README.md                                         # Este archivo
├── CONTRATO.md                                       # Contrato API PWA ↔ Backend y Diseño por Contrato
├── DEFINICIÓN_TEST_A_REALIZAR.md                     # Especificación de tests funcionales y de seguridad (S-TDD)
├── practica9.md                                      # Justificación de principios SOLID, seguridad y patrones (Práctica 9)
├── INFORME_TRABAJO.md                                # Registro de trabajo del grupo bajo flujo S-TDD
├── src/
│   └── auth/
│       ├── __init__.py
│       ├── errores.py                                # Códigos de error y excepción ContratoError
│       ├── SecureHttpClient.py                       # Cliente/proxy HTTPS (RS-03)
│       ├── service.py                                # AuthService y validación de registro/login
│       ├── service_refactor.py                       # Versión refactorizada de AuthService (icontract)
│       └── session.py                                # SessionManager en memoria volátil (RS-04)
└── tests/
    └── auth/
        ├── run_tests.py                              # Ejecutor automático de la suite unittest
        ├── mocks/
        │   └── backend_mock.py                       # Mocks auxiliares del backend
        ├── test_tf01_construccion_json.py            # TF-01: Construcción del JSON de login
        ├── test_tf02_login_exitoso.py                # TF-02: Procesamiento de autenticación 200 OK
        ├── test_ts01_rechazo_contrasenas_cortas.py   # TS-01: Rechazo de contraseñas < 12 caracteres
        ├── test_ts02_rechazo_comunicaciones_http.py  # TS-02: Rechazo de transporte HTTP no cifrado
        ├── test_ts03_rechazo_autenticacion_fallida.py# TS-03: Rechazo de login 401 sin sesión
        ├── test_ts04_logout_elimina_token.py         # TS-04: Eliminación del token en logout
        ├── test_ts05_almacenamiento_token.py         # TS-05: Token solo en memoria (no Web Storage)
        └── test_ts6_rechazo_credenciales_vacios.py   # TS-06: Rechazo de credenciales vacías
```

---

## Ejecución de las pruebas

Desde la raíz del proyecto, utilizando el entorno Python del proyecto (con `icontract` instalado según `pyproject.toml`):

```bash
python tests/autenticacion/run_tests.py
```
