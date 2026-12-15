# Componente de autenticación — Prácticas 8 y 9

Repositorio de las prácticas 8 y 9 de Diseño y Desarrollo de Software Seguro del Máster en Ciberseguridad. Se desarrolla el componente cliente de autenticación de BeSo mediante S-TDD, Diseño por Contrato y principios y patrones de diseño seguro en Python.

## Objetivos

- **Práctica 8:** implementar requisitos funcionales y de seguridad mediante el ciclo RED, GREEN y REFACTOR, con pruebas unitarias y contratos.
- **Práctica 9:** extender el componente mediante SRP, DIP, seguridad ante fallos y un proxy de protección local para las operaciones de autenticación.

## Documentación

- [Contrato de la API](CONTRATO.md): requisitos, esquemas, endpoints y condiciones de seguridad.
- [Definición de pruebas](DEFINICIÓN_TEST_A_REALIZAR.md): pruebas funcionales y de seguridad de S-TDD.
- [Práctica 9](practica9.md): aplicación y justificación de principios y patrones.
- [Informe de trabajo](INFORME_TRABAJO.md): registro de aportaciones y decisiones de diseño.

## Organización

```text
src/auth/
├── __init__.py
├── endpoints.py           # Rutas y cabecera del contrato
├── errores.py             # Excepción y códigos de error
├── factory.py             # Composición del servicio seguro
├── interfaces.py          # Protocolos de cliente, transporte y respuesta
├── proxy.py               # Proxy de protección de autenticación
├── SecureHttpClient.py    # Validaciones y construcción de URL HTTPS
├── service.py             # Implementación única de AuthService
├── session.py             # Estado local de sesión en memoria
└── validators.py          # Validación de credenciales

tests/auth/
├── run_tests.py
├── test_tf*.py            # Pruebas funcionales de la práctica 8
├── test_ts*.py            # Pruebas de seguridad de la práctica 8
├── test_p9_proxy.py
├── test_p9_validators.py
└── test_p9_composicion.py
```

## Instalación y ejecución

Se requiere Python 3.11 o superior. Desde la raíz del repositorio:

```powershell
python -m pip install -e .
python tests/auth/run_tests.py
```

Para realizar el análisis estático de seguridad:

```powershell
python -m pip install bandit
python -m bandit -r src/auth
```

El análisis de calidad se realiza con SonarQube for IDE sobre los módulos de producción. Las pruebas se ejecutan sin conexiones de red reales.

## Composición del servicio

El punto de composición previsto para el uso normal es `create_auth_service`. Recibe la URL base de confianza y un transporte compatible configurado por la aplicación. La fábrica encadena `AuthService`, `AuthApiProxy` y `SecureHttpClient`, manteniendo la inyección de dependencias para las pruebas unitarias. La configuración segura del transporte y su integración con la PWA y el backend quedan fuera del alcance de estas pruebas simuladas.

## Roles y permisos (RBAC)

La extensión del contrato se describe en la [sección 8 de CONTRATO.md](CONTRATO.md). Uso desde código:

```python
auth = create_auth_service(base_url, transport)
rbac = create_authorization_service(auth)
auth.login(identifier, password)
rbac.get_access_context().roles            # permisos agrupados por rol
rbac.has_permission("documents:read")      # bool
rbac.require_permission("documents:read")  # lanza ContratoError si se deniega
```

| Módulo | Responsabilidad |
| --- | --- |
| `access_token.py` | Validación de los claims del token |
| `rbac.py` | Resolución y comprobación de permisos |
| `transport.py` | Transporte HTTPS con la biblioteca estándar |
| `demo_backend.py` | Backend simulado en memoria |
| `cli.py` y `src/main.py` | Aplicación de consola |

### Aplicación de consola

```bash
python src/main.py --demo
python src/main.py --base-url https://api.example.com
```

La URL también puede indicarse en la variable `BESO_API_URL`. `python src/main.py --help` muestra los usuarios de la demostración. Para un backend con una CA privada se puede definir `SSL_CERT_FILE`; la verificación TLS no se puede desactivar.
