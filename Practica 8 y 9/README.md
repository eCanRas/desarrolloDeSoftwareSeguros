# Componente de autenticación — Prácticas 8 y 9

Proyecto correspondiente a las prácticas 8 y 9 de *Diseño y Desarrollo de Software Seguro* del Máster en Ciberseguridad. Se desarrolla el componente cliente de autenticación de BeSo mediante **S-TDD**, **Diseño por Contrato** y **principios y patrones de diseño seguro en Python**.

## Objetivos

- **Práctica 8:** implementar requisitos funcionales (`TF-01`, `TF-02`) y de seguridad (`TS-01` a `TS-06`) mediante el ciclo `RED`, `GREEN` y `REFACTOR`, con pruebas unitarias (`unittest`) y contratos (`icontract`).
- **Práctica 9:** extender el componente mediante **SRP**, **DIP**, seguridad ante fallos, validación por contrato y un **proxy de protección** (`AuthApiProxy`) junto con una fábrica de composición (`create_auth_service`) para las operaciones de autenticación.

## Documentación

- [Contrato de la API](CONTRATO.md): requisitos, esquemas, endpoints y condiciones de seguridad.
- [Definición de pruebas](DEFINICIÓN_TEST_A_REALIZAR.md): pruebas funcionales y de seguridad de S-TDD.
- [Práctica 9](practica9.md): aplicación y justificación de principios y patrones.
- [Informe de trabajo](INFORME_TRABAJO.md): registro de aportaciones, decisiones de diseño (ADR) y análisis estático.

## Organización

```text
Practica 8 y 9/
├── pyproject.toml                  # Configuración del paquete y dependencias (icontract)
├── README.md                       # Este archivo
├── CONTRATO.md                     # Contrato API PWA ↔ Backend y Diseño por Contrato
├── DEFINICIÓN_TEST_A_REALIZAR.md   # Especificación de pruebas S-TDD
├── practica9.md                    # Principios SOLID, seguridad y patrones de diseño
├── INFORME_TRABAJO.md              # Informe de trabajo, ADR y análisis estático
├── capturas/                       # Capturas del análisis con SonarQube for IDE
├── src/
│   └── auth/
│       ├── __init__.py
│       ├── endpoints.py            # Rutas y cabecera anti-CSRF del contrato
│       ├── errores.py              # Excepción ContratoError y códigos de error
│       ├── factory.py              # Composición del servicio seguro (create_auth_service)
│       ├── interfaces.py           # Protocolos de cliente, transporte y respuesta
│       ├── proxy.py                # Proxy de protección de autenticación (AuthApiProxy)
│       ├── SecureHttpClient.py     # Validaciones y construcción de URL HTTPS
│       ├── service.py              # Implementación unificada de AuthService
│       ├── service_refactor.py     # Versión previa refactorizada (referencia)
│       ├── session.py              # Estado local de sesión en memoria volátil
│       └── validators.py           # Validación de credenciales de registro y login
└── tests/
    └── auth/
        ├── run_tests.py            # Ejecutor automático de la suite unittest
        ├── mocks/
        │   └── backend_mock.py     # Mocks auxiliares
        ├── test_tf*.py             # Pruebas funcionales de la práctica 8 (TF-01, TF-02)
        ├── test_ts*.py             # Pruebas de seguridad de la práctica 8 (TS-01 a TS-06)
        ├── test_p9_proxy.py        # Pruebas del proxy de protección (Práctica 9)
        ├── test_p9_validators.py   # Pruebas de validadores extraídos (Práctica 9)
        └── test_p9_composicion.py  # Pruebas de composición y contratos (Práctica 9)
```

## Instalación y ejecución

Se requiere Python 3.11 o superior. Desde la carpeta `Practica 8 y 9/`:

```powershell
python -m pip install -e .
python tests/auth/run_tests.py
```

Para realizar el análisis estático de seguridad:

```powershell
python -m pip install bandit
python -m bandit -r src/auth
```

El análisis de calidad se realiza con SonarQube for IDE sobre los módulos de producción. Las pruebas se ejecutan sin conexiones de red reales (suite actual: 31 pruebas unitarias).

## Composición del servicio

El punto de composición previsto para el uso normal es `create_auth_service`. Recibe la URL base de confianza y un transporte compatible configurado por la aplicación. La fábrica encadena `AuthService`, `AuthApiProxy` y `SecureHttpClient`, manteniendo la inyección de dependencias para las pruebas unitarias. La configuración segura del transporte y su integración con la PWA y el backend quedan fuera del alcance de estas pruebas simuladas.
