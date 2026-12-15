Actúa como un ingeniero de software senior especializado en desarrollo seguro. Tienes acceso al repositorio de un submódulo frontend (PWA) que forma parte de un sistema más complejo y que ya implementa las funcionalidades de Login, Registro, Refresh y Logout siguiendo un contrato estricto con el módulo de backend.

## Objetivo de la iteración:
1. Implementar un sistema de gestión de permisos basado en roles (RBAC) a partir del token recibido del backend tras la autenticación. Para ello:
2. Define e implementa una extensión del contrato existente con el backend que permita obtener y validar los roles y permisos asociados al token del usuario.
3. Implementa la lógica de resolución y comprobación de permisos en el submódulo.

Crea un punto de entrada ejecutable (main) con una aplicación sencilla de consola (CLI) que permita iniciar sesión con un usuario y consultar por pantalla los roles y permisos que tiene asignados.

## Metodología y restricciones técnicas:
- Metodología STDD (Security Test-Driven Development): Genera primero la batería de pruebas automatizadas (cubriendo tanto casos funcionales como casos negativos y de seguridad), a continuación implementa el código necesario para superarlas, y finalmente refactoriza manteniendo las pruebas en verde.
- Preservación de código: No modifiques el código ya existente en el proyecto salvo que sea estrictamente indispensable para integrar la nueva funcionalidad. Respeta el lenguaje, arquitectura y dependencias actuales del repositorio.
- Entregables: Todo el código y las pruebas deben ser completamente ejecutables (nada de pseudocódigo ni ejemplos incompletos).

## Contexto adicional (Modelos de seguridad) y Trazabilidad:
Utiliza los dos modelos PlantUML adjuntos en la carpeta plantUML_diagram (secure-tropos.puml y security-dsm-1.puml) como fuentes de conocimiento obligatorias para el diseño, la implementación y las pruebas:   
- Usa el modelo Secure Tropos para identificar qué activos proteger y frente a qué amenazas o actores maliciosos.
- Usa el DSM para implementar todas las propiedades y restricciones del patrón de seguridad definido, asegurándote de que las pruebas automatizadas del ciclo STDD verifiquen explícitamente cada una de las pruebas y casos de incumplimiento especificados en el DSM.
- Documentación y trazabilidad: Documenta explícitamente todas las decisiones de diseño, las propiedades implementadas y los tests generados (tanto en comentarios del código/pruebas como en un resumen final de salida), indicando en cada caso a qué elemento, objetivo, amenaza o prueba concreta de los diagramas secure-tropos.puml y security-dsm.puml responde.
