# Cloudflare Auth & Security V2 (Proyecto de Investigación Archivado)

**Este proyecto ya no recibe mantenimiento y ha sido archivado.**

Se publica únicamente como **pieza de portafolio** para demostrar exploración de arquitecturas modernas en edge computing, patrones de seguridad e implementación de diseño dirigido por el dominio (DDD).

> **Importante:** Este proyecto **no está listo para producción** y no debe utilizarse en ningún entorno real. El pipeline de build (`pnpm run build`, `pnpm run dev` y herramientas relacionadas) es inestable y probablemente no funcione correctamente. No se brindará soporte ni actualizaciones.

## Stack Tecnológico

- **Runtime:** Cloudflare Workers (V8 isolation)
- **Framework:** Hono
- **Lenguaje:** TypeScript 5.x
- **Base de Datos:** Cloudflare D1 (SQLite serverless)
- **ORM:** Drizzle ORM
- **Validación:** Zod
- **Logging:** Pino
- **Documentación:** OpenAPI/Swagger vía `@hono/zod-openapi` y Scalar

## Arquitectura del Proyecto

El proyecto sigue una estructura de capas para garantizar la testabilidad y el mantenimiento:

### 1. Dominio (`src/modules/*/domain`)
- **Entities:** Como `SecurityEventEntity` o `ThreatIndicatorEntity`, que encapsulan la lógica de negocio pura.
- **Value Objects:** Encapsulación de validaciones complejas para IPs, scores de riesgo y huellas digitales.
- **Interfaces:** Definición de contratos para repositorios y servicios externos (Inversión de Dependencias).

### 2. Aplicación (`src/modules/*/application`)
- **Use Cases:** Orquestación de la lógica de negocio (ej. `DetectThreatUseCase`).
- **Services:** Coordinadores como el `SecurityOrchestrationService` que manejan el flujo de los casos de uso.

### 3. Infraestructura (`src/modules/*/infrastructure`)
- **Repositories:** Implementaciones concretas de acceso a D1.
- **Middleware:** Interceptores de Hono para análisis de seguridad y rate limiting.
- **Factories:** Creación de respuestas HTTP y eventos de seguridad.

## Características Implementadas

### Autenticación y Sesiones
- Autenticación **Stateless** mediante JWT (Access + Refresh Tokens).
- Recuperación de contraseñas y verificación de email mediante tokens temporales.
- Hashing de credenciales con `bcryptjs`.
- Gestión de bloqueo de cuentas tras múltiples intentos fallidos.

### Sistema de Seguridad Avanzado
- **Detección de Amenazas:** Servicio especializado en detección de patrones maliciosos en `headers`, `payload` y `User-Agent`.
- **Threat Intelligence:** Capacidad de integrar indicadores externos de compromiso (IOCs) y correlacionar eventos sospechosos.
- **Auto-Blocking:** Sistema para bloquear IPs automáticamente basado en un score de riesgo calculado en el dominio.
- **Rate Limiting:** Control granular por IP y endpoint para mitigar ataques de fuerza bruta.

### Email Transaccional
- Soporte multi-proveedor mediante el patrón **Factory**:
  - **MailChannels:** Envío nativo desde Workers.
  - **SendGrid:** Integración vía API.
  - **Mock Service:** Para desarrollo local y testing sin consumo de cuota.
