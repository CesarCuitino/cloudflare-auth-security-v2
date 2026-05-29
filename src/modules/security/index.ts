/**
 * 🛡️ SECURITY MODULE - MAIN INDEX
 * Exportación principal del módulo completo de seguridad
 */

// ==========================================
// PRINCIPALES EXPORTACIONES
// ==========================================

// Use Cases principal
export { SecurityUseCases } from './application/security.use-cases';
export type { ISecurityUseCaseDependencies } from './application/security.use-cases';

// Controller principal
export { SecurityController } from './infrastructure/controllers/security.controller';

// Middleware principal
export { SecurityMiddleware } from './infrastructure/middleware/security.middleware';

// Schemas de validación
export * from './infrastructure/schemas';

// ==========================================
// EXPORTACIONES ESPECÍFICAS POR CAPA
// ==========================================

// Domain constants y types más utilizados
export * from './domain/constants';
export type * from './domain/types';

// Servicios de aplicación
export { SecurityDetectionService } from './application/services/security-detection.service';
export { ThreatIntelligenceService } from './application/services/threat-intelligence.service';
export { SecurityOrchestrationService } from './application/services/security-orchestration.service';

// Servicios de infraestructura
export { CorsService } from './infrastructure/services/cors.service';

// Repositories
export { DrizzleSecurityEventRepository } from './infrastructure/repositories/drizzle-security-event.repository';
export { DrizzleBlockedIPRepository } from './infrastructure/repositories/drizzle-blocked-ip.repository';

// Factories
export { SecurityEventFactory } from './infrastructure/factories/security-event.factory';
export { SecurityResponseFactory } from './infrastructure/factories/security-response.factory';

// Utilities
export * from './infrastructure/utils';

// ==========================================
// ROUTES (to be created in FASE 6)
// ==========================================
// export * from './infrastructure/security.routes';
