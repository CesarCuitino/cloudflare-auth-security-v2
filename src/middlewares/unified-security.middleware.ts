import { Context, Next } from 'hono';
import { RequestExtractionService } from '@/modules/security/infrastructure/services/request-extraction.service';
import { SecurityOrchestrationService } from '@/modules/security/application/services/security-orchestration.service';
import { SecurityDetectionService } from '@/modules/security/application/services/security-detection.service';
import { ThreatIntelligenceService } from '@/modules/security/application/services/threat-intelligence.service';

// Importación de repositorios (Asumiendo implementaciones D1 en infraestructura)
import {
  DrizzleAttackPatternRepository,
  DrizzleBlockedIPRepository,
  DrizzleSecurityEventRepository,
  DrizzleThreatIntelligenceRepository
} from '@/modules/security/infrastructure/repositories';

/**
 * Middleware de seguridad unificado que aprovecha al máximo RequestSecurityUtils
 * Integra: detección de amenazas + rate limiting + IP blocking + logging completo
 */
export function createUnifiedSecurityMiddleware(options?: {
  silentMode?: boolean; // Si es true, loguea pero no bloquea (útil para pruebas)
}) {
  return async (c: Context, next: Next) => {
    const db = c.get('db');
    const logger = c.get('log') || console;
    
    // 1. Inicializar Repositorios (Infraestructura)
    const securityEventRepo = new DrizzleSecurityEventRepository(db);
    const blockedIPRepo = new DrizzleBlockedIPRepository(db);
    const threatIntelRepo = new DrizzleThreatIntelligenceRepository(db);
    const attackPatternRepo = new DrizzleAttackPatternRepository(db);

    // 2. Inicializar Servicios de Aplicación
    const detectionService = new SecurityDetectionService(
      blockedIPRepo,
      threatIntelRepo,
      logger
    );

    const threatIntelService = new ThreatIntelligenceService(
      securityEventRepo,
      attackPatternRepo,
      threatIntelRepo,
      blockedIPRepo,
      logger
    );

    const orchestrator = new SecurityOrchestrationService(
      detectionService,
      threatIntelService,
      securityEventRepo,
      blockedIPRepo,
      logger
    );

    try {
      // 3. Extraer metadatos del request (IP, UA, etc.)
      const requestData = await RequestExtractionService.extractRequestData(c);
      const user = c.get('user');

      // 4. Ejecutar el Pipeline de Seguridad
      const orchestrationResult = await orchestrator.orchestrateSecurityPipeline({
        context: c,
        requestData,
        sessionId: c.get('requestId'), // O ID de sesión si existe
        userId: user?.id
      });

      // 5. Evaluar resultado del Pipeline
      if (!orchestrationResult.allowed && !options?.silentMode) {
        // Si el orquestador generó una respuesta específica (ej. 403 con detalles), usarla
        if (orchestrationResult.httpResponse) {
          return orchestrationResult.httpResponse;
        }
        return c.json({ success: false, error: "Security violation" }, 403);
      }
      
      // Inyectar resultados en el contexto por si el controlador los necesita
      c.set('securityData', orchestrationResult.threatAnalysis);
      
      await next();
      
    } catch (error) {
      console.error('Unified security middleware error:', error);
      
      // Fail-open: En caso de error crítico en el middleware de seguridad, 
      // permitimos el tráfico para no causar un DoS propio, pero logueamos.
      await next();
    }
  };
}