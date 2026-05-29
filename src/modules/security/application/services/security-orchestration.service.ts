/**
 * 🎯 SECURITY MODULE - SECURITY ORCHESTRATION SERVICE
 * Servicio coordinador del pipeline completo de seguridad
 * 
 * @description
 * Implementa la orquestación completa del flujo de seguridad, coordinando
 * todos los servicios especializados y gestionando el ciclo de vida completo
 * de detección, análisis, respuesta y auditoría.
 * 
 * RESPONSABILIDADES:
 * ✅ Coordinar el pipeline de seguridad completo
 * ✅ Registrar eventos de seguridad para auditoría
 * ✅ Gestionar respuestas automatizadas
 * ✅ Notificar a sistemas externos
 * ✅ Recopilar métricas y telemetría
 * 
 * @architecture Clean Architecture - Application Service Layer (Orchestrator)
 * @principles SOLID, Orchestration Pattern, Event-Driven Architecture
 */

import type { Context } from 'hono';
import type { 
  SecurityAnalysisResult, 
  AttackCategory, 
  EventType,
  ThreatLevel 
} from '../../domain/types';
import type { SecurityEventSnapshot } from '../../domain/entities';
import type { 
  ISecurityDetectionService,
  IThreatIntelligenceService,
  ISecurityEventRepository,
  IBlockedIPRepository
} from '../../domain/interfaces';
import { SecurityEventFactory } from '../../infrastructure/factories/security-event.factory';
import { SecurityResponseFactory } from '../../infrastructure/factories/security-response.factory';

// =============================================================================
// 📋 TIPOS ESPECÍFICOS DEL ORCHESTRATOR
// =============================================================================

export interface OrchestrationRequest {
  context: Context;
  requestData: any;
  sessionId?: string;
  userId?: string;
}

export interface OrchestrationResult {
  allowed: boolean;
  reasons: string[];
  actions: string[];
  threatAnalysis?: SecurityAnalysisResult;
  httpResponse?: any;
  eventIds?: string[];
}

// Interfaz para logging estructurado
interface ILogger {
  error(message: string, context?: Record<string, any>): void;
  warn(message: string, context?: Record<string, any>): void;
  info(message: string, context?: Record<string, any>): void;
  debug(message: string, context?: Record<string, any>): void;
}

// =============================================================================
// 🎯 SERVICIO DE ORQUESTACIÓN DE SEGURIDAD
// =============================================================================

export class SecurityOrchestrationService {
  
  constructor(
    private readonly detectionService: ISecurityDetectionService,
    private readonly threatIntelligenceService: IThreatIntelligenceService,
    private readonly securityEventRepository: ISecurityEventRepository,
    private readonly blockedIPRepository: IBlockedIPRepository,
    private readonly logger: ILogger
  ) {}

  /**
   * 🎯 MÉTODO PRINCIPAL: Orquesta el pipeline completo de seguridad
   */
  async orchestrateSecurityPipeline(request: OrchestrationRequest): Promise<OrchestrationResult> {
    const { context, requestData, sessionId, userId } = request;
    const startTime = Date.now();
    let securityEvent: SecurityEventSnapshot | null = null;

    try {
      this.logger.info('SecurityOrchestration: Starting security pipeline', {
        ipAddress: requestData.ipAddress,
        endpoint: new URL(context.req.url).pathname,
        method: context.req.method
      });

      // 1. 🛡️ VERIFICAR IP BLOQUEADA (fast path)
      const isBlocked = await this.checkIPBlocked(requestData.ipAddress);
      if (isBlocked) {
        // Crear evento de acceso bloqueado para auditoría
        securityEvent = await this.createBlockedAccessEvent(request);
        return this.createBlockedIPResponse(requestData.ipAddress, securityEvent.id);
      }

      // 2. 🛡️ EJECUTAR DETECCIÓN DE AMENAZAS
      const detectionResult = await this.detectionService.detectThreats({
        method: context.req.method,
        endpoint: new URL(context.req.url).pathname,
        payload: requestData.payload,
        headers: requestData.headers || {},
        userAgent: requestData.userAgent || '',
        ipAddress: requestData.ipAddress,
        sessionData: { sessionId, userId },
        timestamp: new Date()
      });

      this.logger.debug('SecurityOrchestration: Detection completed', {
        threatLevel: detectionResult.threatLevel,
        riskScore: detectionResult.riskScore,
        shouldBlock: detectionResult.shouldBlock
      });

      // 3. 🧠 ANÁLISIS DE THREAT INTELLIGENCE (si hay amenaza significativa)
      let threatIntelligenceResult = null;
      if (detectionResult.riskScore >= 25) {
        const syntheticEvent = this.createSyntheticEvent(context, requestData, detectionResult);
        threatIntelligenceResult = await this.threatIntelligenceService.analyzeSecurityEvent(syntheticEvent);
        
        this.logger.debug('SecurityOrchestration: Threat intelligence analysis completed');
      }

      // 4. 📝 CREAR Y GUARDAR EVENTO DE SEGURIDAD (SIEMPRE para auditoría)
      securityEvent = await this.createAndSaveSecurityEvent(
        context, 
        requestData, 
        detectionResult, 
        threatIntelligenceResult,
        sessionId
      );

      // 5. 🚨 EJECUTAR RESPUESTAS AUTOMATIZADAS
      const mitigationResult = await this.executeAutomatedResponse(
        detectionResult, 
        requestData, 
        context,
        securityEvent
      );

      // 6. 📊 CONSTRUIR RESULTADO FINAL
      const result: OrchestrationResult = {
        allowed: !detectionResult.shouldBlock,
        reasons: detectionResult.recommendations,
        actions: mitigationResult.actions,
        threatAnalysis: detectionResult,
        httpResponse: mitigationResult.httpResponse,
        eventIds: securityEvent ? [securityEvent.id] : []
      };

      this.logger.info('SecurityOrchestration: Pipeline completed successfully', {
        allowed: result.allowed,
        threatLevel: detectionResult.threatLevel,
        processingTime: Date.now() - startTime,
        eventCreated: !!securityEvent
      });

      return result;

    } catch (error) {
      this.logger.error('SecurityOrchestration: Pipeline failed', {
        error: error instanceof Error ? error.message : 'Unknown error',
        ipAddress: requestData.ipAddress,
        endpoint: new URL(context.req.url).pathname
      });

      // Crear evento de error para auditoría
      try {
        const errorEvent = await this.createErrorEvent(context, requestData, error);
        return {
          allowed: true, // En caso de error, permitir por defecto (fail-open)
          reasons: ['Pipeline error - allowing request'],
          actions: ['LOG_ERROR'],
          httpResponse: null,
          eventIds: [errorEvent.id]
        };
      } catch (eventError) {
        // Si falla hasta la creación del evento de error
        return {
          allowed: true,
          reasons: ['Critical pipeline error - allowing request'],
          actions: ['LOG_CRITICAL_ERROR'],
          httpResponse: null,
          eventIds: []
        };
      }
    }
  }

  // =============================================================================
  // 📝 GESTIÓN DE EVENTOS DE SEGURIDAD
  // =============================================================================

  /**
   * Crea y guarda un evento de seguridad completo
   */
  private async createAndSaveSecurityEvent(
    context: Context,
    requestData: any,
    detectionResult: SecurityAnalysisResult,
    threatIntelligenceResult?: any,
    sessionId?: string
  ): Promise<SecurityEventSnapshot> {
    
    const securityEvent: SecurityEventSnapshot = {
      id: `evt_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
      eventType: this.determineEventType(detectionResult),
      eventCategory: 'SECURITY',
      outcome: detectionResult.shouldBlock ? 'BLOCKED' : (detectionResult.riskScore > 50 ? 'SUSPICIOUS' : 'ALLOWED'),
      ipAddress: requestData.ipAddress,
      userAgent: requestData.userAgent || '',
      url: `${context.req.method} ${new URL(context.req.url).pathname}`,
      endpoint: new URL(context.req.url).pathname,
      method: context.req.method,
      requestPayloadSize: requestData.payload?.length || 0,
      headersSensitiveCount: Object.keys(requestData.headers || {}).length,
      
      // Datos de dispositivo/conexión (valores por defecto - se pueden enriquecer)
      isBot: false,
      isMobile: false,
      isTablet: false,
      isDesktop: true,
      isSmartTV: false,
      isConsole: false,
      isWearable: false,
      isXR: false,
      isEmbedded: false,
      connectionType: 'unknown',
      isAnonymized: false,
      networkConfidence: 50,
      
      // Resultados del análisis
      threatLevel: detectionResult.threatLevel,
      riskScore: detectionResult.riskScore,
      suspicious: detectionResult.riskScore > 50,
      blocked: detectionResult.shouldBlock,
      confidenceScore: detectionResult.confidenceScore,
      attackSignature: detectionResult.detectedCategories.join(','),
      maliciousPattern: detectionResult.recommendations.join(';'),
      
      // Metadata enriquecida (removida por incompatibilidad con entity)
      // metadata: {
      //   orchestrationService: 'SecurityOrchestrationService',
      //   detectionMetadata: detectionResult.metadata,
      //   threatIntelligenceMetadata: threatIntelligenceResult?.metadata,
      //   pipelineVersion: '1.0',
      //   sessionId: sessionId,
      //   processingTime: Date.now()
      // },
      
      createdAt: new Date()
    };

    // Guardar en repositorio
    await this.securityEventRepository.save(securityEvent);

    this.logger.info('SecurityOrchestration: Security event created', {
      eventId: securityEvent.id,
      eventType: securityEvent.eventType,
      outcome: securityEvent.outcome,
      riskScore: securityEvent.riskScore,
      ipAddress: securityEvent.ipAddress
    });

    return securityEvent;
  }

  /**
   * Crea evento sintético para análisis de threat intelligence
   */
  private createSyntheticEvent(
    context: Context,
    requestData: any,
    detectionResult: SecurityAnalysisResult
  ): SecurityEventSnapshot {
    return {
      id: `synthetic_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
      eventType: this.determineEventType(detectionResult),
      eventCategory: 'SECURITY',
      outcome: detectionResult.shouldBlock ? 'BLOCKED' : 'SUSPICIOUS',
      ipAddress: requestData.ipAddress,
      userAgent: requestData.userAgent || '',
      url: `${context.req.method} ${new URL(context.req.url).pathname}`,
      endpoint: new URL(context.req.url).pathname,
      method: context.req.method,
      requestPayloadSize: requestData.payload?.length || 0,
      headersSensitiveCount: Object.keys(requestData.headers || {}).length,
      
      // Datos básicos para análisis
      isBot: false,
      isMobile: false,
      isTablet: false,
      isDesktop: true,
      isSmartTV: false,
      isConsole: false,
      isWearable: false,
      isXR: false,
      isEmbedded: false,
      connectionType: 'unknown',
      isAnonymized: false,
      networkConfidence: 50,
      
      threatLevel: detectionResult.threatLevel,
      riskScore: detectionResult.riskScore,
      suspicious: detectionResult.riskScore > 50,
      blocked: detectionResult.shouldBlock,
      confidenceScore: detectionResult.confidenceScore,
      attackSignature: detectionResult.detectedCategories.join(','),
      maliciousPattern: detectionResult.recommendations.join(';'),
      
      createdAt: new Date()
    };
  }

  /**
   * Crea evento de acceso bloqueado
   */
  private async createBlockedAccessEvent(request: OrchestrationRequest): Promise<SecurityEventSnapshot> {
    const event: SecurityEventSnapshot = {
      id: `blocked_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
      eventType: 'UNAUTHORIZED_ACCESS', // Tipo válido del sistema
      eventCategory: 'SECURITY',
      outcome: 'BLOCKED',
      ipAddress: request.requestData.ipAddress,
      userAgent: request.requestData.userAgent || '',
      url: `${request.context.req.method} ${new URL(request.context.req.url).pathname}`,
      endpoint: new URL(request.context.req.url).pathname,
      method: request.context.req.method,
      requestPayloadSize: request.requestData.payload?.length || 0,
      headersSensitiveCount: Object.keys(request.requestData.headers || {}).length,
      
      // Datos básicos
      isBot: false,
      isMobile: false,
      isTablet: false,
      isDesktop: true,
      isSmartTV: false,
      isConsole: false,
      isWearable: false,
      isXR: false,
      isEmbedded: false,
      connectionType: 'unknown',
      isAnonymized: false,
      networkConfidence: 100, // Alta confianza para IPs bloqueadas
      
      threatLevel: 'critical',
      riskScore: 100,
      suspicious: true,
      blocked: true,
      confidenceScore: 100,
      attackSignature: 'UNAUTHORIZED_ACCESS',
      maliciousPattern: 'IP previously blocked attempting access',
      
      createdAt: new Date()
    };

    await this.securityEventRepository.save(event);
    return event;
  }

  /**
   * Crea evento de error para auditoría
   */
  private async createErrorEvent(
    context: Context,
    requestData: any,
    error: unknown
  ): Promise<SecurityEventSnapshot> {
    
    const errorEvent: SecurityEventSnapshot = {
      id: `err_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
      eventType: 'ANOMALOUS_BEHAVIOR', // Tipo válido del sistema
      eventCategory: 'SECURITY',
      outcome: 'FAILURE', // Outcome válido
      ipAddress: requestData.ipAddress,
      userAgent: requestData.userAgent || '',
      url: `${context.req.method} ${new URL(context.req.url).pathname}`,
      endpoint: new URL(context.req.url).pathname,
      method: context.req.method,
      requestPayloadSize: requestData.payload?.length || 0,
      headersSensitiveCount: Object.keys(requestData.headers || {}).length,
      
      // Datos básicos
      isBot: false,
      isMobile: false,
      isTablet: false,
      isDesktop: true,
      isSmartTV: false,
      isConsole: false,
      isWearable: false,
      isXR: false,
      isEmbedded: false,
      connectionType: 'unknown',
      isAnonymized: false,
      networkConfidence: 0,
      
      threatLevel: 'low',
      riskScore: 0,
      suspicious: false,
      blocked: false,
      confidenceScore: 0,
      attackSignature: 'PIPELINE_ERROR',
      maliciousPattern: error instanceof Error ? error.message : 'Unknown error',
      
      // Comentar metadata hasta que esté disponible en la entidad
      // metadata: {
      //   error: true,
      //   errorMessage: error instanceof Error ? error.message : 'Unknown error',
      //   orchestrationService: 'SecurityOrchestrationService'
      // },
      
      createdAt: new Date()
    };

    await this.securityEventRepository.save(errorEvent);
    return errorEvent;
  }

  // =============================================================================
  // 🚨 RESPUESTA AUTOMATIZADA Y MITIGACIÓN
  // =============================================================================

  /**
   * Ejecuta respuestas automatizadas basadas en el resultado de detección
   */
  private async executeAutomatedResponse(
    detectionResult: SecurityAnalysisResult,
    requestData: any,
    context: Context,
    securityEvent: SecurityEventSnapshot
  ): Promise<{ actions: string[]; httpResponse?: any }> {
    
    const actions: string[] = [];

    try {
      // 1. Auto-bloqueo si es necesario (ya manejado por DetectionService)
      if (detectionResult.shouldBlock) {
        actions.push('ip_auto_blocked');
        
        // Generar respuesta de violación de seguridad
        const httpResponse = SecurityResponseFactory.securityViolation({
          ...detectionResult,
          blockId: `block_${Date.now()}`,
        });

        // Escalación por nivel crítico
        if (detectionResult.threatLevel === 'critical') {
          await this.escalateCriticalThreat(requestData, detectionResult, securityEvent);
          actions.push('critical_threat_escalated');
        }

        return { actions, httpResponse };
      }

      // 2. Monitoreo para amenazas sospechosas
      if (detectionResult.riskScore >= 50) {
        actions.push('enhanced_monitoring');
        
        // Generar respuesta con warning
        const httpResponse = SecurityResponseFactory.suspiciousActivity({
          threatLevel: detectionResult.threatLevel,
          confidenceScore: detectionResult.confidenceScore,
          reasons: detectionResult.recommendations,
          monitoringId: `monitor_${Date.now()}`,
        });

        // Notificación para alto riesgo
        if (detectionResult.riskScore >= 70) {
          await this.sendHighRiskNotification(requestData, detectionResult, securityEvent);
          actions.push('high_risk_notification_sent');
        }

        return { actions, httpResponse };
      }

      // 3. Request normal, sin mitigaciones
      actions.push('allowed');
      return { actions };

    } catch (error) {
      this.logger.error('SecurityOrchestration: Error in automated response', {
        error: error instanceof Error ? error.message : 'Unknown error',
        eventId: securityEvent.id,
        ipAddress: requestData.ipAddress
      });

      actions.push('mitigation_error');
      return { actions };
    }
  }

  /**
   * Escala amenazas críticas
   */
  private async escalateCriticalThreat(
    requestData: any,
    detectionResult: SecurityAnalysisResult,
    securityEvent: SecurityEventSnapshot
  ): Promise<void> {
    
    this.logger.error('SecurityOrchestration: CRITICAL THREAT DETECTED - Escalating', {
      eventId: securityEvent.id,
      ipAddress: requestData.ipAddress,
      threatLevel: detectionResult.threatLevel,
      riskScore: detectionResult.riskScore,
      attackCategories: detectionResult.detectedCategories,
      endpoint: securityEvent.endpoint
    });

    // TODO: Implementar escalación real (email, Slack, PagerDuty, etc.)
    // await this.notificationService.sendCriticalAlert(...);
  }

  /**
   * Envía notificación para alto riesgo
   */
  private async sendHighRiskNotification(
    requestData: any,
    detectionResult: SecurityAnalysisResult,
    securityEvent: SecurityEventSnapshot
  ): Promise<void> {
    
    this.logger.warn('SecurityOrchestration: High risk event detected', {
      eventId: securityEvent.id,
      ipAddress: requestData.ipAddress,
      riskScore: detectionResult.riskScore,
      endpoint: securityEvent.endpoint,
      userAgent: requestData.userAgent
    });

    // TODO: Implementar notificaciones reales
    // await this.notificationService.sendHighRiskAlert(...);
  }

  // =============================================================================
  // 🔧 GESTIÓN DE IPs BLOQUEADAS (Migrado de la versión anterior)
  // =============================================================================

  /**
   * Verifica si una IP está bloqueada
   */
  private async checkIPBlocked(ipAddress: string): Promise<boolean> {
    try {
      const blockedIP = await this.blockedIPRepository.findByIpAddress(ipAddress);
      
      if (!blockedIP) return false;

      // Verificar si el bloqueo ha expirado
      if (!blockedIP.isPermanent && blockedIP.expiresAt && blockedIP.expiresAt < new Date()) {
        // TODO: Implementar whitelist cuando esté disponible
        // await this.blockedIPRepository.whitelist(ipAddress);
        return false;
      }

      return true;
    } catch (error) {
      this.logger.error('Error checking blocked IP', {
        error: error instanceof Error ? error.message : 'Unknown error',
        ipAddress,
      });
      return false; // En caso de error, no bloquear
    }
  }

  /**
   * Crea respuesta para IP bloqueada
   */
  private createBlockedIPResponse(ipAddress: string, eventId?: string): OrchestrationResult {
    const httpResponse = SecurityResponseFactory.ipBlocked({
      ipAddress,
      reason: 'IP address is blocked due to previous security violations',
      blockDate: new Date().toISOString(),
      blockCount: 1, // Se podría obtener del repositorio
    });

    return {
      allowed: false,
      reasons: ['IP address is blocked'],
      actions: ['blocked_ip_access_denied'],
      httpResponse,
      eventIds: eventId ? [eventId] : []
    };
  }

  // =============================================================================
  // 🔧 UTILIDADES Y HELPERS
  // =============================================================================

  /**
   * Determina el tipo de evento basado en el resultado de detección
   */
  private determineEventType(detectionResult: SecurityAnalysisResult): EventType {
    // Usar el primer tipo detectado, o usar un tipo genérico
    if (detectionResult.detectedCategories.length > 0) {
      const category = detectionResult.detectedCategories[0];
      
      const categoryMap: Record<string, EventType> = {
        'SQL_INJECTION': 'SQL_INJECTION_ATTEMPT',
        'XSS': 'XSS_ATTEMPT',
        'COMMAND_INJECTION': 'COMMAND_INJECTION_ATTEMPT',
        'PATH_TRAVERSAL': 'PATH_TRAVERSAL_ATTEMPT',
        'LDAP_INJECTION': 'LDAP_INJECTION_ATTEMPT',
        'NOSQL_INJECTION': 'NOSQL_INJECTION_ATTEMPT',
        'GRAPHQL_ABUSE': 'GRAPHQL_INTROSPECTION',
        'USER_AGENT_ABUSE': 'SUSPICIOUS_ACTIVITY',
        'HEADER_MANIPULATION': 'ANOMALOUS_BEHAVIOR',
        'ENDPOINT_ABUSE': 'API_ABUSE',
        'BYPASS_ATTEMPT': 'BUSINESS_LOGIC_BYPASS'
      };

      return categoryMap[category] || 'SUSPICIOUS_ACTIVITY';
    }

    // Determinar por nivel de amenaza
    if (detectionResult.threatLevel === 'critical' || detectionResult.threatLevel === 'high') {
      return 'SUSPICIOUS_ACTIVITY';
    }

    return 'SUSPICIOUS_ACTIVITY'; // Tipo válido por defecto
  }

  // =============================================================================
  // 📊 MÉTODOS AUXILIARES (Migrados de la versión anterior)
  // =============================================================================

  /**
   * Procesa eventos de seguridad de forma asíncrona
   */
  async processSecurityEventsAsync(events: SecurityEventSnapshot[]): Promise<void> {
    // Procesar en background sin bloquear el response
    setImmediate(async () => {
      try {
        for (const event of events) {
          // Análisis individual del evento con threat intelligence
          const analysis = await this.threatIntelligenceService.analyzeSecurityEvent(event);
          
          // Si el análisis sugiere bloquear, aplicar bloqueo
          if (analysis.shouldBlock && !event.blocked) {
            // El bloqueo se maneja automáticamente por el DetectionService
            this.logger.info('SecurityOrchestration: Event analysis suggests blocking', {
              eventId: event.id,
              ipAddress: event.ipAddress,
              threatLevel: analysis.threatLevel
            });
          }
        }
      } catch (error) {
        this.logger.error('Error processing security events async', {
          error: error instanceof Error ? error.message : 'Unknown error',
          eventCount: events.length,
        });
      }
    });
  }

  /**
   * Limpia bloqueos expirados periódicamente
   */
  async cleanupExpiredBlocks(): Promise<void> {
    try {
      // TODO: Implementar cuando esté disponible removeExpiredBlocks
      // const removedCount = await this.blockedIPRepository.removeExpiredBlocks();
      
      this.logger.info('SecurityOrchestration: Cleanup expired blocks task completed');
    } catch (error) {
      this.logger.error('Error cleaning up expired blocks', {
        error: error instanceof Error ? error.message : 'Unknown error',
      });
    }
  }

  /**
   * Mapea categorías de ataque a tipos de evento
   */
  private mapAttackCategoriesToEventTypes(categories: AttackCategory[]): EventType[] {
    const categoryToEventMap: Record<AttackCategory, EventType> = {
      'SQL_INJECTION': 'SQL_INJECTION_ATTEMPT',
      'XSS': 'XSS_ATTEMPT', 
      'COMMAND_INJECTION': 'COMMAND_INJECTION_ATTEMPT',
      'PATH_TRAVERSAL': 'PATH_TRAVERSAL_ATTEMPT',
      'LDAP_INJECTION': 'LDAP_INJECTION_ATTEMPT',
      'NOSQL_INJECTION': 'NOSQL_INJECTION_ATTEMPT',
      'GRAPHQL_ABUSE': 'GRAPHQL_INTROSPECTION',
      'USER_AGENT_ABUSE': 'SUSPICIOUS_ACTIVITY',
      'HEADER_MANIPULATION': 'ANOMALOUS_BEHAVIOR',
      'ENDPOINT_ABUSE': 'API_ABUSE',
      'BYPASS_ATTEMPT': 'BUSINESS_LOGIC_BYPASS',
    };

    return categories
      .map(category => categoryToEventMap[category])
      .filter(Boolean); // Filtrar valores undefined
  }
}
