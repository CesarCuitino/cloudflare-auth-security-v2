/**
 * 🛡️ SECURITY MODULE - DETECT THREAT USE CASE
 * Caso de uso para detectar amenazas en requests HTTP
 * 
 * @description
 * Detecta amenazas integrando todos los recursos del dominio:
 * - Entidades y Value Objects del dominio
 * - Servicios de dominio especializados
 * - Eventos de dominio para comunicación asíncrona
 * - DELEGACIÓN: La persistencia se maneja en el orquestador
 * 
 * @architecture Clean Architecture - Application Use Case
 * @principles DDD, CQRS, Domain Events, Security-First
 * 
 * @improvements 
 * ✅ REFACTORIZADO para usar completamente la lógica del dominio:
 * - RiskAssessmentDomainService para evaluación de riesgo y determinación de acciones
 * - ThreatAnalysisDomainService para análisis contextual y priorización
 * - SecurityEventEntity con métodos de dominio para decisiones de seguridad
 * - Eliminación de lógica de negocio duplicada en la capa de aplicación
 * 
 * @usage
 * // Llamado desde SecurityOrchestrationService:
 * const result = await this.detectThreatUseCase.execute(requestDto);
 * await this.securityEventRepository.save(result.domainEvent.data);
 */

import type { SecurityAnalysisResult, EventType, ThreatLevel, AttackCategory } from '../../domain/types';
import type { 
  ISecurityDetectionService,  // ✅ CORRECTO: Interfaz del dominio
  IThreatIntelligenceService,
  IThreatIntelligenceRepository
} from '../../domain/interfaces';

// ===== IMPORTACIONES DEL DOMINIO =====
import { 
  SecurityEventEntity, 
  DomainSecurityEventFactory,
  ThreatIndicatorEntity,
  type SecurityEventSnapshot 
} from '../../domain/entities';
import { 
  IPAddress, 
  ThreatScore, 
  SecurityFingerprint 
} from '../../domain/value-objects';
import { 
  ThreatDetectedEvent,
  RiskEscalationDetectedEvent,
  CriticalSecurityPatternsDetectedEvent 
} from '../../domain/events';
import { 
  IDomainEventDispatcher 
} from '@/shared/domain/domain-event-dispatcher';

// ===== SERVICIOS DE DOMINIO =====
import { 
  RiskAssessmentDomainService,
  ThreatAnalysisDomainService 
} from '../../domain/services/risk-assessment.domain-service';

// ===== CONSTANTES DEL DOMINIO =====
import { ATTACK_CATEGORIES } from '../../domain/constants/security.constants';

// ===== IMPORTACIONES DE ERRORES DE DOMINIO =====
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export interface DetectThreatRequestDto {
  method: string;
  endpoint: string;
  payload?: string;
  headers: Record<string, string>;
  userAgent: string;
  ipAddress: string;
  sessionData?: {
    sessionId?: string;
    userId?: string;
  };
}

export interface DetectThreatResponseDto {
  threatDetected: boolean;
  threatAnalysis: SecurityAnalysisResult;
  processingTime: number;
  recommendedActions: string[];
  correlationId: string; // ✅ Para trazabilidad
  securityEventSnapshot?: SecurityEventSnapshot; // ✅ Snapshot para orquestador (sin persistir aquí)
}

export class DetectThreatUseCase {
  
  constructor(
    private securityDetectionService: ISecurityDetectionService,
    private threatIntelligenceService: IThreatIntelligenceService,
    private threatIntelligenceRepository: IThreatIntelligenceRepository,
    private domainEventDispatcher: IDomainEventDispatcher
  ) {}

  /**
   * Ejecuta la detección de amenazas para un request
   * 
   * @description
   * REFACTORIZADO para aprovechar completamente los recursos del dominio:
   * 1. Crea Value Objects del dominio para validación
   * 2. Usa servicios de detección e inteligencia
   * 3. Genera entidad SecurityEvent para auditoría
   * 4. Dispara eventos de dominio para comunicación asíncrona
   * 5. Persiste el evento usando repositorio del dominio
   * 6. Usa servicios de dominio para lógica de negocio
   */
  async execute(request: DetectThreatRequestDto): Promise<DetectThreatResponseDto> {
    const startTime = Date.now();
    
    try {
      const correlationId = this.generateCorrelationId();

      // ===== 1. VALIDAR DATOS DE ENTRADA =====
      if (!request.ipAddress || !request.method || !request.endpoint) {
        throw DomainError.create(ERROR_CODES.INVALID_REQUEST_DATA, { request });
      }

      // ===== 2. CREAR VALUE OBJECTS DEL DOMINIO =====
      let ipAddress: IPAddress;
      try {
        ipAddress = new IPAddress(request.ipAddress);
      } catch (error) {
        throw DomainError.create(ERROR_CODES.INVALID_IP_ADDRESS, { 
          ipAddress: request.ipAddress, 
          error: error instanceof Error ? error.message : 'Unknown error' 
        });
      }

      const userAgentFingerprint = request.userAgent 
        ? new SecurityFingerprint(this.hashUserAgent(request.userAgent))
        : undefined;

      // ===== 2. EJECUTAR DETECCIÓN DE AMENAZAS =====
      let threatAnalysis: SecurityAnalysisResult;
      try {
        threatAnalysis = await this.securityDetectionService.detectThreats(request);
      } catch (error) {
        throw DomainError.create(ERROR_CODES.THREAT_DETECTION_FAILED, { 
          request, 
          correlationId,
          error: error instanceof Error ? error.message : 'Unknown error' 
        });
      }

      // ===== 3. ENRIQUECER CON THREAT INTELLIGENCE =====
      let enrichedAnalysis: SecurityAnalysisResult;
      try {
        enrichedAnalysis = await this.enrichWithThreatIntelligence(
          threatAnalysis, 
          ipAddress.getValue(),
          correlationId
        );

        // ===== NUEVO: ANÁLISIS CONTEXTUAL USANDO SERVICIOS DE DOMINIO =====
        const contextAnalysis = ThreatAnalysisDomainService.analyzeRequestContext({
          method: request.method,
          endpoint: request.endpoint,
          headers: request.headers,
          payload: request.payload,
          userAgent: request.userAgent
        });

        // Enriquecer análisis con factores contextuales
        if (contextAnalysis.riskScore > 0) {
          enrichedAnalysis = {
            ...enrichedAnalysis,
            riskScore: Math.min(100, enrichedAnalysis.riskScore + contextAnalysis.riskScore),
            metadata: {
              ...enrichedAnalysis.metadata,
              contextualFactors: contextAnalysis.factors,
              contextualRiskBoost: contextAnalysis.riskScore
            }
          };

          // Recalcular nivel de amenaza con el nuevo score
          enrichedAnalysis.threatLevel = RiskAssessmentDomainService.determineThreatLevel(
            enrichedAnalysis.riskScore
          );
        }
      } catch (error) {
        throw DomainError.create(ERROR_CODES.THREAT_INTELLIGENCE_ERROR, { 
          request, 
          correlationId,
          error: error instanceof Error ? error.message : 'Unknown error' 
        });
      }

      // ===== 4. CREAR ENTIDAD DE EVENTO DE SEGURIDAD =====
      let securityEvent: SecurityEventEntity;
      try {
        securityEvent = this.createSecurityEventEntity(
          request,
          enrichedAnalysis,
          ipAddress,
          userAgentFingerprint,
          correlationId
        );
      } catch (error) {
        throw DomainError.create(ERROR_CODES.SECURITY_EVENT_CREATION_FAILED, { 
          request, 
          correlationId,
          error: error instanceof Error ? error.message : 'Unknown error' 
        });
      }

      // ===== 5. DETERMINAR ACCIONES USANDO DOMINIO =====
      const recommendedActions = this.determineRecommendedActionsUsingDomain(
        enrichedAnalysis,
        securityEvent
      );

      // ===== 6. DISPARAR EVENTOS DE DOMINIO =====
      try {
        await this.dispatchDomainEvents(securityEvent, enrichedAnalysis, correlationId);
      } catch (error) {
        throw DomainError.create(ERROR_CODES.DOMAIN_EVENT_DISPATCH_FAILED, { 
          request, 
          correlationId,
          securityEventId: securityEvent.id.value,
          error: error instanceof Error ? error.message : 'Unknown error' 
        });
      }

      const processingTime = Date.now() - startTime;

      return {
        threatDetected: enrichedAnalysis.detectedCategories.length > 0,
        threatAnalysis: enrichedAnalysis,
        processingTime,
        recommendedActions,
        correlationId,
        securityEventSnapshot: securityEvent.toSnapshot(), // ✅ CORREGIDO: Snapshot para orquestador
      };

    } catch (error) {
      // Si ya es un DomainError, re-lanzarlo
      if (error instanceof DomainError) {
        throw error;
      }

      // Para cualquier otro error inesperado
      throw DomainError.create(ERROR_CODES.SECURITY_UNEXPECTED_ERROR, {
        useCase: 'DetectThreatUseCase',
        request,
        error: error instanceof Error ? error.message : 'Unknown error'
      });
    }
  }

  /**
   * Determina las acciones recomendadas basadas en el análisis de amenazas
   * 
   * @deprecated Mantenido para compatibilidad, usar determineRecommendedActionsUsingDomain
   */
  private determineRecommendedActions(threatAnalysis: SecurityAnalysisResult): string[] {
    const actions: string[] = [];

    if (threatAnalysis.shouldBlock) {
      actions.push('block_request');
      actions.push('block_ip_address');
      actions.push('alert_security_team');
    } else if (threatAnalysis.threatLevel === 'high') {
      actions.push('enhanced_monitoring');
      actions.push('require_additional_verification');
    } else if (threatAnalysis.threatLevel === 'medium') {
      actions.push('log_for_analysis');
      actions.push('monitor_future_requests');
    } else if (threatAnalysis.detectedCategories.length > 0) {
      actions.push('log_suspicious_activity');
    } else {
      actions.push('allow_request');
    }

    // Acciones específicas por tipo de ataque
    const attackTypes = threatAnalysis.metadata?.attackTypes || [];
    
    if (attackTypes.includes('SQL_INJECTION_ATTEMPT')) {
      actions.push('review_database_security');
    }

    if (attackTypes.includes('XSS_ATTEMPT')) {
      actions.push('review_input_sanitization');
    }

    if (attackTypes.includes('BRUTE_FORCE_ATTEMPT')) {
      actions.push('implement_rate_limiting');
    }

    return [...new Set(actions)]; // Remove duplicates
  }

  // ===== MÉTODOS DEL DOMINIO =====

  /**
   * Genera un ID de correlación único para trazabilidad
   */
  private generateCorrelationId(): string {
    try {
      return `threat-detection-${Date.now()}-${Math.random().toString(36).substring(2, 15)}`;
    } catch (error) {
      throw DomainError.create(ERROR_CODES.CORRELATION_ID_GENERATION_FAILED, {
        error: error instanceof Error ? error.message : 'Unknown error'
      });
    }
  }

  /**
   * Genera hash del User-Agent para fingerprinting
   */
  private hashUserAgent(userAgent: string): string {
    // Implementación simple de hash para el ejemplo
    let hash = 0;
    for (let i = 0; i < userAgent.length; i++) {
      const char = userAgent.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convertir a entero de 32 bits
    }
    return Math.abs(hash).toString(36);
  }

  /**
   * Enriquece el análisis con threat intelligence usando entidades de dominio
   */
  private async enrichWithThreatIntelligence(
    threatAnalysis: SecurityAnalysisResult,
    ipAddress: string,
    correlationId: string
  ): Promise<SecurityAnalysisResult> {
    try {
      // ===== NUEVO: CORRELACIONAR CON THREAT INDICATORS USANDO ENTIDADES DE DOMINIO =====
      
      // 1. Buscar indicadores relacionados con la IP
      const ipIndicators = await this.threatIntelligenceRepository.findRelatedIndicators(
        ipAddress, 'ip'
      );

      // 2. Buscar indicadores relacionados con categorías detectadas
      const categoryIndicators = await Promise.all(
        threatAnalysis.detectedCategories.map(category =>
          this.threatIntelligenceRepository.findRelatedIndicators(category, 'pattern')
        )
      );

      const allIndicators = [
        ...ipIndicators,
        ...categoryIndicators.flat()
      ];

      // 3. Si hay indicadores, enriquecer análisis usando entidades de dominio
      let threatIntelligenceBoost = 0;
      let additionalRecommendations: string[] = [];
      let additionalCategories: AttackCategory[] = [];

      if (allIndicators.length > 0) {
        // Transformar indicadores al formato requerido por el servicio de dominio
        const indicatorsForBoost = allIndicators.map(indicator => ({
          confidence: indicator.confidence,
          severity: indicator.threatLevel as 'low' | 'medium' | 'high' | 'critical'
        }));

        // Usar servicio de dominio para calcular boost de threat intelligence
        threatIntelligenceBoost = RiskAssessmentDomainService.calculateThreatIntelligenceBoost(
          indicatorsForBoost
        );

        // Procesar cada indicador usando la entidad de dominio
        for (const indicatorSnapshot of allIndicators) {
          const indicator = ThreatIndicatorEntity.fromSnapshot(indicatorSnapshot);
          
          // Verificar si el indicador está activo y no ha expirado
          if (indicator.isActive && !indicator.isExpired) {
            // Agregar categorías basadas en el tipo de indicador
            if (indicator.toSnapshot().type === 'ip' && indicator.toSnapshot().threatLevel === 'critical') {
              additionalCategories.push('ENDPOINT_ABUSE'); // Usar categoría válida
              additionalRecommendations.push('IP found in critical threat intelligence feeds');
            }
            
            // Agregar recomendaciones basadas en el nivel de amenaza del indicador
            if (indicator.toSnapshot().threatLevel === 'high' || indicator.toSnapshot().threatLevel === 'critical') {
              additionalRecommendations.push(`High-confidence threat indicator: ${indicator.toSnapshot().description}`);
            }
          }
        }
      }

      // 4. Analizar patrones de seguridad adicionales usando threat intelligence service
      const additionalAnalysis = await this.threatIntelligenceService.analyzeSecurityEvent({
        id: correlationId,
        eventType: 'THREAT_DETECTION' as EventType,
        eventCategory: 'SECURITY',
        outcome: threatAnalysis.shouldBlock ? 'BLOCKED' : 'MITIGATED',
        ipAddress,
        userAgent: '',
        url: '',
        endpoint: '',
        method: '',
        headersSensitiveCount: 0,
        isBot: false,
        isMobile: false,
        isTablet: false,
        isDesktop: false,
        isSmartTV: false,
        isConsole: false,
        isWearable: false,
        isXR: false,
        isEmbedded: false,
        connectionType: 'direct',
        isAnonymized: false,
        networkConfidence: 0,
        threatLevel: threatAnalysis.threatLevel,
        riskScore: threatAnalysis.riskScore,
        suspicious: threatAnalysis.detectedCategories.length > 0,
        blocked: threatAnalysis.shouldBlock,
        confidenceScore: threatAnalysis.confidenceScore,
        createdAt: new Date(),
      });

      // 5. Combinar análisis original con threat intelligence enriquecido
      const enhancedRiskScore = Math.min(100, 
        Math.max(threatAnalysis.riskScore, additionalAnalysis.riskScore) + threatIntelligenceBoost
      );

      const combinedThreatLevel = RiskAssessmentDomainService.determineThreatLevel(enhancedRiskScore);

      return {
        ...threatAnalysis,
        threatLevel: combinedThreatLevel,
        riskScore: enhancedRiskScore,
        detectedCategories: [
          ...threatAnalysis.detectedCategories,
          ...additionalAnalysis.detectedCategories,
          ...additionalCategories
        ],
        confidenceScore: Math.max(threatAnalysis.confidenceScore, additionalAnalysis.confidenceScore),
        recommendations: [
          ...threatAnalysis.recommendations,
          ...additionalAnalysis.recommendations,
          ...additionalRecommendations
        ],
        shouldBlock: threatAnalysis.shouldBlock || additionalAnalysis.shouldBlock || (enhancedRiskScore >= 85),
        metadata: {
          ...threatAnalysis.metadata,
          threatIntelligenceEnriched: true,
          threatIntelligenceBoost,
          correlatedIndicators: allIndicators.length,
          correlationId,
        }
      };

    } catch (error) {
      // En caso de error con threat intelligence, retornar análisis original
      // No lanzar error ya que es un enriquecimiento opcional
      return {
        ...threatAnalysis,
        metadata: {
          ...threatAnalysis.metadata,
          threatIntelligenceEnriched: false,
          threatIntelligenceError: true,
          correlationId,
        }
      };
    }
  }

  /**
   * Crea entidad SecurityEvent usando el factory del dominio
   */
  private createSecurityEventEntity(
    request: DetectThreatRequestDto,
    analysis: SecurityAnalysisResult,
    ipAddress: IPAddress,
    userAgentFingerprint: SecurityFingerprint | undefined,
    correlationId: string
  ): SecurityEventEntity {
    
    // Usar tipos correctos del dominio
    const eventType: EventType = analysis.shouldBlock ? 'SUSPICIOUS_ACTIVITY' : 
                                analysis.detectedCategories.length > 0 ? 'ANOMALOUS_BEHAVIOR' : 
                                'FINGERPRINTING_ATTEMPT'; // Eventos de seguridad válidos

    return DomainSecurityEventFactory.createBasicEvent({
      eventType,
      ipAddress,
      endpoint: request.endpoint,
      url: request.endpoint, // En este contexto, endpoint y url son iguales
      method: request.method,
      threatLevel: analysis.threatLevel,
      riskScore: new ThreatScore(analysis.riskScore),
      blocked: analysis.shouldBlock,
      reason: analysis.recommendations.join('; '),
      additionalProps: {
        userAgent: request.userAgent,
        fingerprintHash: userAgentFingerprint,
        sessionId: request.sessionData?.sessionId,
        userId: request.sessionData?.userId,
        confidenceScore: analysis.confidenceScore,
        attackSignature: analysis.detectedCategories.join(','),
        maliciousPattern: analysis.metadata?.detectedPatterns?.join(','),
        headersFingerprint: this.hashHeaders(request.headers),
        requestPayloadHash: request.payload ? this.hashUserAgent(request.payload) : undefined,
        requestPayloadSize: request.payload?.length,
        responseTime: analysis.metadata?.processingTime,
      }
    });
  }

  /**
   * Crea evento de error usando el factory del dominio
   */
  private createErrorSecurityEvent(
    request: DetectThreatRequestDto,
    correlationId: string,
    error: unknown
  ): SecurityEventEntity {
    
    const ipAddress = new IPAddress(request.ipAddress);
    const errorMessage = error instanceof Error ? error.message : 'Unknown error';

    return DomainSecurityEventFactory.createBasicEvent({
      eventType: 'ANOMALOUS_BEHAVIOR', // Usar tipo válido del dominio
      ipAddress,
      endpoint: request.endpoint,
      url: request.endpoint,
      method: request.method,
      threatLevel: 'low',
      riskScore: new ThreatScore(0),
      blocked: false,
      reason: `Detection error: ${errorMessage}`,
      additionalProps: {
        userAgent: request.userAgent,
        sessionId: request.sessionData?.sessionId,
        userId: request.sessionData?.userId,
        maliciousPattern: `ERROR: ${errorMessage}`,
        confidenceScore: 0,
      }
    });
  }

  /**
   * Determina acciones recomendadas usando lógica del dominio
   */
  private determineRecommendedActionsUsingDomain(
    analysis: SecurityAnalysisResult,
    securityEvent: SecurityEventEntity
  ): string[] {
    const actions: string[] = [];

    // ===== USAR SERVICIOS DE DOMINIO PARA DECISIONES =====
    
    // Determinar acción recomendada usando el servicio de dominio
    const recommendedAction = RiskAssessmentDomainService.determineRecommendedAction(
      analysis.riskScore
    );

    // Aplicar la acción recomendada
    switch (recommendedAction) {
      case 'block':
        actions.push('block_request', 'block_ip_address');
        break;
      case 'challenge':
        actions.push('challenge_request', 'verify_human');
        break;
      case 'monitor':
        actions.push('enhanced_monitoring', 'log_for_analysis');
        break;
      case 'allow':
        actions.push('allow_request', 'standard_logging');
        break;
    }

    // ===== USAR MÉTODOS DEL DOMINIO PARA VERIFICACIONES ESPECÍFICAS =====
    
    if (securityEvent.shouldBeBlocked()) {
      actions.push('block_request', 'block_ip_address');
      
      if (securityEvent.isCriticalThreat()) {
        actions.push('alert_security_team', 'immediate_investigation');
      }
    }

    if (securityEvent.isAutomatedRequest()) {
      actions.push('challenge_request', 'verify_human');
    }

    if (securityEvent.hasSuspiciousConnection()) {
      actions.push('enhanced_verification', 'monitor_connection');
    }

    if (securityEvent.isMobileDevice()) {
      actions.push('mobile_specific_security_checks');
    }

    // ===== DETERMINAR PRIORIDAD USANDO SERVICIOS DE DOMINIO =====
    
    const eventTypes = RiskAssessmentDomainService.mapAttackCategoriesToEventTypes(
      analysis.detectedCategories
    );
    
    const priority = ThreatAnalysisDomainService.determinePriority(
      analysis.riskScore,
      analysis.threatLevel,
      eventTypes
    );

    if (priority >= 4) {
      actions.push('high_priority_investigation', 'escalate_to_security_team');
    } else if (priority >= 3) {
      actions.push('medium_priority_review', 'schedule_investigation');
    }

    // Acciones basadas en el nivel de amenaza
    switch (analysis.threatLevel) {
      case 'critical':
        actions.push('emergency_response', 'escalate_to_security_team');
        break;
      case 'high':
        actions.push('enhanced_monitoring', 'require_additional_verification');
        break;
      case 'medium':
        actions.push('log_for_analysis', 'monitor_future_requests');
        break;
      default:
        actions.push('standard_logging');
    }

    // Acciones específicas por categoría de ataque detectada
    for (const category of analysis.detectedCategories) {
      switch (category) {
        case 'SQL_INJECTION':
          actions.push('review_database_security', 'validate_input_sanitization');
          break;
        case 'XSS':
          actions.push('review_output_encoding', 'validate_content_security_policy');
          break;
        case 'COMMAND_INJECTION':
          actions.push('review_command_execution', 'validate_input_filtering');
          break;
        case 'PATH_TRAVERSAL':
          actions.push('review_file_access_controls', 'validate_path_restrictions');
          break;
        case 'ENDPOINT_ABUSE':
          actions.push('analyze_endpoint_patterns', 'consider_api_throttling');
          break;
        case 'USER_AGENT_ABUSE':
          actions.push('implement_user_agent_filtering', 'enhance_bot_detection');
          break;
        case 'HEADER_MANIPULATION':
          actions.push('validate_header_integrity', 'implement_header_sanitization');
          break;
        default:
          actions.push('general_security_review');
      }
    }

    return [...new Set(actions)]; // Eliminar duplicados
  }

  /**
   * Dispara eventos de dominio basados en el análisis
   */
  private async dispatchDomainEvents(
    securityEvent: SecurityEventEntity,
    analysis: SecurityAnalysisResult,
    correlationId: string
  ): Promise<void> {
    try {
      // Evento principal de amenaza detectada
      if (analysis.detectedCategories.length > 0) {
        const threatEvent = new ThreatDetectedEvent(
          securityEvent.id.value,
          securityEvent.ipAddress.getValue(),
          analysis.threatLevel,
          securityEvent.eventType,
          analysis.confidenceScore,
          analysis.recommendations
        );

        this.domainEventDispatcher.publish(threatEvent);
      }

      // Evento de escalación de riesgo si es crítico
      if (analysis.threatLevel === 'critical' || analysis.riskScore >= 90) {
        const escalationEvent = new RiskEscalationDetectedEvent(
          securityEvent.id.value,
          correlationId,
          0, // Riesgo anterior (no disponible en este contexto)
          analysis.riskScore,
          analysis.recommendations,
          [securityEvent.endpoint],
          analysis.shouldBlock
        );

        this.domainEventDispatcher.publish(escalationEvent);
      }

      // Evento de patrones críticos si se detectan múltiples categorías
      if (analysis.detectedCategories.length > 2) {
        const criticalPatternsEvent = new CriticalSecurityPatternsDetectedEvent(
          securityEvent.id.value,
          correlationId,
          analysis.detectedCategories.map(category => ({
            id: `${category}-${Date.now()}`,
            type: category,
            severity: analysis.threatLevel,
            confidence: analysis.confidenceScore,
            affectedEntities: [securityEvent.ipAddress.getValue()],
            riskScore: analysis.riskScore
          })),
          [], // Attack patterns (requeriría análisis adicional)
          analysis.riskScore,
          analysis.recommendations
        );

        this.domainEventDispatcher.publish(criticalPatternsEvent);
      }

      // Los eventos se han disparado exitosamente
      // No es necesario logging ya que los errores se manejan con DomainError

    } catch (error) {
      // En lugar de solo logear, lanzar un error de dominio
      throw DomainError.create(ERROR_CODES.DOMAIN_EVENT_DISPATCH_FAILED, {
        securityEventId: securityEvent.id.value,
        correlationId,
        error: error instanceof Error ? error.message : 'Unknown error'
      });
    }
  }

  // ===== MÉTODOS AUXILIARES =====

  /**
   * Compara dos niveles de amenaza y retorna el mayor
   * @deprecated Usar RiskAssessmentDomainService.determineThreatLevel() en su lugar
   */
  private getHigherThreatLevel(level1: ThreatLevel, level2: ThreatLevel): ThreatLevel {
    // Mantener por compatibilidad, pero recomendar uso del servicio de dominio
    return RiskAssessmentDomainService.determineThreatLevel(
      Math.max(
        this.threatLevelToScore(level1),
        this.threatLevelToScore(level2)
      )
    );
  }

  /**
   * Convierte nivel de amenaza a score numérico
   * @deprecated Método auxiliar para compatibilidad
   */
  private threatLevelToScore(level: ThreatLevel): number {
    const scores = { 'low': 25, 'medium': 50, 'high': 75, 'critical': 90 };
    return scores[level];
  }

  /**
   * Genera hash de headers para fingerprinting
   */
  private hashHeaders(headers: Record<string, string>): string {
    const headerString = Object.keys(headers)
      .sort()
      .map(key => `${key}:${headers[key]}`)
      .join('|');
    
    return this.hashUserAgent(headerString);
  }
}
