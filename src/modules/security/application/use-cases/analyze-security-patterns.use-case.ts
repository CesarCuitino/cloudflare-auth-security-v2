/**
 * 🛡️ SECURITY MODULE - ANALYZE SECURITY PATTERNS USE CASE
 * Caso de uso para analizar patrones de seguridad y anomalías
 * 
 * REFACTORIZADO PARA APROVECHAR MÁXIMO DEL DOMINIO:
 * - Usa entidades del dominio (AttackPatternEntity, SecurityEventEntity)
 * - Implementa interfaces de servicio del dominio (IThreatIntelligenceService)
 * - Aplica value objects para validación (Confidence, ThreatScore, etc.)
 * - Usa repositorios del dominio para persistencia
 * - Aplica servicios de dominio para lógica de negocio compleja
 */

import type { 
  SecurityPatternAnalysis, 
  SecurityFingerprintData,
  ThreatLevel,
  AttackCategory,
  SecurityAnalysisResult,
  TimeRange
} from '../../domain/types';

// ✅ USAR INTERFACES DEL DOMINIO EN LUGAR DE IMPLEMENTACIONES CONCRETAS
import type { 
  IThreatIntelligenceService,
  ISecurityDetectionService
} from '../../domain/interfaces/service.interfaces';

import type { 
  ISecurityEventRepository,
  IAttackPatternRepository,
  IThreatIntelligenceRepository,
  IBlockedIPRepository 
} from '../../domain/interfaces/repository.interfaces';

// ✅ USAR ENTIDADES DEL DOMINIO
import type { 
  SecurityEventSnapshot, 
  AttackPatternSnapshot 
} from '../../domain/entities';

// ✅ USAR VALUE OBJECTS PARA VALIDACIÓN
import { ConfidenceValue } from '../../domain/value-objects/confidence.value-object';
import { ThreatScore } from '../../domain/value-objects/threat-score.vo';

// ✅ USAR SERVICIOS DE DOMINIO PARA LÓGICA COMPLEJA
import { PatternCorrelationDomainService } from '../../domain/services/pattern-correlation.domain-service';
import { RiskAssessmentDomainService } from '../../domain/services/risk-assessment.domain-service';
import { ThreatAnalysisDomainService } from '../../domain/services/risk-assessment.domain-service';

// ✅ USAR EVENTOS DE DOMINIO PARA NOTIFICACIONES
import type { DomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';
import { 
  CriticalSecurityPatternsDetectedEvent,
  ThreatIntelligenceCorrelationEvent,
  SecurityFingerprintsGeneratedEvent,
  RiskEscalationDetectedEvent 
} from '../../domain/events/security.events';

// ✅ INTERFACE PARA LOGGING (ABSTRACCIÓN)
interface ILogger {
  error(message: string, context?: Record<string, any>): void;
  warn(message: string, context?: Record<string, any>): void;
  info(message: string, context?: Record<string, any>): void;
  debug(message: string, context?: Record<string, any>): void;
}

// ✅ MEJORES DTOs QUE REFLEJAN LAS CAPACIDADES DEL DOMINIO
export interface AnalyzeSecurityPatternsRequestDto {
  timeRange: TimeRange;
  analysisType: 'anomaly_detection' | 'pattern_recognition' | 'comprehensive';
  targetScope?: {
    ipAddresses?: string[];
    endpoints?: string[];
    attackTypes?: AttackCategory[];
    threatLevels?: ThreatLevel[];
  };
  options?: {
    includeFingerprints?: boolean;
    minConfidenceThreshold?: number; // Se validará con ConfidenceValue VO
    maxResults?: number;
    enableThreatIntelligence?: boolean;
    correlateWithExistingPatterns?: boolean;
    generateSecurityAlerts?: boolean;
  };
}

// ✅ RESPUESTA MEJORADA CON ENTIDADES TIPADAS
export interface AnalyzeSecurityPatternsResponseDto {
  patternAnalysis: SecurityPatternAnalysis;
  attackPatterns: AttackPatternSnapshot[]; // Entidades del dominio
  anomalies: Array<{
    id: string;
    type: AttackCategory;
    description: string;
    severity: ThreatLevel;
    confidence: number;
    affectedEntities: string[];
    recommendedActions: string[];
    riskScore: number;
    threatIntelligenceMatches?: number;
  }>;
  fingerprints: SecurityFingerprintData[];
  threatIntelligenceInsights?: {
    correlatedIndicators: number;
    riskEscalations: number;
    newIndicatorsGenerated: number;
  };
  summary: {
    totalEventsAnalyzed: number;
    threatsIdentified: number;
    patternsDetected: number;
    anomaliesFound: number;
    processingTime: number;
    overallRiskScore: number;
    confidenceLevel: 'low' | 'medium' | 'high';
  };
}

/**
 * ✅ CASO DE USO REFACTORIZADO PARA APROVECHAR MÁXIMO DEL DOMINIO
 * 
 * MEJORAS IMPLEMENTADAS:
 * - Usa IThreatIntelligenceService en lugar de implementación concreta
 * - Aplica repositorios del dominio para acceso a datos
 * - Usa value objects para validación y tipado seguro
 * - Implementa servicios de dominio para lógica compleja
 * - Genera eventos de dominio para notificaciones
 * - Aplica principios SOLID y arquitectura limpia
 */
export class AnalyzeSecurityPatternsUseCase {
  
  constructor(
    private readonly threatIntelligenceService: IThreatIntelligenceService,
    private readonly securityDetectionService: ISecurityDetectionService,
    private readonly securityEventRepository: ISecurityEventRepository,
    private readonly attackPatternRepository: IAttackPatternRepository,
    private readonly threatIntelligenceRepository: IThreatIntelligenceRepository,
    private readonly blockedIPRepository: IBlockedIPRepository,
    private readonly domainEventDispatcher: DomainEventDispatcher,
    private readonly logger: ILogger
  ) {}

  /**
   * ✅ EJECUTA EL ANÁLISIS USANDO MÁXIMO DEL DOMINIO
   */
  async execute(request: AnalyzeSecurityPatternsRequestDto): Promise<AnalyzeSecurityPatternsResponseDto> {
    const startTime = Date.now();

    try {
      // ✅ VALIDAR REQUEST CON VALUE OBJECTS
      this.validateRequest(request);

      this.logger.debug('Starting enhanced security pattern analysis', {
        timeRange: request.timeRange,
        analysisType: request.analysisType,
        targetScope: request.targetScope,
        enabledFeatures: this.getEnabledFeatures(request.options),
      });

      // ✅ OBTENER EVENTOS DEL REPOSITORIO DEL DOMINIO PRIMERO
      const events = await this.getFilteredEvents(request);

      // ✅ USAR SERVICIO DE DOMINIO PARA ANÁLISIS DE PATRONES CON CORRELACIÓN
      const threatIndicators = request.options?.enableThreatIntelligence 
        ? await this.getThreatIndicatorsForEvents(events)
        : [];

      const patternAnalysis = request.options?.correlateWithExistingPatterns
        ? this.buildPatternAnalysisUsingDomainCorrelation(events, request.timeRange, threatIndicators)
        : await this.threatIntelligenceService.analyzePatterns(
            request.timeRange.start,
            request.timeRange.end,
            {
              analysisType: request.analysisType,
              targetScope: request.targetScope,
              minConfidenceThreshold: request.options?.minConfidenceThreshold,
            }
          );

      // ✅ IDENTIFICAR PATRONES USANDO SERVICIO DE DOMINIO
      const attackPatterns = await this.threatIntelligenceService.identifyAttackPatterns(events);

      // ✅ DETECTAR ANOMALÍAS CON LÓGICA MEJORADA DEL DOMINIO
      const anomalies = await this.detectAdvancedAnomalies(
        patternAnalysis, 
        attackPatterns, 
        events, 
        request
      );

      // ✅ EXTRAER FINGERPRINTS SI SE SOLICITA
      const fingerprints = request.options?.includeFingerprints 
        ? await this.extractAdvancedSecurityFingerprints(request, events)
        : [];

      // ✅ OBTENER INSIGHTS DE THREAT INTELLIGENCE SI ESTÁ HABILITADO
      const threatIntelligenceInsights = request.options?.enableThreatIntelligence
        ? await this.getThreatIntelligenceInsights(events, attackPatterns)
        : undefined;

      // ✅ CALCULAR MÉTRICAS USANDO VALUE OBJECTS
      const processingTime = Date.now() - startTime;
      const overallRiskScore = this.calculateOverallRiskScore(anomalies, attackPatterns);
      const confidenceLevel = this.calculateOverallConfidence(
        patternAnalysis.confidenceScore,
        anomalies.length,
        attackPatterns.length
      );

      // ✅ CREAR RESUMEN CON DATOS RICOS DEL DOMINIO
      const summary = {
        totalEventsAnalyzed: patternAnalysis.totalEvents,
        threatsIdentified: patternAnalysis.threatPatterns.length,
        patternsDetected: patternAnalysis.detectedPatterns.length,
        anomaliesFound: anomalies.length,
        processingTime,
        overallRiskScore,
        confidenceLevel,
      };

      // ✅ GENERAR EVENTOS DE DOMINIO PARA CASOS CRÍTICOS
      await this.generateDomainEvents(anomalies, attackPatterns, overallRiskScore);

      this.logger.info('Enhanced security pattern analysis completed', {
        ...summary,
        threatIntelligenceEnabled: !!request.options?.enableThreatIntelligence,
        fingerprintsGenerated: fingerprints.length,
      });

      return {
        patternAnalysis,
        attackPatterns,
        anomalies,
        fingerprints,
        threatIntelligenceInsights,
        summary,
      };

    } catch (error) {
      this.logger.error('Error in enhanced security pattern analysis use case', {
        error: error instanceof Error ? error.message : 'Unknown error',
        timeRange: request.timeRange,
        analysisType: request.analysisType,
      });

      // ✅ RETORNAR RESULTADO SEGURO USANDO DEFAULTS DEL DOMINIO
      return this.createSafeAnalysisResult(request.timeRange, Date.now() - startTime);
    }
  }

  // =====================
  // ✅ MÉTODOS PRIVADOS QUE APROVECHAN EL DOMINIO
  // =====================

  /**
   * ✅ VALIDACIÓN USANDO VALUE OBJECTS DEL DOMINIO
   */
  private validateRequest(request: AnalyzeSecurityPatternsRequestDto): void {
    // Validar que el rango temporal sea válido
    if (request.timeRange.start >= request.timeRange.end) {
      throw new Error('Invalid time range: start date must be before end date');
    }

    // Validar threshold de confianza usando ConfidenceValue
    if (request.options?.minConfidenceThreshold !== undefined) {
      try {
        new ConfidenceValue(request.options.minConfidenceThreshold);
      } catch (error) {
        throw new Error(`Invalid confidence threshold: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Validar que el rango temporal no sea demasiado amplio (max 30 días)
    const timeDiffMs = request.timeRange.end.getTime() - request.timeRange.start.getTime();
    const maxRangeMs = 30 * 24 * 60 * 60 * 1000; // 30 días
    if (timeDiffMs > maxRangeMs) {
      throw new Error('Time range too large: maximum 30 days allowed');
    }
  }

  /**
   * ✅ OBTIENE FEATURES HABILITADAS PARA LOGGING
   */
  private getEnabledFeatures(options?: AnalyzeSecurityPatternsRequestDto['options']): string[] {
    const features: string[] = [];
    if (options?.includeFingerprints) features.push('fingerprints');
    if (options?.enableThreatIntelligence) features.push('threat_intelligence');
    if (options?.correlateWithExistingPatterns) features.push('pattern_correlation');
    if (options?.generateSecurityAlerts) features.push('security_alerts');
    return features;
  }

  /**
   * ✅ OBTIENE INDICADORES DE THREAT INTELLIGENCE PARA EVENTOS
   */
  private async getThreatIndicatorsForEvents(events: SecurityEventSnapshot[]): Promise<any[]> {
    const indicators: any[] = [];
    
    // Obtener indicadores únicos por IP
    const uniqueIPs = [...new Set(events.map(e => e.ipAddress))];
    
    for (const ip of uniqueIPs) {
      try {
        const ipIndicators = await this.threatIntelligenceRepository.findRelatedIndicators(ip, 'ip');
        indicators.push(...ipIndicators);
      } catch (error) {
        // Continuar con otros IPs si falla uno
        this.logger.warn(`Failed to get threat indicators for IP ${ip}`, { error });
      }
    }

    return indicators;
  }

  /**
   * ✅ OBTIENE EVENTOS FILTRADOS USANDO REPOSITORIO DEL DOMINIO
   */
  private async getFilteredEvents(request: AnalyzeSecurityPatternsRequestDto): Promise<SecurityEventSnapshot[]> {
    // Obtener eventos del rango temporal
    const events = await this.securityEventRepository.findByTimeRange(
      request.timeRange.start,
      request.timeRange.end
    );

    // Aplicar filtros del targetScope
    return events.filter(event => {
      // Filtrar por IPs si se especifica
      if (request.targetScope?.ipAddresses?.length) {
        if (!request.targetScope.ipAddresses.includes(event.ipAddress)) {
          return false;
        }
      }

      // Filtrar por endpoints si se especifica
      if (request.targetScope?.endpoints?.length) {
        if (!request.targetScope.endpoints.includes(event.endpoint)) {
          return false;
        }
      }

      // Filtrar por tipos de ataque si se especifica
      if (request.targetScope?.attackTypes?.length) {
        if (!request.targetScope.attackTypes.includes(event.eventType as AttackCategory)) {
          return false;
        }
      }

      // Filtrar por niveles de amenaza si se especifica
      if (request.targetScope?.threatLevels?.length) {
        if (!request.targetScope.threatLevels.includes(event.threatLevel as ThreatLevel)) {
          return false;
        }
      }

      return true;
    });
  }

  /**
   * ✅ CONSTRUYE ANÁLISIS DE PATRONES USANDO CORRELACIÓN DEL DOMINIO
   */
  private buildPatternAnalysisUsingDomainCorrelation(
    events: SecurityEventSnapshot[],
    timeRange: TimeRange,
    threatIndicators: any[] = []
  ): SecurityPatternAnalysis {
    // ✅ USAR PatternCorrelationDomainService para análisis multi-factor
    const correlationInput = {
      events,
      currentPatterns: events.map(e => e.maliciousPattern || e.attackSignature || '').filter(p => p.length > 0),
      threatIndicators,
      timeWindowMs: 1800000, // 30 minutos
    };

    const multiFactorCorrelation = PatternCorrelationDomainService.performMultiFactorCorrelation(correlationInput);

    // Agrupar eventos por tipo para detectar patrones básicos
    const eventsByType = new Map<string, SecurityEventSnapshot[]>();
    events.forEach(event => {
      const existing = eventsByType.get(event.eventType) || [];
      existing.push(event);
      eventsByType.set(event.eventType, existing);
    });

    // Crear patrones detectados enriquecidos con correlación del dominio
    const detectedPatterns = Array.from(eventsByType.entries()).map(([type, typeEvents]) => ({
      id: `pattern_${type}_${Date.now()}`,
      type,
      frequency: typeEvents.length,
      confidence: Math.min(100, typeEvents.length * 10 + multiFactorCorrelation.combinedScore * 0.2),
      attributes: {
        sourceIP: typeEvents.length > 0 ? typeEvents[0].ipAddress : undefined,
        attackTypes: [type],
        endpoints: [...new Set(typeEvents.map(e => e.endpoint))],
        userAgents: [...new Set(typeEvents.map(e => e.userAgent).filter(Boolean))],
        correlationStrength: multiFactorCorrelation.correlationStrength,
        dominantFactor: multiFactorCorrelation.dominantFactor,
      },
    }));

    // Crear patrones de amenaza con scores de correlación
    const threatPatterns = Array.from(eventsByType.entries())
      .filter(([, typeEvents]) => typeEvents.some(e => e.threatLevel && ['high', 'critical'].includes(e.threatLevel)))
      .map(([type, typeEvents]) => ({
        type,
        frequency: typeEvents.length,
        severity: this.getHighestSeverity(typeEvents.map(e => e.threatLevel)),
        confidence: Math.min(100, typeEvents.length * 8 + multiFactorCorrelation.combinedScore * 0.3),
        description: `Threat pattern: ${type} detected ${typeEvents.length} times (correlation: ${multiFactorCorrelation.correlationStrength})`,
      }));

    return {
      timeRange: {
        startDate: timeRange.start,
        endDate: timeRange.end,
      },
      totalEvents: events.length,
      detectedPatterns,
      threatPatterns,
      confidenceScore: multiFactorCorrelation.combinedScore,
    };
  }

  /**
   * ✅ DETECTA ANOMALÍAS AVANZADAS USANDO SERVICIOS DEL DOMINIO
   */
  private async detectAdvancedAnomalies(
    patternAnalysis: SecurityPatternAnalysis,
    attackPatterns: AttackPatternSnapshot[],
    events: SecurityEventSnapshot[],
    request: AnalyzeSecurityPatternsRequestDto
  ) {
    const anomalies: any[] = [];

    // Usar threshold de confianza del request o default
    const minConfidence = request.options?.minConfidenceThreshold || 70;
    const confidenceThreshold = new ConfidenceValue(minConfidence);

    // ✅ USAR PatternCorrelationDomainService para análisis multi-factor
    const threatIndicators = request.options?.enableThreatIntelligence 
      ? await this.getThreatIndicatorsForEvents(events)
      : [];

    const correlationInput = {
      events,
      currentPatterns: events.map(e => e.maliciousPattern || e.attackSignature || '').filter(p => p.length > 0),
      threatIndicators,
      timeWindowMs: 1800000, // 30 minutos
    };

    const multiFactorCorrelation = PatternCorrelationDomainService.performMultiFactorCorrelation(correlationInput);

    // 1. ✅ Detectar anomalías temporales usando servicio de dominio
    if (multiFactorCorrelation.temporalScore >= 70) {
      anomalies.push({
        id: `temporal_anomaly_${Date.now()}`,
        type: 'TEMPORAL_ANOMALY' as AttackCategory,
        description: `Temporal correlation anomaly detected (score: ${multiFactorCorrelation.temporalScore})`,
        severity: multiFactorCorrelation.temporalScore >= 90 ? 'critical' : 'high',
        confidence: multiFactorCorrelation.temporalScore,
        affectedEntities: [...new Set(events.map(e => e.ipAddress))],
        recommendedActions: ['investigate_temporal_patterns', 'analyze_timing_correlations'],
        riskScore: multiFactorCorrelation.temporalScore,
      });
    }

    // 2. ✅ Detectar anomalías espaciales usando servicio de dominio
    if (multiFactorCorrelation.spatialScore >= 70) {
      anomalies.push({
        id: `spatial_anomaly_${Date.now()}`,
        type: 'SPATIAL_ANOMALY' as AttackCategory,
        description: `Spatial correlation anomaly detected (score: ${multiFactorCorrelation.spatialScore})`,
        severity: multiFactorCorrelation.spatialScore >= 90 ? 'critical' : 'high',
        confidence: multiFactorCorrelation.spatialScore,
        affectedEntities: [...new Set(events.map(e => e.ipAddress))],
        recommendedActions: ['investigate_ip_patterns', 'analyze_geographic_correlations'],
        riskScore: multiFactorCorrelation.spatialScore,
      });
    }

    // 3. ✅ Detectar anomalías comportamentales usando servicio de dominio
    if (multiFactorCorrelation.behavioralScore >= 70) {
      anomalies.push({
        id: `behavioral_anomaly_${Date.now()}`,
        type: 'BEHAVIORAL_ANOMALY' as AttackCategory,
        description: `Behavioral correlation anomaly detected (score: ${multiFactorCorrelation.behavioralScore})`,
        severity: multiFactorCorrelation.behavioralScore >= 90 ? 'critical' : 'high',
        confidence: multiFactorCorrelation.behavioralScore,
        affectedEntities: [...new Set(events.map(e => e.ipAddress))],
        recommendedActions: ['investigate_behavior_patterns', 'analyze_attack_sequences'],
        riskScore: multiFactorCorrelation.behavioralScore,
      });
    }

    // 4. ✅ Detectar anomalías de patrones usando servicio de dominio
    if (multiFactorCorrelation.patternScore >= 70) {
      anomalies.push({
        id: `pattern_anomaly_${Date.now()}`,
        type: 'PATTERN_ANOMALY' as AttackCategory,
        description: `Pattern correlation anomaly detected (score: ${multiFactorCorrelation.patternScore})`,
        severity: multiFactorCorrelation.patternScore >= 90 ? 'critical' : 'high',
        confidence: multiFactorCorrelation.patternScore,
        affectedEntities: [...new Set(events.map(e => e.ipAddress))],
        recommendedActions: ['investigate_pattern_correlations', 'analyze_attack_signatures'],
        riskScore: multiFactorCorrelation.patternScore,
        threatIntelligenceMatches: threatIndicators.length,
      });
    }

    // 5. Detectar picos de ataques usando entidades del dominio (mantener lógica específica)
    const attackSpikes = this.detectAttackSpikesFromPatterns(attackPatterns, confidenceThreshold);
    anomalies.push(...attackSpikes);

    // 6. Detectar comportamiento sospechoso de IPs usando repositorios (mantener lógica específica)
    const suspiciousIPs = await this.detectSuspiciousIPsWithRepository(events, confidenceThreshold);
    anomalies.push(...suspiciousIPs);

    // 7. Detectar escalación de ataques (mantener lógica específica)
    const escalationAnomalies = this.detectAttackEscalation(attackPatterns, confidenceThreshold);
    anomalies.push(...escalationAnomalies);

    return anomalies.filter(anomaly => anomaly.confidence >= confidenceThreshold.value);
  }

  /**
   * ✅ EXTRAE FINGERPRINTS AVANZADOS USANDO SERVICIOS DEL DOMINIO
   */
  private async extractAdvancedSecurityFingerprints(
    request: AnalyzeSecurityPatternsRequestDto, 
    events: SecurityEventSnapshot[]
  ): Promise<SecurityFingerprintData[]> {
    const fingerprints: SecurityFingerprintData[] = [];

    // Crear fingerprints de dispositivos únicos
    const deviceFingerprints = this.createDeviceFingerprints(events);
    fingerprints.push(...deviceFingerprints);

    // Crear fingerprints de comportamiento
    const behaviorFingerprints = this.createBehaviorFingerprints(events);
    fingerprints.push(...behaviorFingerprints);

    // Crear fingerprints de red
    const networkFingerprints = await this.createNetworkFingerprints(events);
    fingerprints.push(...networkFingerprints);

    // ✅ Análisis de contexto de riesgo para fingerprints adicionales
    const requestData = {
      method: 'POST', 
      endpoint: '/analyze-patterns',
      headers: {},
      payload: JSON.stringify(request),
      userAgent: events[0]?.userAgent || 'Unknown'
    };

    const contextAnalysis = ThreatAnalysisDomainService.analyzeRequestContext(requestData);
    
    // Si hay factores de riesgo alto, crear fingerprints adicionales
    if (contextAnalysis.riskScore > 50) {
      const riskFingerprint: SecurityFingerprintData = {
        id: `risk_${Date.now()}`,
        type: 'behavior',
        hash: `risk_${contextAnalysis.riskScore}_${contextAnalysis.factors.length}`,
        attributes: {
          riskFactors: contextAnalysis.factors,
          riskScore: contextAnalysis.riskScore,
          analysisTimestamp: new Date().toISOString()
        },
        confidence: Math.min(100, contextAnalysis.riskScore),
        firstSeen: new Date(),
        lastSeen: new Date(),
        occurrences: 1,
        indicators: contextAnalysis.factors,
        mitigationSuggestions: contextAnalysis.factors.map(factor => `Mitigate: ${factor}`)
      };
      fingerprints.push(riskFingerprint);
    }

    return fingerprints;
  }

  /**
   * ✅ OBTIENE INSIGHTS DE THREAT INTELLIGENCE
   */
  private async getThreatIntelligenceInsights(
    events: SecurityEventSnapshot[], 
    attackPatterns: AttackPatternSnapshot[]
  ) {
    // Obtener indicadores correlacionados
    const uniqueIPs = [...new Set(events.map(e => e.ipAddress))];
    let correlatedIndicators = 0;
    
    for (const ip of uniqueIPs) {
      const indicators = await this.threatIntelligenceRepository.findRelatedIndicators(ip, 'ip');
      correlatedIndicators += indicators.length;
    }

    // Detectar escalaciones de riesgo
    const riskEscalations = attackPatterns.filter(p => 
      ['critical', 'high'].includes(p.severity)
    ).length;

    // TODO: Implementar generación de nuevos indicadores
    const newIndicatorsGenerated = 0;

    return {
      correlatedIndicators,
      riskEscalations,
      newIndicatorsGenerated,
    };
  }

  /**
   * ✅ CALCULA SCORE DE RIESGO GENERAL USANDO SERVICIOS DE DOMINIO
   */
  private calculateOverallRiskScore(
    anomalies: any[], 
    attackPatterns: AttackPatternSnapshot[]
  ): number {
    // ✅ USAR RiskAssessmentDomainService para cálculos científicos
    const patternRiskScore = this.calculatePatternRiskScore(attackPatterns);
    const anomalyRiskScore = this.calculateAnomalyRiskScore(anomalies);
    
    // Calcular score combinado usando el servicio de dominio
    const riskInput = {
      patternSeverity: patternRiskScore,
      contextRisk: anomalyRiskScore,
      threatIntelligenceBoost: 0, // Se calcula separadamente
    };

    const combinedRiskScore = RiskAssessmentDomainService.calculateCombinedRiskScore(riskInput);
    return Math.round(combinedRiskScore);
  }

  /**
   * ✅ CALCULA SCORE DE RIESGO POR PATRONES DE ATAQUE
   */
  private calculatePatternRiskScore(attackPatterns: AttackPatternSnapshot[]): number {
    if (attackPatterns.length === 0) return 0;

    let totalRisk = 0;
    const severityWeights = { low: 10, medium: 20, high: 40, critical: 60 };
    
    attackPatterns.forEach(pattern => {
      const severityWeight = severityWeights[pattern.severity as keyof typeof severityWeights] || 0;
      totalRisk += severityWeight;
    });

    // Normalizar a 0-100
    const maxPossibleRisk = attackPatterns.length * 60; // Máximo si todos fueran críticos
    return maxPossibleRisk > 0 ? Math.min(100, (totalRisk / maxPossibleRisk) * 100) : 0;
  }

  /**
   * ✅ CALCULA SCORE DE RIESGO POR ANOMALÍAS
   */
  private calculateAnomalyRiskScore(anomalies: any[]): number {
    if (anomalies.length === 0) return 0;

    let totalRisk = 0;
    const severityWeights = { low: 5, medium: 15, high: 30, critical: 50 };
    
    anomalies.forEach(anomaly => {
      const severityWeight = severityWeights[anomaly.severity as keyof typeof severityWeights] || 0;
      totalRisk += severityWeight;
    });

    // Normalizar a 0-100
    const maxPossibleRisk = anomalies.length * 50; // Máximo si todos fueran críticos
    return maxPossibleRisk > 0 ? Math.min(100, (totalRisk / maxPossibleRisk) * 100) : 0;
  }

  /**
   * ✅ CALCULA CONFIANZA GENERAL USANDO SERVICIOS DE DOMINIO
   */
  private calculateOverallConfidence(
    patternConfidence: number,
    anomaliesCount: number,
    patternsCount: number
  ): 'low' | 'medium' | 'high' {
    // ✅ USAR RiskAssessmentDomainService para cálculo de confianza
    const confidenceLevel = RiskAssessmentDomainService.calculateConfidenceLevel(
      patternConfidence,
      anomaliesCount + patternsCount, // Total de evidencias
      patternsCount // Número de patrones detectados
    );

    // Mapear el resultado del dominio a nuestro formato
    switch (confidenceLevel) {
      case 'very_high':
      case 'high':
        return 'high';
      case 'medium':
        return 'medium';
      default:
        return 'low';
    }
  }

  /**
   * ✅ GENERA EVENTOS DE DOMINIO PARA CASOS CRÍTICOS
   */
  private async generateDomainEvents(
    anomalies: any[], 
    attackPatterns: AttackPatternSnapshot[], 
    overallRiskScore: number
  ): Promise<void> {
    try {
      const analysisId = `analysis_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;
      
      // 1. ✅ EVENTO: Patrones críticos detectados
      const criticalAnomalies = anomalies.filter(a => a.severity === 'critical');
      const criticalPatterns = attackPatterns.filter(p => p.severity === 'critical');

      if (criticalAnomalies.length > 0 || criticalPatterns.length > 0 || overallRiskScore >= 80) {
        const event = new CriticalSecurityPatternsDetectedEvent(
          analysisId,
          analysisId,
          criticalAnomalies,
          criticalPatterns,
          overallRiskScore,
          this.generateRecommendedActions(criticalAnomalies, criticalPatterns, overallRiskScore)
        );

        this.domainEventDispatcher.publish(event);
        
        this.logger.info('🚨 CriticalSecurityPatternsDetected event published', {
          analysisId,
          criticalAnomalies: criticalAnomalies.length,
          criticalPatterns: criticalPatterns.length,
          overallRiskScore,
        });
      }

      // 2. ✅ EVENTO: Correlación de Threat Intelligence
      const threatIntelMatches = anomalies.reduce((sum, a) => sum + (a.threatIntelligenceMatches || 0), 0);
      if (threatIntelMatches > 0) {
        const affectedIPs = [...new Set(anomalies.map(a => a.affectedEntities).flat())];
        const confidenceLevel = this.calculateThreatIntelConfidence(threatIntelMatches, anomalies.length);

        const event = new ThreatIntelligenceCorrelationEvent(
          analysisId,
          `correlation_${analysisId}`,
          threatIntelMatches,
          0, // TODO: Implementar conteo de nuevos indicadores
          affectedIPs,
          confidenceLevel
        );

        this.domainEventDispatcher.publish(event);
        
        this.logger.info('🎯 ThreatIntelligenceCorrelation event published', {
          correlationId: `correlation_${analysisId}`,
          correlatedIndicators: threatIntelMatches,
          affectedIPs: affectedIPs.length,
        });
      }

      // 3. ✅ EVENTO: Fingerprints generados (si hay suficientes datos)
      if (anomalies.length > 5 || attackPatterns.length > 3) {
        const fingerprintTypes = ['device', 'network', 'behavior'];
        const fingerprintCount = anomalies.length + attackPatterns.length;
        const highConfidenceCount = anomalies.filter(a => a.confidence >= 80).length;

        const event = new SecurityFingerprintsGeneratedEvent(
          analysisId,
          analysisId,
          fingerprintTypes,
          fingerprintCount,
          highConfidenceCount,
          { start: new Date(Date.now() - 24 * 60 * 60 * 1000), end: new Date() } // Last 24h
        );

        this.domainEventDispatcher.publish(event);
        
        this.logger.info('📊 SecurityFingerprintsGenerated event published', {
          analysisId,
          fingerprintCount,
          highConfidenceCount,
        });
      }

      // 4. ✅ EVENTO: Escalación de riesgo (comparar con baseline)
      const baselineRiskScore = 30; // TODO: Obtener de configuración o histórico
      if (overallRiskScore > baselineRiskScore + 20) { // Escalación significativa
        const escalationFactors = this.identifyEscalationFactors(anomalies, attackPatterns);
        const affectedAssets = this.extractAffectedAssets(anomalies, attackPatterns);

        const event = new RiskEscalationDetectedEvent(
          analysisId,
          `escalation_${analysisId}`,
          baselineRiskScore,
          overallRiskScore,
          escalationFactors,
          affectedAssets,
          overallRiskScore >= 90 // Requiere acción inmediata si >= 90
        );

        this.domainEventDispatcher.publish(event);
        
        this.logger.warn('⚠️ RiskEscalationDetected event published', {
          escalationId: `escalation_${analysisId}`,
          previousRisk: baselineRiskScore,
          currentRisk: overallRiskScore,
          escalation: overallRiskScore - baselineRiskScore,
          requiresImmediateAction: overallRiskScore >= 90,
        });
      }

    } catch (error) {
      this.logger.error('❌ Error generating domain events', {
        error: error instanceof Error ? error.message : 'Unknown error',
        anomaliesCount: anomalies.length,
        patternsCount: attackPatterns.length,
        overallRiskScore,
      });
      // No re-throw para no afectar el flujo principal del análisis
    }
  }

  /**
   * ✅ GENERA ACCIONES RECOMENDADAS USANDO SERVICIOS DE DOMINIO
   */
  private generateRecommendedActions(
    criticalAnomalies: any[],
    criticalPatterns: AttackPatternSnapshot[],
    overallRiskScore: number
  ): string[] {
    const actions: string[] = [];

    // ✅ USAR RiskAssessmentDomainService para determinar acción recomendada
    const recommendedAction = RiskAssessmentDomainService.determineRecommendedAction(overallRiskScore);
    
    // ✅ USAR RiskAssessmentDomainService para determinar nivel de amenaza
    const threatLevel = RiskAssessmentDomainService.determineThreatLevel(overallRiskScore);

    // ✅ USAR ThreatAnalysisDomainService para determinar prioridad
    const attackTypes = this.extractAttackTypesFromPatterns(criticalPatterns);
    const priority = ThreatAnalysisDomainService.determinePriority(
      overallRiskScore,
      threatLevel,
      attackTypes
    );

    // Acciones basadas en la recomendación del dominio
    switch (recommendedAction) {
      case 'block':
        actions.push('EMERGENCY: Activate incident response protocol immediately');
        actions.push('CONTAINMENT: Implement emergency containment measures');
        break;
      case 'challenge':
        actions.push('URGENT: Enhanced monitoring and alerting required');
        actions.push('PREPARATION: Prepare incident response team for potential escalation');
        break;
      case 'monitor':
        actions.push('MONITOR: Enhanced monitoring recommended');
        break;
      default:
        actions.push('MONITOR: Continue standard monitoring');
    }

    // Acciones específicas por prioridad
    if (priority >= 4) {
      actions.push('HIGH_PRIORITY: Immediate security team notification required');
    } else if (priority >= 3) {
      actions.push('MEDIUM_PRIORITY: Schedule security review within 24 hours');
    }

    // Acciones por anomalías críticas
    if (criticalAnomalies.length > 0) {
      actions.push('IMMEDIATE: Investigate critical anomalies detected');
      actions.push('ESCALATE: Notify security incident response team');
      
      const suspiciousIPs = criticalAnomalies
        .filter(a => a.type === 'SUSPICIOUS_IP')
        .map(a => a.affectedEntities)
        .flat();
      
      if (suspiciousIPs.length > 0) {
        actions.push(`BLOCK: Consider blocking ${suspiciousIPs.length} suspicious IPs`);
      }
    }

    // Acciones por patrones críticos
    if (criticalPatterns.length > 0) {
      actions.push('PATTERN_ANALYSIS: Analyze critical attack patterns for countermeasures');
      
      const coordinatedAttacks = criticalPatterns.filter(p => 
        p.patternType.includes('coordinated') || p.sourceIpCount > 10
      );
      
      if (coordinatedAttacks.length > 0) {
        actions.push('EMERGENCY: Coordinated attack detected - activate DDoS protection');
      }
    }

    return actions.length > 0 ? actions : ['MONITOR: Continue monitoring for emerging threats'];
  }

  /**
   * ✅ EXTRAE TIPOS DE ATAQUE DE PATRONES
   */
  private extractAttackTypesFromPatterns(patterns: AttackPatternSnapshot[]): any[] {
    // ✅ USAR RiskAssessmentDomainService para mapear categorías a tipos de evento
    const attackCategories = patterns.map(p => p.patternType).filter(Boolean);
    
    // Mapear los tipos de patrón a categorías de ataque conocidas
    const mappedCategories = attackCategories.map(type => {
      if (type.includes('injection') || type.includes('sql')) return 'SQL_INJECTION';
      if (type.includes('xss') || type.includes('script')) return 'XSS';
      if (type.includes('traversal') || type.includes('path')) return 'PATH_TRAVERSAL';
      if (type.includes('command')) return 'COMMAND_INJECTION';
      return 'ENDPOINT_ABUSE';
    });

    return RiskAssessmentDomainService.mapAttackCategoriesToEventTypes(mappedCategories as any[]);
  }

  /**
   * ✅ CALCULA NIVEL DE CONFIANZA DE THREAT INTELLIGENCE
   */
  private calculateThreatIntelConfidence(
    matches: number, 
    totalAnomalies: number
  ): 'low' | 'medium' | 'high' {
    const ratio = matches / totalAnomalies;
    
    if (ratio >= 0.7) return 'high';
    if (ratio >= 0.4) return 'medium';
    return 'low';
  }

  /**
   * ✅ IDENTIFICA FACTORES DE ESCALACIÓN
   */
  private identifyEscalationFactors(
    anomalies: any[],
    attackPatterns: AttackPatternSnapshot[]
  ): string[] {
    const factors: string[] = [];

    // Factores de anomalías
    const criticalAnomalies = anomalies.filter(a => a.severity === 'critical').length;
    if (criticalAnomalies > 3) {
      factors.push(`MULTIPLE_CRITICAL_ANOMALIES: ${criticalAnomalies} detected`);
    }

    const highConfidenceAnomalies = anomalies.filter(a => a.confidence >= 90).length;
    if (highConfidenceAnomalies > 2) {
      factors.push(`HIGH_CONFIDENCE_DETECTIONS: ${highConfidenceAnomalies} high-confidence anomalies`);
    }

    // Factores de patrones
    const distributedAttacks = attackPatterns.filter(p => p.sourceIpCount > 5).length;
    if (distributedAttacks > 0) {
      factors.push(`DISTRIBUTED_ATTACKS: ${distributedAttacks} patterns with multiple source IPs`);
    }

    const highVolumeAttacks = attackPatterns.filter(p => p.requestCount > 1000).length;
    if (highVolumeAttacks > 0) {
      factors.push(`HIGH_VOLUME_ATTACKS: ${highVolumeAttacks} high-volume attack patterns`);
    }

    return factors.length > 0 ? factors : ['GENERAL_THREAT_INCREASE'];
  }

  /**
   * ✅ EXTRAE ASSETS AFECTADOS
   */
  private extractAffectedAssets(
    anomalies: any[],
    attackPatterns: AttackPatternSnapshot[]
  ): string[] {
    const assets = new Set<string>();

    // Assets de anomalías
    anomalies.forEach(anomaly => {
      anomaly.affectedEntities?.forEach((entity: string) => assets.add(entity));
    });

    // Endpoints de patrones
    attackPatterns.forEach(pattern => {
      pattern.targetEndpoints.forEach(endpoint => assets.add(endpoint));
    });

    return Array.from(assets);
  }

  /**
   * ✅ CREA RESULTADO SEGURO EN CASO DE ERROR
   */
  private createSafeAnalysisResult(
    timeRange: TimeRange, 
    processingTime: number
  ): AnalyzeSecurityPatternsResponseDto {
    return {
      patternAnalysis: {
        timeRange: {
          startDate: timeRange.start,
          endDate: timeRange.end,
        },
        totalEvents: 0,
        detectedPatterns: [],
        threatPatterns: [],
        confidenceScore: 0,
      },
      attackPatterns: [],
      anomalies: [],
      fingerprints: [],
      summary: {
        totalEventsAnalyzed: 0,
        threatsIdentified: 0,
        patternsDetected: 0,
        anomaliesFound: 0,
        processingTime,
        overallRiskScore: 0,
        confidenceLevel: 'low',
      },
    };
  }

  // =====================
  // ✅ MÉTODOS AUXILIARES DEL DOMINIO
  // =====================

  /**
   * Obtiene la severidad más alta de una lista
   */
  private getHighestSeverity(severities: (string | null | undefined)[]): ThreatLevel {
    const validSeverities = severities.filter(Boolean) as string[];
    if (validSeverities.includes('critical')) return 'critical';
    if (validSeverities.includes('high')) return 'high';
    if (validSeverities.includes('medium')) return 'medium';
    return 'low';
  }

  /**
   * Detecta picos de ataques desde patrones de ataque
   */
  private detectAttackSpikesFromPatterns(
    patterns: AttackPatternSnapshot[], 
    confidenceThreshold: ConfidenceValue
  ): any[] {
    const spikes: any[] = [];

    patterns.forEach(pattern => {
      // Detectar si el patrón indica un pico de ataque
      if (pattern.peakRequestsPerMinute && pattern.peakRequestsPerMinute > 100) {
        spikes.push({
          id: `spike_${pattern.id}`,
          type: 'ATTACK_SPIKE' as AttackCategory,
          description: `Attack spike detected: ${pattern.peakRequestsPerMinute} requests/min`,
          severity: pattern.peakRequestsPerMinute > 500 ? 'critical' : 'high',
          confidence: Math.min(95, (pattern.peakRequestsPerMinute / 100) * 10),
          affectedEntities: [`pattern_${pattern.id}`],
          recommendedActions: [
            'investigate_attack_source',
            'implement_rate_limiting',
            'alert_security_team',
          ],
          riskScore: Math.min(100, pattern.peakRequestsPerMinute / 10),
        });
      }
    });

    return spikes;
  }

  /**
   * Detecta patrones inusuales con threat intelligence
   */
  private async detectUnusualPatternsWithThreatIntel(
    patternAnalysis: SecurityPatternAnalysis,
    events: SecurityEventSnapshot[],
    confidenceThreshold: ConfidenceValue
  ): Promise<any[]> {
    const unusualPatterns: any[] = [];

    // ✅ USAR PatternCorrelationDomainService para análisis más robusto
    const correlationInput = {
      events,
      currentPatterns: events.map(e => e.maliciousPattern || e.attackSignature || '').filter(p => p.length > 0),
      threatIndicators: [],
      timeWindowMs: 1800000,
    };

    const patternCorrelation = PatternCorrelationDomainService.analyzePatternCorrelation(events);
    
    if (patternCorrelation >= 70) {
      unusualPatterns.push({
        id: `unusual_correlation_${Date.now()}`,
        type: 'UNUSUAL_PATTERN' as AttackCategory,
        description: `Unusual pattern correlation detected (score: ${patternCorrelation})`,
        severity: patternCorrelation >= 90 ? 'critical' : 'high',
        confidence: patternCorrelation,
        affectedEntities: [...new Set(events.map(e => e.ipAddress))],
        recommendedActions: [
          'analyze_pattern_correlations',
          'review_security_controls',
          'monitor_pattern_evolution',
        ],
        riskScore: patternCorrelation,
      });
    }

    return unusualPatterns;
  }

  /**
   * Detecta IPs sospechosas usando repositorio
   */
  private async detectSuspiciousIPsWithRepository(
    events: SecurityEventSnapshot[],
    confidenceThreshold: ConfidenceValue
  ): Promise<any[]> {
    const suspiciousIPs: any[] = [];

    // Agrupar eventos por IP
    const eventsByIP = new Map<string, SecurityEventSnapshot[]>();
    events.forEach(event => {
      const existing = eventsByIP.get(event.ipAddress) || [];
      existing.push(event);
      eventsByIP.set(event.ipAddress, existing);
    });

    // Verificar cada IP
    for (const [ip, ipEvents] of eventsByIP) {
      // Verificar si está en la lista de IPs bloqueadas
      const blockedIP = await this.blockedIPRepository.findByIpAddress(ip);
      
      if (blockedIP || ipEvents.length > 10) {
        suspiciousIPs.push({
          id: `suspicious_ip_${ip}_${Date.now()}`,
          type: 'SUSPICIOUS_IP' as AttackCategory,
          description: `Suspicious IP behavior detected: ${ip}`,
          severity: blockedIP ? 'critical' : 'high',
          confidence: blockedIP ? 95 : Math.min(90, ipEvents.length * 5),
          affectedEntities: [ip],
          recommendedActions: [
            'block_ip_address',
            'investigate_ip_reputation',
            'analyze_attack_timeline',
          ],
          riskScore: blockedIP ? 90 : Math.min(100, ipEvents.length * 3),
          threatIntelligenceMatches: blockedIP ? 1 : 0,
        });
      }
    }

    return suspiciousIPs;
  }

  /**
   * Detecta escalación de ataques
   */
  private detectAttackEscalation(
    patterns: AttackPatternSnapshot[],
    confidenceThreshold: ConfidenceValue
  ): any[] {
    const escalations: any[] = [];

    // Buscar patrones que indiquen escalación
    const escalationPatterns = patterns.filter(p => 
      p.patternType.includes('escalation') || 
      p.patternType.includes('privilege') ||
      p.severity === 'critical'
    );

    escalationPatterns.forEach(pattern => {
      escalations.push({
        id: `escalation_${pattern.id}`,
        type: 'ESCALATION' as AttackCategory,
        description: `Attack escalation detected in pattern: ${pattern.patternName}`,
        severity: 'critical' as ThreatLevel,
        confidence: 85,
        affectedEntities: [`pattern_${pattern.id}`],
        recommendedActions: [
          'immediate_investigation',
          'escalate_to_security_team',
          'implement_emergency_blocks',
        ],
        riskScore: 85,
      });
    });

    return escalations;
  }

  /**
   * Crea fingerprints de dispositivos
   */
  private createDeviceFingerprints(events: SecurityEventSnapshot[]): SecurityFingerprintData[] {
    const fingerprints: SecurityFingerprintData[] = [];
    const deviceMap = new Map<string, SecurityEventSnapshot[]>();

    events.forEach(event => {
      if (event.userAgent) {
        const existing = deviceMap.get(event.userAgent) || [];
        existing.push(event);
        deviceMap.set(event.userAgent, existing);
      }
    });

    deviceMap.forEach((deviceEvents, userAgent) => {
      if (deviceEvents.length > 1) {
        fingerprints.push({
          id: `device_${userAgent.substring(0, 20).replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}`,
          type: 'device',
          hash: this.hashString(userAgent),
          attributes: {
            userAgent,
            eventCount: deviceEvents.length,
            uniqueIPs: [...new Set(deviceEvents.map(e => e.ipAddress))].length,
            endpoints: [...new Set(deviceEvents.map(e => e.endpoint))],
          },
          confidence: Math.min(100, deviceEvents.length * 10),
          firstSeen: new Date(Math.min(...deviceEvents.map(e => e.createdAt.getTime()))),
          lastSeen: new Date(Math.max(...deviceEvents.map(e => e.createdAt.getTime()))),
          occurrences: deviceEvents.length,
          indicators: ['user_agent_pattern'],
          mitigationSuggestions: ['monitor_device_behavior', 'implement_device_blocking'],
        });
      }
    });

    return fingerprints;
  }

  /**
   * Crea fingerprints de comportamiento
   */
  private createBehaviorFingerprints(events: SecurityEventSnapshot[]): SecurityFingerprintData[] {
    const fingerprints: SecurityFingerprintData[] = [];
    
    // Agrupar por patrones de comportamiento temporal
    const behaviorPatterns = this.analyzeBehaviorPatterns(events);
    
    behaviorPatterns.forEach(pattern => {
      fingerprints.push({
        id: `behavior_${pattern.type}_${Date.now()}`,
        type: 'behavior',
        hash: this.hashString(pattern.signature),
        attributes: pattern.attributes,
        confidence: pattern.confidence,
        firstSeen: pattern.firstSeen,
        lastSeen: pattern.lastSeen,
        occurrences: pattern.occurrences,
        indicators: ['temporal_pattern', 'behavior_analysis'],
        mitigationSuggestions: ['implement_behavior_blocking', 'enhance_monitoring'],
      });
    });

    return fingerprints;
  }

  /**
   * Crea fingerprints de red
   */
  private async createNetworkFingerprints(events: SecurityEventSnapshot[]): Promise<SecurityFingerprintData[]> {
    const fingerprints: SecurityFingerprintData[] = [];
    const networkMap = new Map<string, SecurityEventSnapshot[]>();

    // Agrupar por red (usando los primeros 3 octetos de la IP)
    events.forEach(event => {
      const networkPrefix = event.ipAddress.split('.').slice(0, 3).join('.');
      const existing = networkMap.get(networkPrefix) || [];
      existing.push(event);
      networkMap.set(networkPrefix, existing);
    });

    for (const [network, networkEvents] of networkMap) {
      if (networkEvents.length > 5) { // Solo redes con actividad significativa
        fingerprints.push({
          id: `network_${network.replace(/\./g, '_')}_${Date.now()}`,
          type: 'network',
          hash: this.hashString(network),
          attributes: {
            networkPrefix: network,
            uniqueIPs: [...new Set(networkEvents.map(e => e.ipAddress))].length,
            eventCount: networkEvents.length,
            endpoints: [...new Set(networkEvents.map(e => e.endpoint))],
            threatLevels: [...new Set(networkEvents.map(e => e.threatLevel).filter(Boolean))],
          },
          confidence: Math.min(100, networkEvents.length * 3),
          firstSeen: new Date(Math.min(...networkEvents.map(e => e.createdAt.getTime()))),
          lastSeen: new Date(Math.max(...networkEvents.map(e => e.createdAt.getTime()))),
          occurrences: networkEvents.length,
          indicators: ['network_activity_pattern'],
          mitigationSuggestions: ['monitor_network_range', 'implement_network_blocking'],
        });
      }
    }

    return fingerprints;
  }

  /**
   * Analiza patrones de comportamiento temporal
   */
  private analyzeBehaviorPatterns(events: SecurityEventSnapshot[]): any[] {
    const patterns: any[] = [];
    
    // Agrupar eventos por IP y analizar patrones temporales
    const eventsByIP = new Map<string, SecurityEventSnapshot[]>();
    events.forEach(event => {
      const existing = eventsByIP.get(event.ipAddress) || [];
      existing.push(event);
      eventsByIP.set(event.ipAddress, existing);
    });

    eventsByIP.forEach((ipEvents, ip) => {
      if (ipEvents.length > 3) {
        // Ordenar por tiempo
        const sortedEvents = ipEvents.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
        
        // Calcular intervalos entre eventos
        const intervals: number[] = [];
        for (let i = 1; i < sortedEvents.length; i++) {
          intervals.push(sortedEvents[i].createdAt.getTime() - sortedEvents[i-1].createdAt.getTime());
        }

        // Detectar patrones regulares
        const avgInterval = intervals.reduce((sum, interval) => sum + interval, 0) / intervals.length;
        const isRegular = intervals.every(interval => Math.abs(interval - avgInterval) < avgInterval * 0.2);

        if (isRegular && avgInterval < 60000) { // Intervalos menores a 1 minuto
          patterns.push({
            type: 'regular_timing',
            signature: `${ip}_regular_${Math.round(avgInterval)}ms`,
            attributes: {
              ipAddress: ip,
              averageInterval: avgInterval,
              eventCount: ipEvents.length,
              isRegular,
            },
            confidence: Math.min(100, ipEvents.length * 15),
            firstSeen: sortedEvents[0].createdAt,
            lastSeen: sortedEvents[sortedEvents.length - 1].createdAt,
            occurrences: ipEvents.length,
          });
        }
      }
    });

    return patterns;
  }

  /**
   * Genera hash simple para strings
   */
  private hashString(str: string): string {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32bit integer
    }
    return Math.abs(hash).toString(16);
  }
}
