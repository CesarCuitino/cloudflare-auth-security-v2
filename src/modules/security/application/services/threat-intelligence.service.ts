/**
 * 🧠 SECURITY MODULE - THREAT INTELLIGENCE SERVICE (APPLICATION LAYER)
 * Servicio especializado en inteligencia de amenazas y correlación de patrones
 * 
 * MIGRADO DESDE: SecurityAnalysisService (responsabilidades específicas)
 * 
 * RESPONSABILIDADES (Solo lógica de negocio de threat intelligence):
 * ✅ Análisis individual de eventos de seguridad
 * ✅ Identificación de patrones de ataque complejos
 * ✅ Correlación de indicadores de amenaza
 * ✅ Evaluación de riesgos basada en patrones
 * ✅ Aplicación de algoritmos específicos del dominio de threat intelligence
 * 
 * NO RESPONSABILIDADES (Delegadas a otros servicios):
 * ❌ Generación de reportes (SecurityReportingService)
 * ❌ Detección en tiempo real (SecurityDetectionService)
 * ❌ Orquestación de pipeline (SecurityOrchestrationService)
 */

import type { SecurityEventSnapshot, AttackPatternSnapshot, BlockedIPSnapshot } from '../../domain/entities';
import type { 
  ISecurityEventRepository, 
  IAttackPatternRepository, 
  IThreatIntelligenceRepository,
  IBlockedIPRepository,
  ThreatIndicator
} from '../../domain/interfaces/repository.interfaces';
import type { IThreatIntelligenceService } from '../../domain/interfaces/service.interfaces';
import type { 
  SecurityAnalysisResult, 
  ThreatLevel, 
  AttackCategory, 
  ThreatSignature,
  EventOutcome,
  SecurityPatternAnalysis,
  ThreatCorrelationStrength
} from '../../domain/types';
import type { 
  ThreatCorrelation, 
  RiskAssessmentResult 
} from '../../domain/interfaces/service.interfaces';
import { PatternCorrelationDomainService } from '../../domain/services/pattern-correlation.domain-service';
import { EVENT_OUTCOMES } from '../../domain/constants';

// Interfaz para logging (abstracción)
interface ILogger {
  error(message: string, context?: Record<string, any>): void;
  warn(message: string, context?: Record<string, any>): void;
  info(message: string, context?: Record<string, any>): void;
  debug(message: string, context?: Record<string, any>): void;
}

// Error específico del dominio de threat intelligence
class ThreatIntelligenceError extends Error {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = 'ThreatIntelligenceError';
  }
}

/**
 * 🧠 SERVICIO DE INTELIGENCIA DE AMENAZAS
 * Implementación especializada en correlación y análisis de patrones de amenaza
 */
export class ThreatIntelligenceService implements IThreatIntelligenceService {
  
  constructor(
    private readonly securityEventRepository: ISecurityEventRepository,
    private readonly attackPatternRepository: IAttackPatternRepository,
    private readonly threatIntelligenceRepository: IThreatIntelligenceRepository,
    private readonly blockedIPRepository: IBlockedIPRepository,
    private readonly logger: ILogger
  ) {}

  /**
   * Analiza un evento de seguridad individual aplicando algoritmos de threat intelligence
   * MIGRADO desde SecurityAnalysisService.analyzeSecurityEvent()
   */
  async analyzeSecurityEvent(event: SecurityEventSnapshot): Promise<SecurityAnalysisResult> {
    try {
      this.logger.debug('ThreatIntelligence: Starting security event analysis', { 
        eventId: event.id, 
        eventType: event.eventType 
      });

      // ✅ VALIDACIÓN SEGÚN REGLAS DEL DOMINIO
      this.validateEventForAnalysis(event);

      // ✅ NUEVO: Verificar threat intelligence para la IP
      const threatIndicators = await this.threatIntelligenceRepository.findRelatedIndicators(event.ipAddress, 'ip');
      const ipBlocked = await this.blockedIPRepository.findByIpAddress(event.ipAddress);

      // ✅ LÓGICA DE NEGOCIO: Identificar factores de riesgo según políticas del dominio
      const riskFactors = this.identifyBusinessRiskFactors(event);
      
      // ✅ NUEVO: Agregar factores basados en threat intelligence
      if (threatIndicators.length > 0) {
        riskFactors.push('THREAT_INTEL_MATCH');
      }
      if (ipBlocked) {
        riskFactors.push('KNOWN_BLOCKED_IP');
      }
      
      // ✅ LÓGICA DE NEGOCIO: Calcular score aplicando algoritmos del dominio
      const riskScore = this.calculateBusinessRiskScore(event, riskFactors);
      
      // ✅ LÓGICA DE NEGOCIO: Determinar nivel de amenaza según umbrales del negocio
      const threatLevel = this.determineThreatLevelByBusinessRules(riskScore, event);
      
      // ✅ LÓGICA DE NEGOCIO: Detectar categorías de ataque según clasificación del dominio
      const detectedCategories = this.classifyAttackCategoriesByDomainRules(event);
      
      // ✅ COORDINACIÓN: Buscar firmas coincidentes (delegando a repositorio)
      const matchedSignatures = await this.findMatchingThreatSignatures(event);
      
      // ✅ LÓGICA DE NEGOCIO: Calcular confianza según criterios del dominio (mejorada con TI)
      const confidence = this.calculateAnalysisConfidenceByBusinessMetrics(event, riskFactors, detectedCategories);
      
      // ✅ LÓGICA DE NEGOCIO: Generar recomendaciones según políticas del dominio
      const recommendations = this.generateDomainSpecificRecommendations(event, riskFactors, threatLevel);
      
      // ✅ LÓGICA DE NEGOCIO: Determinar bloqueo según políticas de seguridad
      const shouldBlock = this.shouldBlockEventBySecurityPolicy(riskScore, threatLevel, detectedCategories, event);
      
      // ✅ CONSTRUCCIÓN DEL OBJETO DE DOMINIO: Recopilar metadata para auditoría
      const metadata = this.collectEventAnalysisMetadata(event, riskFactors);

      const result: SecurityAnalysisResult = {
        threatLevel,
        riskScore,
        detectedCategories,
        matchedSignatures,
        confidenceScore: confidence,
        recommendations,
        shouldBlock,
        metadata,
      };

      this.logger.info('ThreatIntelligence: Analysis completed', {
        eventId: event.id,
        threatLevel,
        riskScore,
        shouldBlock,
        categoriesCount: detectedCategories.length
      });

      return result;

    } catch (error) {
      this.logger.error('ThreatIntelligence: Error analyzing security event', {
        eventId: event.id,
        error: error instanceof Error ? error.message : 'Unknown error',
      });

      // En caso de error, retornar análisis seguro por defecto
      return this.createSafeAnalysisResultByPolicy();
    }
  }

  /**
   * Identifica patrones de ataque aplicando algoritmos específicos del dominio
   * MEJORADO: Usa repositorios especializados y threat intelligence
   */
  async identifyAttackPatterns(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    try {
      this.logger.debug('ThreatIntelligence: Starting enhanced attack pattern identification', { 
        eventsCount: events.length 
      });

      // ✅ LÓGICA DE NEGOCIO: Validar datos mínimos para análisis
      if (events.length < 3) {
        this.logger.warn('ThreatIntelligence: Insufficient events for pattern analysis', { 
          eventsCount: events.length 
        });
        return [];
      }

      // ✅ NUEVO: Obtener patrones existentes para correlación
      const existingPatterns = await this.attackPatternRepository.findByPatternType('multi_stage');
      const escalatingPatterns = await this.attackPatternRepository.findEscalatingPatterns();
      
      // ✅ NUEVO: Buscar IPs bloqueadas relacionadas con los eventos
      const eventIPs = [...new Set(events.map(e => e.ipAddress))];
      const blockedIPs = await this.blockedIPRepository.findActiveBlocks();
      const relevantBlockedIPs = blockedIPs.filter(blocked => eventIPs.includes(blocked.ipAddress));

      const identifiedPatterns: AttackPatternSnapshot[] = [];

      // ✅ APLICAR ALGORITMOS DE DETECCIÓN SEGÚN REGLAS DEL DOMINIO
      
      // 1. Detectar patrones de fuerza bruta por IP (regla de negocio específica)
      const bruteForcePatterns = await this.identifyBruteForcePatternsByBusinessRules(events);
      identifiedPatterns.push(...bruteForcePatterns);

      // 2. Detectar patrones de reconocimiento (regla de seguridad)
      const reconPatterns = await this.identifyReconnaissancePatternsBySecurityRules(events);
      identifiedPatterns.push(...reconPatterns);

      // 3. Detectar ataques distribuidos coordinados (algoritmo del dominio)
      const distributedPatterns = await this.identifyDistributedAttackPatternsByDomainRules(events);
      identifiedPatterns.push(...distributedPatterns);

      // 4. Detectar patrones de escalación de privilegios (regla crítica)
      const escalationPatterns = await this.identifyPrivilegeEscalationPatterns(events);
      identifiedPatterns.push(...escalationPatterns);

      // ✅ NUEVO: Correlacionar con patrones existentes
      const correlatedPatterns = await this.correlateWithExistingPatterns(identifiedPatterns, existingPatterns);
      identifiedPatterns.push(...correlatedPatterns);

      // ✅ NUEVO: Detectar evolución de patrones basado en IPs bloqueadas
      const evolvedPatterns = await this.detectPatternEvolution(events, relevantBlockedIPs);
      identifiedPatterns.push(...evolvedPatterns);

      // 5. Detectar patrones de evasión (algoritmo avanzado del dominio)
      const evasionPatterns = await this.identifyEvasionPatterns(events);
      identifiedPatterns.push(...evasionPatterns);

      // ✅ COORDINACIÓN: Persistir patrones críticos usando repositorio del dominio
      await this.persistCriticalPatterns(identifiedPatterns);

      this.logger.info('ThreatIntelligence: Pattern identification completed', {
        totalEvents: events.length,
        patternsFound: identifiedPatterns.length,
        patternTypes: identifiedPatterns.map(p => p.patternType)
      });

      return identifiedPatterns;

    } catch (error) {
      this.logger.error('ThreatIntelligence: Error identifying attack patterns', {
        eventsCount: events.length,
        error: error instanceof Error ? error.message : 'Unknown error',
      });
      
      // En caso de error, retornar array vacío pero logear para investigación
      return [];
    }
  }

  /**
   * Correlaciona indicadores de amenaza entre múltiples eventos
   * MEJORADO: Usa PatternCorrelationDomainService para análisis robusto
   */
  async correlateThreatIndicators(events: SecurityEventSnapshot[]): Promise<ThreatCorrelation> {
    try {
      this.logger.debug('ThreatIntelligence: Starting enhanced threat correlation', { 
        eventsCount: events.length 
      });

      // Validar datos mínimos para correlación
      if (events.length < 2) {
        return this.createEmptyCorrelation();
      }

      // ✅ NUEVO: Buscar indicadores de amenaza existentes para las IPs
      const uniqueIPs = new Set(events.map(e => e.ipAddress));
      const threatIndicators: ThreatIndicator[] = [];
      
      for (const ip of uniqueIPs) {
        const indicators = await this.threatIntelligenceRepository.findRelatedIndicators(ip, 'ip');
        threatIndicators.push(...indicators);
      }

      // ✅ USAR PatternCorrelationDomainService para análisis multi-factor
      const correlationInput = {
        events,
        currentPatterns: events.map(e => e.maliciousPattern || e.attackSignature || '').filter(p => p.length > 0),
        threatIndicators,
        timeWindowMs: 1800000, // 30 minutos
      };

      const multiFactorCorrelation = PatternCorrelationDomainService.performMultiFactorCorrelation(correlationInput);

      // ✅ NUEVO: Guardar indicadores de amenaza para eventos críticos
      if (multiFactorCorrelation.combinedScore > 80 && threatIndicators.length > 0) {
        await this.saveThreatIndicatorsFromEvents(events, multiFactorCorrelation.combinedScore / 100);
      }

      // ✅ Construir resultado usando análisis robusto del dominio
      const result: ThreatCorrelation = {
        correlationId: `corr_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
        relatedEvents: events.map(e => e.id),
        confidence: multiFactorCorrelation.combinedScore / 100, // Normalizar a 0-1
        correlationType: this.mapCorrelationStrengthToType(multiFactorCorrelation.correlationStrength)
      };

      this.logger.info('ThreatIntelligence: Enhanced multi-factor correlation completed', {
        correlationId: result.correlationId,
        eventsCorrelated: events.length,
        correlationType: result.correlationType,
        confidence: result.confidence,
        dominantFactor: multiFactorCorrelation.dominantFactor,
        temporalScore: multiFactorCorrelation.temporalScore,
        spatialScore: multiFactorCorrelation.spatialScore,
        behavioralScore: multiFactorCorrelation.behavioralScore,
        patternScore: multiFactorCorrelation.patternScore,
        indicatorScore: multiFactorCorrelation.indicatorScore,
        threatIndicatorsFound: threatIndicators.length
      });

      return result;

    } catch (error) {
      this.logger.error('ThreatIntelligence: Error in enhanced threat correlation', {
        error: error instanceof Error ? error.message : 'Unknown error',
        eventsCount: events.length
      });
      return this.createEmptyCorrelation();
    }
  }

  /**
   * Evalúa score de riesgo basado en patrones identificados
   * MEJORADO: Usa threat intelligence y datos históricos
   */
  async assessRiskScore(patterns: AttackPatternSnapshot[]): Promise<RiskAssessmentResult> {
    try {
      this.logger.debug('ThreatIntelligence: Starting enhanced risk assessment', { 
        patternsCount: patterns.length 
      });

      if (patterns.length === 0) {
        return this.createBaselineRiskAssessment();
      }

      // ✅ NUEVO: Obtener contexto adicional de threat intelligence
      const uniqueIPs = new Set<string>();
      const targetEndpoints = new Set<string>();
      
      patterns.forEach(pattern => {
        // Extraer endpoints
        pattern.targetEndpoints.forEach(endpoint => targetEndpoints.add(endpoint));
      });

      // ✅ NUEVO: Buscar indicadores de amenaza relacionados con endpoints
      const threatIndicators: ThreatIndicator[] = [];
      for (const endpoint of targetEndpoints) {
        const indicators = await this.threatIntelligenceRepository.findRelatedIndicators(endpoint, 'url');
        threatIndicators.push(...indicators);
      }

      // ✅ NUEVO: Verificar IPs bloqueadas existentes
      const blockedIPs = await this.blockedIPRepository.findActiveBlocks();

      // ✅ NUEVO: Obtener patrones históricos para contexto
      const historicalPatterns = await this.attackPatternRepository.findBySeverity('critical');

      let overallRisk = 0;
      const riskFactors: string[] = [];
      const recommendedActions: string[] = [];

      // Evaluar cada patrón según algoritmos del dominio
      patterns.forEach(pattern => {
        // Peso por tipo de patrón (reglas del dominio)
        const patternWeights = {
          'coordinated_attack': 30,
          'distributed_brute_force': 25,
          'reconnaissance_campaign': 15,
          'privilege_escalation': 35,
          'evasion': 20,
          'injection_attempt_pattern': 30,
          'bot_network_activity': 15,
          'suspicious_user_behavior': 10,
          'privilege_escalation_chain': 40,
          'data_exfiltration_pattern': 45
        };

        const baseWeight = patternWeights[pattern.patternType as keyof typeof patternWeights] || 10;
        
        // Multiplicador por severidad (políticas del negocio)
        const severityMultiplier = {
          'critical': 1.5,
          'high': 1.2,
          'medium': 1.0,
          'low': 0.7
        };

        const multiplier = severityMultiplier[pattern.severity as keyof typeof severityMultiplier] || 1.0;
        
        // Multiplicador por número de IPs involucradas (algoritmo del dominio)
        const ipMultiplier = Math.min(2.0, 1 + (pattern.sourceIpCount / 10));
        
        const patternRisk = baseWeight * multiplier * ipMultiplier;
        overallRisk += patternRisk;

        // Agregar factores de riesgo específicos
        riskFactors.push(`${pattern.patternType.toUpperCase()}_DETECTED`);
        
        if (pattern.severity === 'critical') {
          riskFactors.push('CRITICAL_PATTERN_ACTIVE');
          recommendedActions.push(`URGENT: Address ${pattern.patternType} pattern immediately`);
        }

        if (pattern.sourceIpCount > 10) {
          riskFactors.push('HIGH_DISTRIBUTED_THREAT');
          recommendedActions.push('Implement distributed attack countermeasures');
        }

        // Evaluar duración del ataque
        if (pattern.attackDuration > 3600000) { // > 1 hora
          riskFactors.push('SUSTAINED_ATTACK_DETECTED');
          recommendedActions.push('Investigate sustained attack campaign');
        }
      });

      // Normalizar score a 0-100 (reglas del dominio)
      overallRisk = Math.min(100, Math.round(overallRisk));

      // ✅ NUEVO: Ajustar riesgo basado en threat intelligence
      if (threatIndicators.length > 0) {
        const threatIntelRisk = threatIndicators.reduce((acc, indicator) => {
          return acc + (indicator.confidence * 10); // Escalar confianza a riesgo
        }, 0) / threatIndicators.length;
        
        overallRisk = Math.min(100, Math.round(overallRisk + threatIntelRisk));
        riskFactors.push('THREAT_INTELLIGENCE_MATCH');
        recommendedActions.push(`Review ${threatIndicators.length} threat intelligence indicators`);
      }

      // ✅ NUEVO: Ajustar riesgo basado en IPs bloqueadas
      if (blockedIPs.length > 0) {
        overallRisk = Math.min(100, overallRisk + 15);
        riskFactors.push('KNOWN_BLOCKED_IPS_ACTIVE');
        recommendedActions.push('Monitor blocked IP list effectiveness');
      }

      // ✅ NUEVO: Contexto histórico
      if (historicalPatterns.length > 5) {
        overallRisk = Math.min(100, overallRisk + 10);
        riskFactors.push('RECURRING_CRITICAL_PATTERNS');
        recommendedActions.push('Analyze pattern recurrence and improve defenses');
      }

      // Agregar recomendaciones generales basadas en el score
      if (overallRisk >= 80) {
        recommendedActions.push('EMERGENCY: Activate incident response protocol');
        recommendedActions.push('Consider emergency blocking measures');
        recommendedActions.push('Escalate to security leadership immediately');
      } else if (overallRisk >= 60) {
        recommendedActions.push('Implement enhanced monitoring');
        recommendedActions.push('Review and strengthen security policies');
        recommendedActions.push('Prepare incident response team');
      } else if (overallRisk >= 40) {
        recommendedActions.push('Monitor trends and prepare preventive measures');
        recommendedActions.push('Review current security posture');
      }

      // Detectar patrones de escalación
      if (this.detectRiskEscalation(patterns)) {
        riskFactors.push('ESCALATING_THREAT_PATTERN');
        recommendedActions.push('ALERT: Threat escalation detected - review immediately');
      }

      const result: RiskAssessmentResult = {
        overallRisk,
        riskFactors: [...new Set(riskFactors)], // Remover duplicados
        recommendedActions: [...new Set(recommendedActions)]
      };

      this.logger.info('ThreatIntelligence: Risk assessment completed', {
        patternsAnalyzed: patterns.length,
        overallRisk,
        riskFactorsCount: result.riskFactors.length,
        recommendationsCount: result.recommendedActions.length
      });

      return result;

    } catch (error) {
      this.logger.error('ThreatIntelligence: Error assessing risk score', {
        error: error instanceof Error ? error.message : 'Unknown error',
      });

      // Retornar evaluación conservadora en caso de error
      return {
        overallRisk: 50, // Score medio conservador
        riskFactors: ['ANALYSIS_ERROR_DETECTED'],
        recommendedActions: ['Manual security review required due to analysis error']
      };
    }
  }

  /**
   * Analiza patrones de seguridad en un rango temporal
   * MIGRADO DESDE: SecurityAnalysisService.analyzePatterns()
   */
  async analyzePatterns(
    startDate: Date,
    endDate: Date,
    options?: {
      analysisType?: 'anomaly_detection' | 'pattern_recognition' | 'comprehensive';
      targetScope?: {
        ipAddresses?: string[];
        endpoints?: string[];
        attackTypes?: string[];
      };
      minConfidenceThreshold?: number;
    }
  ): Promise<SecurityPatternAnalysis> {
    try {
      this.logger.debug('Starting security pattern analysis', {
        startDate: startDate.toISOString(),
        endDate: endDate.toISOString(),
        analysisType: options?.analysisType || 'comprehensive',
      });

      // Obtener eventos del período
      const events = await this.securityEventRepository.findByTimeRange(
        startDate,
        endDate
      );
      
      // Filtrar por scope si se especifica
      let filteredEvents = events;
      if (options?.targetScope) {
        filteredEvents = events.filter((event: SecurityEventSnapshot) => {
          if (options.targetScope?.ipAddresses && !options.targetScope.ipAddresses.includes(event.ipAddress)) {
            return false;
          }
          if (options.targetScope?.endpoints && !options.targetScope.endpoints.includes(event.endpoint)) {
            return false;
          }
          if (options.targetScope?.attackTypes && !options.targetScope.attackTypes.includes(event.eventType)) {
            return false;
          }
          return true;
        });
      }

      // Detectar patrones generales
      const detectedPatterns = this.extractDetectedPatterns(filteredEvents);
      
      // Analizar patrones de amenaza
      const threatPatterns = this.extractThreatPatterns(filteredEvents);

      // Calcular score de confianza general
      const confidenceScore = this.calculateOverallConfidence(detectedPatterns, threatPatterns);

      const result: SecurityPatternAnalysis = {
        timeRange: { startDate, endDate },
        totalEvents: filteredEvents.length,
        detectedPatterns,
        threatPatterns,
        confidenceScore,
      };

      this.logger.info('Security pattern analysis completed', {
        totalEvents: result.totalEvents,
        patternsDetected: result.detectedPatterns.length,
        threatPatterns: result.threatPatterns.length,
        confidenceScore: result.confidenceScore,
      });

      return result;

    } catch (error) {
      this.logger.error('Error analyzing security patterns', {
        error: error instanceof Error ? error.message : 'Unknown error',
        startDate: startDate.toISOString(),
        endDate: endDate.toISOString(),
      });
      
      return {
        timeRange: { startDate, endDate },
        totalEvents: 0,
        detectedPatterns: [],
        threatPatterns: [],
        confidenceScore: 0,
      };
    }
  }

  /**
   * Extrae patrones detectados de los eventos
   */
  private extractDetectedPatterns(events: SecurityEventSnapshot[]) {
    const patterns: any[] = [];
    const patternMap = new Map<string, any>();

    events.forEach(event => {
      const patternKey = `${event.eventType}_${event.ipAddress}`;
      
      if (!patternMap.has(patternKey)) {
        patternMap.set(patternKey, {
          id: `pattern_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
          type: event.eventType,
          frequency: 0,
          uniqueIPs: new Set<string>(),
          endpoints: new Set<string>(),
          timeSpan: {
            start: event.createdAt,
            end: event.createdAt,
          },
          attributes: {
            sourceIP: event.ipAddress,
            attackTypes: new Set<string>(),
            severity: event.threatLevel || 'low',
          },
        });
      }

      const pattern = patternMap.get(patternKey)!;
      pattern.frequency += 1;
      pattern.uniqueIPs.add(event.ipAddress);
      pattern.endpoints.add(event.endpoint);
      pattern.attributes.attackTypes.add(event.eventType);

      // Actualizar timespan
      if (event.createdAt && event.createdAt < pattern.timeSpan.start) {
        pattern.timeSpan.start = event.createdAt;
      }
      if (event.createdAt && event.createdAt > pattern.timeSpan.end) {
        pattern.timeSpan.end = event.createdAt;
      }

      // Actualizar severidad al nivel más alto encontrado
      const severityLevels = { 'low': 1, 'medium': 2, 'high': 3, 'critical': 4 };
      const currentLevel = severityLevels[pattern.attributes.severity as keyof typeof severityLevels] || 1;
      const eventLevel = severityLevels[event.threatLevel as keyof typeof severityLevels] || 1;
      
      if (eventLevel > currentLevel) {
        pattern.attributes.severity = event.threatLevel;
      }
    });

    // Convertir Sets a arrays y calcular confianza
    patternMap.forEach(pattern => {
      pattern.uniqueIPs = pattern.uniqueIPs.size;
      pattern.endpoints = Array.from(pattern.endpoints);
      pattern.attributes.attackTypes = Array.from(pattern.attributes.attackTypes);
      
      // Calcular confianza basada en frecuencia y diversidad
      const baseConfidence = Math.min(90, pattern.frequency * 10);
      const diversityBonus = pattern.attributes.attackTypes.length > 1 ? 10 : 0;
      pattern.confidence = Math.min(100, baseConfidence + diversityBonus);
      
      patterns.push(pattern);
    });

    return patterns.sort((a, b) => b.frequency - a.frequency);
  }

  /**
   * Extrae patrones de amenaza específicos
   */
  private extractThreatPatterns(events: SecurityEventSnapshot[]) {
    const threatCounts = new Map<string, number>();
    const threatSeverity = new Map<string, string>();

    events.forEach(event => {
      const threatType = event.eventType;
      threatCounts.set(threatType, (threatCounts.get(threatType) || 0) + 1);
      
      // Mantener la severidad más alta para cada tipo de amenaza
      const currentSeverity = threatSeverity.get(threatType);
      const severityLevels = { 'low': 1, 'medium': 2, 'high': 3, 'critical': 4 };
      const currentLevel = currentSeverity ? severityLevels[currentSeverity as keyof typeof severityLevels] || 1 : 0;
      const eventLevel = severityLevels[event.threatLevel as keyof typeof severityLevels] || 1;
      
      if (eventLevel > currentLevel) {
        threatSeverity.set(threatType, event.threatLevel || 'low');
      }
    });

    return Array.from(threatCounts.entries()).map(([type, frequency]) => ({
      type,
      frequency,
      severity: (threatSeverity.get(type) || 'low') as 'low' | 'medium' | 'high' | 'critical',
      confidence: Math.min(100, frequency * 5),
      description: `Threat pattern: ${type} detected ${frequency} times`,
    })).sort((a, b) => b.frequency - a.frequency);
  }

  /**
   * Calcula la confianza general del análisis
   */
  private calculateOverallConfidence(detectedPatterns: any[], threatPatterns: any[]): number {
    if (detectedPatterns.length === 0 && threatPatterns.length === 0) {
      return 0;
    }

    // Calcular confianza promedio de patrones detectados
    const patternConfidence = detectedPatterns.length > 0 
      ? detectedPatterns.reduce((sum, pattern) => sum + pattern.confidence, 0) / detectedPatterns.length
      : 0;

    // Calcular confianza promedio de patrones de amenaza
    const threatConfidence = threatPatterns.length > 0
      ? threatPatterns.reduce((sum, threat) => sum + threat.confidence, 0) / threatPatterns.length
      : 0;

    // Promedio ponderado: patrones detectados tienen más peso
    const weightedConfidence = (patternConfidence * 0.7) + (threatConfidence * 0.3);

    // Bonificación por volumen de datos
    const volumeBonus = Math.min(10, (detectedPatterns.length + threatPatterns.length) * 2);

    return Math.min(100, Math.round(weightedConfidence + volumeBonus));
  }

  // =====================
  // MÉTODOS PRIVADOS MIGRADOS EXACTAMENTE DESDE SECURITYANALYSISSERVICE
  // =====================

  /**
   * Valida que un evento cumple los criterios mínimos del dominio para análisis
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private validateEventForAnalysis(event: SecurityEventSnapshot): void {
    if (!event.id || !event.eventType || !event.ipAddress) {
      throw new ThreatIntelligenceError('Event lacks required fields for analysis');
    }

    // Regla de negocio: No analizar eventos muy antiguos (más de 30 días)
    if (event.createdAt) {
      const daysSinceCreation = (Date.now() - event.createdAt.getTime()) / (1000 * 60 * 60 * 24);
      if (daysSinceCreation > 30) {
        throw new ThreatIntelligenceError('Event too old for meaningful analysis');
      }
    }
  }

  /**
   * Identifica factores de riesgo aplicando reglas específicas del dominio de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private identifyBusinessRiskFactors(event: SecurityEventSnapshot): string[] {
    const factors: string[] = [];

    // Factores de amenaza (reglas de negocio específicas)
    if (event.threatLevel === 'critical') factors.push('CRITICAL_THREAT_DETECTED');
    if (event.threatLevel === 'high') factors.push('HIGH_THREAT_DETECTED');
    if (event.blocked) factors.push('REQUEST_BLOCKED_BY_SYSTEM');
    if (event.suspicious) factors.push('MARKED_AS_SUSPICIOUS');

    // Factores de comportamiento automatizado (reglas del dominio)
    if (event.isBot) factors.push('BOT_BEHAVIOR_IDENTIFIED');
    if (event.riskScore && event.riskScore > 70) factors.push('HIGH_AUTOMATED_RISK_SCORE');
    
    // Factores de anonimización (políticas del negocio)
    if (event.isAnonymized) factors.push('ANONYMIZED_CONNECTION_DETECTED');
    if (event.connectionType === 'proxy') factors.push('PROXY_CONNECTION_POLICY_VIOLATION');
    if (event.connectionType === 'vpn') factors.push('VPN_CONNECTION_DETECTED');
    if (event.connectionType === 'tor') factors.push('TOR_NETWORK_USAGE');

    // Factores de endpoints críticos (reglas del dominio)
    if (event.endpoint.includes('/admin')) factors.push('ADMIN_ENDPOINT_ACCESS');
    if (event.endpoint.includes('/api/')) factors.push('API_ENDPOINT_ACCESS');
    if (event.endpoint.includes('/auth/')) factors.push('AUTH_ENDPOINT_INTERACTION');

    // Factores de método HTTP (políticas de seguridad)
    if (['DELETE', 'PUT'].includes(event.method)) factors.push('DESTRUCTIVE_HTTP_METHOD');
    if (event.method === 'POST' && event.endpoint.includes('/admin')) factors.push('ADMIN_MODIFICATION_ATTEMPT');

    return factors;
  }

  /**
   * Calcula score de riesgo aplicando algoritmos específicos del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private calculateBusinessRiskScore(event: SecurityEventSnapshot, riskFactors: string[]): number {
    let score = 0;

    // Score base por nivel de amenaza (algoritmo del dominio)
    const threatScores: Record<ThreatLevel, number> = {
      'critical': 50,
      'high': 35,
      'medium': 20,
      'low': 5
    };
    score += threatScores[event.threatLevel || 'low'];

    // Score por confidence original del evento
    score += (event.confidenceScore || 0) * 0.4;

    // Score ponderado por factores de riesgo específicos del dominio
    const factorWeights: Record<string, number> = {
      'CRITICAL_THREAT_DETECTED': 25,
      'HIGH_THREAT_DETECTED': 20,
      'REQUEST_BLOCKED_BY_SYSTEM': 15,
      'TOR_NETWORK_USAGE': 20,
      'VPN_CONNECTION_DETECTED': 10,
      'BOT_BEHAVIOR_IDENTIFIED': 15,
      'ADMIN_ENDPOINT_ACCESS': 15,
      'DESTRUCTIVE_HTTP_METHOD': 10,
      'ADMIN_MODIFICATION_ATTEMPT': 20,
      // Factores de menor peso
      'MARKED_AS_SUSPICIOUS': 8,
      'ANONYMIZED_CONNECTION_DETECTED': 8,
      'API_ENDPOINT_ACCESS': 5,
      'AUTH_ENDPOINT_INTERACTION': 5
    };

    // Aplicar pesos específicos por factor
    riskFactors.forEach(factor => {
      score += factorWeights[factor] || 3; // 3 puntos por defecto para factores no categorizados
    });

    // Multiplicador por combinación de factores críticos (regla del dominio)
    const criticalFactors = riskFactors.filter(f => 
      ['CRITICAL_THREAT_DETECTED', 'TOR_NETWORK_USAGE', 'ADMIN_ENDPOINT_ACCESS'].includes(f)
    );
    if (criticalFactors.length >= 2) {
      score *= 1.3; // 30% extra por combinación crítica
    }

    // Normalizar y aplicar límites del dominio
    return Math.min(100, Math.max(0, Math.round(score)));
  }

  /**
   * Determina nivel de amenaza aplicando umbrales específicos del dominio de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private determineThreatLevelByBusinessRules(riskScore: number, event: SecurityEventSnapshot): ThreatLevel {
    // Reglas de negocio específicas para elevación de nivel
    
    // Regla 1: Conexiones Tor siempre son al menos "high"
    if (event.connectionType === 'tor' && riskScore >= 40) {
      return 'critical';
    }
    
    // Regla 2: Admin endpoints con bots son críticos
    if (event.endpoint.includes('/admin') && event.isBot && riskScore >= 50) {
      return 'critical';
    }
    
    // Regla 3: Eventos ya bloqueados con score alto son críticos
    if (event.blocked && riskScore >= 60) {
      return 'critical';
    }

    // Umbrales estándar del dominio
    if (riskScore >= 85) return 'critical';
    if (riskScore >= 65) return 'high';
    if (riskScore >= 35) return 'medium';
    return 'low';
  }

  /**
   * Clasifica categorías de ataque según reglas específicas del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private classifyAttackCategoriesByDomainRules(event: SecurityEventSnapshot): AttackCategory[] {
    const categories: AttackCategory[] = [];

    // Mapeo directo de tipos de evento del dominio
    const directMapping: Record<string, AttackCategory> = {
      'SQL_INJECTION_ATTEMPT': 'SQL_INJECTION',
      'XSS_ATTEMPT': 'XSS',
      'COMMAND_INJECTION_ATTEMPT': 'COMMAND_INJECTION',
      'PATH_TRAVERSAL_ATTEMPT': 'PATH_TRAVERSAL',
      'LDAP_INJECTION_ATTEMPT': 'LDAP_INJECTION',
      'NOSQL_INJECTION_ATTEMPT': 'NOSQL_INJECTION',
      'GRAPHQL_INTROSPECTION': 'GRAPHQL_ABUSE',
      'SUSPICIOUS_ACTIVITY': 'USER_AGENT_ABUSE',
      'ANOMALOUS_BEHAVIOR': 'HEADER_MANIPULATION',
      'API_ABUSE': 'ENDPOINT_ABUSE',
      'BUSINESS_LOGIC_BYPASS': 'BYPASS_ATTEMPT',
    };

    // Agregar categoría por mapeo directo
    if (event.eventType && directMapping[event.eventType]) {
      categories.push(directMapping[event.eventType]);
    }

    // Reglas de negocio para categorización adicional basada en contexto
    if (event.endpoint?.includes('/admin') && event.isBot) {
      categories.push('ENDPOINT_ABUSE');
    }

    if (event.userAgent && this.isUserAgentSuspiciousByDomainRules(event.userAgent)) {
      categories.push('USER_AGENT_ABUSE');
    }

    // Regla del dominio: Payloads grandes en endpoints sensibles
    if (event.requestPayloadSize && event.requestPayloadSize > 10000 && 
        (event.endpoint.includes('/api/') || event.endpoint.includes('/admin'))) {
      categories.push('ENDPOINT_ABUSE');
    }

    // Regla del dominio: Headers anómalos
    if (event.headersSensitiveCount && event.headersSensitiveCount > 5) {
      categories.push('HEADER_MANIPULATION');
    }

    // Regla del dominio: Conexiones anónimas a endpoints críticos
    if (event.isAnonymized && event.endpoint.includes('/admin')) {
      categories.push('BYPASS_ATTEMPT');
    }

    return [...new Set(categories)]; // Remover duplicados
  }

  /**
   * Busca firmas de amenaza usando el repositorio del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async findMatchingThreatSignatures(event: SecurityEventSnapshot): Promise<ThreatSignature[]> {
    // TODO: Implementar búsqueda real de firmas
    // Por ahora retornar array vacío para mantener compatibilidad
    return [];
  }

  /**
   * Calcula confianza del análisis según métricas específicas del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private calculateAnalysisConfidenceByBusinessMetrics(
    event: SecurityEventSnapshot, 
    riskFactors: string[], 
    detectedCategories: AttackCategory[]
  ): number {
    let confidence = 0;

    // Confianza base por nivel de amenaza (métricas del dominio)
    const threatConfidence: Record<ThreatLevel, number> = {
      'critical': 40,
      'high': 30,
      'medium': 20,
      'low': 10
    };
    confidence += threatConfidence[event.threatLevel || 'low'];

    // Confianza por score original del evento
    if (event.confidenceScore) {
      confidence += event.confidenceScore * 0.35;
    }

    // Confianza por cantidad y calidad de factores de riesgo
    const criticalFactors = riskFactors.filter(f => 
      ['CRITICAL_THREAT_DETECTED', 'TOR_NETWORK_USAGE', 'ADMIN_ENDPOINT_ACCESS'].includes(f)
    ).length;
    confidence += criticalFactors * 8; // 8 puntos por factor crítico
    confidence += Math.min(15, (riskFactors.length - criticalFactors) * 3); // 3 por factor normal

    // Confianza por categorías detectadas
    confidence += Math.min(20, detectedCategories.length * 4);

    // Bonificación por consistencia (regla del dominio)
    if (event.isBot && event.blocked && riskFactors.includes('BOT_BEHAVIOR_IDENTIFIED')) {
      confidence += 10; // Datos consistentes aumentan confianza
    }

    // Penalización por falta de datos críticos
    if (!event.userAgent || !event.createdAt) {
      confidence -= 5;
    }

    return Math.min(100, Math.max(0, Math.round(confidence)));
  }

  /**
   * Genera recomendaciones específicas del dominio de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private generateDomainSpecificRecommendations(
    event: SecurityEventSnapshot, 
    riskFactors: string[], 
    threatLevel: ThreatLevel
  ): string[] {
    const recommendations: string[] = [];

    // Recomendaciones por nivel de amenaza (políticas del dominio)
    if (threatLevel === 'critical') {
      recommendations.push('IMMEDIATE: Block IP address permanently');
      recommendations.push('ESCALATE: Notify security team immediately');
      recommendations.push('INVESTIGATE: Review all recent activity from this IP');
    } else if (threatLevel === 'high') {
      recommendations.push('PRIORITY: Implement temporary IP blocking');
      recommendations.push('MONITOR: Add to enhanced monitoring list');
    }

    // Recomendaciones por factores específicos
    if (riskFactors.includes('TOR_NETWORK_USAGE')) {
      recommendations.push('POLICY: Review Tor network access policies');
      recommendations.push('CONSIDER: Implement Tor-specific rate limiting');
    }

    if (riskFactors.includes('ADMIN_ENDPOINT_ACCESS')) {
      recommendations.push('SECURITY: Review admin access controls immediately');
      recommendations.push('IMPLEMENT: Require additional authentication for admin routes');
      recommendations.push('AUDIT: Review admin access logs for past 24h');
    }

    if (riskFactors.includes('BOT_BEHAVIOR_IDENTIFIED') && !event.blocked) {
      recommendations.push('AUTOMATED: Implement bot protection measures');
      recommendations.push('CONFIGURE: Set up CAPTCHA challenges for suspicious requests');
    }

    // Recomendaciones por patrón de ataque
    if (riskFactors.includes('DESTRUCTIVE_HTTP_METHOD')) {
      recommendations.push('RESTRICTION: Limit destructive HTTP methods');
      recommendations.push('LOGGING: Enhance logging for PUT/DELETE requests');
    }

    // Recomendación general si muchos factores de riesgo
    if (riskFactors.length >= 4) {
      recommendations.push('COMPREHENSIVE: Implement multi-layer security measures');
      recommendations.push('ANALYSIS: Conduct detailed forensic analysis');
    }

    return [...new Set(recommendations)]; // Remover duplicados
  }

  /**
   * Determina bloqueo según políticas específicas del dominio de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private shouldBlockEventBySecurityPolicy(
    riskScore: number, 
    threatLevel: ThreatLevel, 
    detectedCategories: AttackCategory[],
    event: SecurityEventSnapshot
  ): boolean {
    // Política 1: Bloqueo inmediato por nivel crítico
    if (threatLevel === 'critical') return true;

    // Política 2: Bloqueo por score alto
    if (riskScore >= 80) return true;

    // Política 3: Bloqueo por conexiones Tor a admin
    if (event.connectionType === 'tor' && event.endpoint.includes('/admin')) return true;

    // Política 4: Bloqueo por categorías peligrosas con score moderado
    const dangerousCategories: AttackCategory[] = [
      'SQL_INJECTION',
      'COMMAND_INJECTION',
      'PATH_TRAVERSAL',
      'LDAP_INJECTION'
    ];
    
    if (detectedCategories.some(cat => dangerousCategories.includes(cat)) && riskScore >= 60) {
      return true;
    }

    // Política 5: Bloqueo por combinación bot + admin + score moderado
    if (event.isBot && event.endpoint.includes('/admin') && riskScore >= 50) {
      return true;
    }

    // No bloquear si no cumple ninguna política
    return false;
  }

  /**
   * Recopila metadata específica para auditoría del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private collectEventAnalysisMetadata(event: SecurityEventSnapshot, riskFactors: string[]): Record<string, any> {
    return {
      // Metadata básica del evento
      eventId: event.id,
      eventType: event.eventType,
      ipAddress: event.ipAddress,
      userAgent: event.userAgent,
      endpoint: event.endpoint,
      
      // Metadata de análisis
      domainAnalysisVersion: '2.0',
      businessRulesApplied: true,
      riskFactorClassification: this.classifyRiskFactorsByDomain(riskFactors),
      analysisTimestamp: new Date().toISOString(),
      securityPolicyVersion: 'v1.0',
      analysisEngine: 'ThreatIntelligenceService',
      
      // Métricas del análisis
      riskFactorCount: riskFactors.length,
      processingTime: Date.now(),
    };
  }

  /**
   * Crea resultado seguro siguiendo políticas del dominio en caso de error
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private createSafeAnalysisResultByPolicy(): SecurityAnalysisResult {
    // En caso de error, aplicar política de seguridad conservadora
    return {
      threatLevel: 'medium', // Nivel conservador, no "low"
      riskScore: 50, // Score medio como precaución
      detectedCategories: [],
      matchedSignatures: [],
      confidenceScore: 0,
      recommendations: [
        'POLICY: Manual review required due to analysis error',
        'SECURITY: Apply conservative blocking measures',
        'INVESTIGATE: Check analysis system integrity'
      ],
      shouldBlock: true, // Bloquear por defecto en caso de error (política conservadora)
      metadata: {
        error: true,
        safeMode: true,
        securityPolicy: 'conservative',
        analysisTimestamp: new Date().toISOString(),
        requiresManualReview: true,
        analysisEngine: 'ThreatIntelligenceService'
      },
    };
  }

  // =====================
  // MÉTODOS AUXILIARES DEL DOMINIO
  // =====================

  /**
   * Verifica si User Agent es sospechoso según reglas del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private isUserAgentSuspiciousByDomainRules(userAgent: string): boolean {
    const domainSuspiciousPatterns = [
      'sqlmap', 'nikto', 'nmap', 'burp', 'zap', 'owasp',
      'crawler', 'spider', 'bot', 'scanner', 'hack',
      'exploit', 'attack', 'penetration', 'security'
    ];

    const userAgentLower = userAgent.toLowerCase();
    return domainSuspiciousPatterns.some(pattern => userAgentLower.includes(pattern));
  }

  /**
   * Clasifica factores de riesgo por categorías del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private classifyRiskFactorsByDomain(riskFactors: string[]): Record<string, string[]> {
    const classification = {
      critical: [] as string[],
      network: [] as string[],
      behavioral: [] as string[],
      endpoint: [] as string[],
      technical: [] as string[]
    };

    riskFactors.forEach(factor => {
      if (['CRITICAL_THREAT_DETECTED', 'TOR_NETWORK_USAGE', 'ADMIN_MODIFICATION_ATTEMPT'].includes(factor)) {
        classification.critical.push(factor);
      } else if (factor.includes('CONNECTION') || factor.includes('NETWORK') || factor.includes('PROXY')) {
        classification.network.push(factor);
      } else if (factor.includes('BOT') || factor.includes('BEHAVIOR')) {
        classification.behavioral.push(factor);
      } else if (factor.includes('ENDPOINT') || factor.includes('ADMIN') || factor.includes('API')) {
        classification.endpoint.push(factor);
      } else {
        classification.technical.push(factor);
      }
    });

    return classification;
  }

  // =====================
  // MÉTODOS DE DETECCIÓN DE PATRONES (MIGRADOS)
  // =====================

  /**
   * Identifica patrones de fuerza bruta aplicando reglas específicas del negocio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async identifyBruteForcePatternsByBusinessRules(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    const patterns: AttackPatternSnapshot[] = [];
    const eventsByIP = this.groupEventsByIP(events);

    for (const [ip, ipEvents] of eventsByIP) {
      // Regla de negocio: Considerar fuerza bruta si hay >= 5 eventos de autenticación fallidos
      if (ipEvents.length >= 5) {
        const authEvents = ipEvents.filter(e => e.eventCategory === 'AUTH');
        const failedAttempts = authEvents.filter(e => e.outcome === EVENT_OUTCOMES.FAILURE);
        
        if (failedAttempts.length >= 3) {
          const pattern = await this.createAttackPatternFromBruteForce(ip, failedAttempts);
          patterns.push(pattern);
        }
      }
    }

    return patterns;
  }

  /**
   * Identifica patrones de reconocimiento aplicando reglas de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async identifyReconnaissancePatternsBySecurityRules(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    const patterns: AttackPatternSnapshot[] = [];
    
    // Regla de seguridad: Detectar escaneo si múltiples endpoints son accedidos rápidamente
    const scanEvents = events.filter(e => 
      e.eventType.includes('SCANNING') || 
      e.eventType.includes('FINGERPRINTING') ||
      e.endpoint.includes('robots.txt') ||
      e.endpoint.includes('.git') ||
      e.endpoint.includes('/.env') ||
      e.eventType === 'FINGERPRINTING_ATTEMPT' ||
      e.eventType === 'VULNERABILITY_SCANNING' ||
      e.eventType === 'PORT_SCANNING' ||
      e.eventType === 'WEB_CRAWLING_MALICIOUS'
    );

    if (scanEvents.length >= 3) {
      const pattern = await this.createAttackPatternFromReconnaissance(scanEvents);
      patterns.push(pattern);
    }

    return patterns;
  }

  /**
   * Identifica ataques distribuidos aplicando algoritmos del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async identifyDistributedAttackPatternsByDomainRules(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    const patterns: AttackPatternSnapshot[] = [];
    
    // Algoritmo del dominio: Considerar distribuido si múltiples IPs atacan coordinadamente
    const maliciousEvents = events.filter(e => e.blocked || e.threatLevel === 'high' || e.threatLevel === 'critical');
    const uniqueIPs = new Set(maliciousEvents.map(e => e.ipAddress));

    // Regla del dominio: >= 5 IPs únicas con >= 10 eventos maliciosos
    if (uniqueIPs.size >= 5 && maliciousEvents.length >= 10) {
      const pattern = await this.createAttackPatternFromCoordinatedAttack(maliciousEvents, uniqueIPs);
      patterns.push(pattern);
    }

    return patterns;
  }

  /**
   * Identifica patrones de escalación de privilegios
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async identifyPrivilegeEscalationPatterns(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    const patterns: AttackPatternSnapshot[] = [];
    
    // Buscar eventos que indiquen escalación de privilegios
    const escalationEvents = events.filter(e => 
      e.endpoint.includes('/admin') || 
      e.endpoint.includes('/api/users') ||
      e.endpoint.includes('/api/permissions') ||
      (e.method === 'POST' && e.endpoint.includes('/auth/')) ||
      e.eventType === 'PRIVILEGE_ESCALATION' ||
      e.eventType === 'ADMIN_IMPERSONATION' ||
      e.eventType === 'UNAUTHORIZED_ACCESS'
    );

    if (escalationEvents.length >= 2) {
      const eventsByIP = this.groupEventsByIP(escalationEvents);
      
      for (const [ip, ipEvents] of eventsByIP) {
        if (ipEvents.length >= 2) {
          const pattern = await this.createAttackPatternFromPrivilegeEscalation(ip, ipEvents);
          patterns.push(pattern);
        }
      }
    }

    return patterns;
  }

  /**
   * Identifica patrones de evasión de seguridad
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async identifyEvasionPatterns(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]> {
    const patterns: AttackPatternSnapshot[] = [];
    
    // Buscar indicadores de evasión
    const evasionEvents = events.filter(e => 
      e.isAnonymized || 
      e.connectionType === 'tor' || 
      e.connectionType === 'vpn' ||
      e.eventType === 'HOST_HEADER_INJECTION' ||
      e.eventType === 'HTTP_SMUGGLING' ||
      e.eventType === 'SUSPICIOUS_ACTIVITY' ||
      (e.userAgent && this.isUserAgentSuspiciousByDomainRules(e.userAgent))
    );

    if (evasionEvents.length >= 3) {
      const pattern = await this.createAttackPatternFromEvasion(evasionEvents);
      patterns.push(pattern);
    }

    return patterns;
  }

  /**
   * Persiste patrones críticos usando el repositorio del dominio
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async persistCriticalPatterns(patterns: AttackPatternSnapshot[]): Promise<void> {
    for (const pattern of patterns) {
      if (pattern.severity === 'critical' || pattern.severity === 'high') {
        try {
          await this.attackPatternRepository.save(pattern);
          this.logger.info('ThreatIntelligence: Critical attack pattern persisted', { 
            patternId: pattern.id, 
            patternType: pattern.patternType,
            severity: pattern.severity 
          });
        } catch (error) {
          this.logger.error('ThreatIntelligence: Failed to persist attack pattern', {
            patternId: pattern.id,
            error: error instanceof Error ? error.message : 'Unknown error'
          });
        }
      }
    }
  }

  // =====================
  // MÉTODOS AUXILIARES PARA CREACIÓN DE PATRONES (MIGRADOS)
  // =====================

  /**
   * Crea patrón de ataque desde eventos de fuerza bruta
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async createAttackPatternFromBruteForce(ip: string, events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot> {
    const now = new Date();
    const firstEvent = events.sort((a, b) => (a.createdAt?.getTime() || 0) - (b.createdAt?.getTime() || 0))[0];
    const lastEvent = events.sort((a, b) => (b.createdAt?.getTime() || 0) - (a.createdAt?.getTime() || 0))[0];

    return {
      id: `distributed_brute_force_${ip}_${now.getTime()}`,
      patternName: `Distributed Brute Force Attack from ${ip}`,
      patternType: 'distributed_brute_force',
      sourceIpCount: 1,
      sourceIpsHash: this.hashString(ip),
      targetEndpoints: [...new Set(events.map(e => e.endpoint))],
      attackDuration: (lastEvent.createdAt?.getTime() || now.getTime()) - (firstEvent.createdAt?.getTime() || now.getTime()),
      requestCount: events.length,
      successRate: events.filter(e => e.outcome === EVENT_OUTCOMES.SUCCESS).length / events.length,
      uniqueUserAgents: new Set(events.map(e => e.userAgent).filter(Boolean)).size,
      status: 'active',
      severity: events.length >= 10 ? 'critical' : 'high',
      firstDetectedAt: firstEvent.createdAt || now,
      lastDetectedAt: lastEvent.createdAt || now,
      createdAt: now,
      updatedAt: now,
    };
  }

  /**
   * Crea patrón de ataque desde eventos de reconocimiento
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async createAttackPatternFromReconnaissance(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot> {
    const now = new Date();
    const uniqueIPs = new Set(events.map(e => e.ipAddress));
    const firstEvent = events[0];
    const lastEvent = events[events.length - 1];

    return {
      id: `reconnaissance_${now.getTime()}`,
      patternName: 'Reconnaissance/Scanning Pattern',
      patternType: 'reconnaissance_campaign',
      sourceIpCount: uniqueIPs.size,
      sourceIpsHash: this.hashString(Array.from(uniqueIPs).join(',')),
      targetEndpoints: [...new Set(events.map(e => e.endpoint))],
      attackDuration: (lastEvent.createdAt?.getTime() || now.getTime()) - (firstEvent.createdAt?.getTime() || now.getTime()),
      requestCount: events.length,
      successRate: events.filter(e => e.outcome === EVENT_OUTCOMES.SUCCESS).length / events.length,
      uniqueUserAgents: new Set(events.map(e => e.userAgent).filter(Boolean)).size,
      status: 'active',
      severity: uniqueIPs.size > 3 ? 'high' : 'medium',
      firstDetectedAt: firstEvent.createdAt || now,
      lastDetectedAt: lastEvent.createdAt || now,
      createdAt: now,
      updatedAt: now,
    };
  }

  /**
   * Crea patrón de ataque coordinado
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService (con nombre corregido)
   */
  private async createAttackPatternFromCoordinatedAttack(events: SecurityEventSnapshot[], uniqueIPs: Set<string>): Promise<AttackPatternSnapshot> {
    const now = new Date();
    const firstEvent = events[0];
    const lastEvent = events[events.length - 1];

    return {
      id: `coordinated_attack_${now.getTime()}`,
      patternName: 'Coordinated Attack Pattern',
      patternType: 'coordinated_attack',
      sourceIpCount: uniqueIPs.size,
      sourceIpsHash: this.hashString(Array.from(uniqueIPs).join(',')),
      targetEndpoints: [...new Set(events.map(e => e.endpoint))],
      attackDuration: (lastEvent.createdAt?.getTime() || now.getTime()) - (firstEvent.createdAt?.getTime() || now.getTime()),
      requestCount: events.length,
      successRate: events.filter(e => e.outcome === EVENT_OUTCOMES.SUCCESS).length / events.length,
      uniqueUserAgents: new Set(events.map(e => e.userAgent).filter(Boolean)).size,
      status: 'active',
      severity: 'critical',
      firstDetectedAt: firstEvent.createdAt || now,
      lastDetectedAt: lastEvent.createdAt || now,
      createdAt: now,
      updatedAt: now,
    };
  }

  /**
   * Crea patrón de escalación de privilegios
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async createAttackPatternFromPrivilegeEscalation(ip: string, events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot> {
    const now = new Date();
    const firstEvent = events[0];
    const lastEvent = events[events.length - 1];

    return {
      id: `privilege_escalation_${ip}_${now.getTime()}`,
      patternName: `Privilege Escalation Attempt from ${ip}`,
      patternType: 'privilege_escalation',
      sourceIpCount: 1,
      sourceIpsHash: this.hashString(ip),
      targetEndpoints: [...new Set(events.map(e => e.endpoint))],
      attackDuration: (lastEvent.createdAt?.getTime() || now.getTime()) - (firstEvent.createdAt?.getTime() || now.getTime()),
      requestCount: events.length,
      successRate: events.filter(e => e.outcome === EVENT_OUTCOMES.SUCCESS).length / events.length,
      uniqueUserAgents: new Set(events.map(e => e.userAgent).filter(Boolean)).size,
      status: 'active',
      severity: 'high',
      firstDetectedAt: firstEvent.createdAt || now,
      lastDetectedAt: lastEvent.createdAt || now,
      createdAt: now,
      updatedAt: now,
    };
  }

  /**
   * Crea patrón de evasión
   * MIGRADO EXACTAMENTE desde SecurityAnalysisService
   */
  private async createAttackPatternFromEvasion(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot> {
    const now = new Date();
    const uniqueIPs = new Set(events.map(e => e.ipAddress));
    const firstEvent = events[0];
    const lastEvent = events[events.length - 1];

    return {
      id: `evasion_pattern_${now.getTime()}`,
      patternName: 'Security Evasion Pattern',
      patternType: 'evasion',
      sourceIpCount: uniqueIPs.size,
      sourceIpsHash: this.hashString(Array.from(uniqueIPs).join(',')),
      targetEndpoints: [...new Set(events.map(e => e.endpoint))],
      attackDuration: (lastEvent.createdAt?.getTime() || now.getTime()) - (firstEvent.createdAt?.getTime() || now.getTime()),
      requestCount: events.length,
      successRate: events.filter(e => e.outcome === EVENT_OUTCOMES.SUCCESS).length / events.length,
      uniqueUserAgents: new Set(events.map(e => e.userAgent).filter(Boolean)).size,
      status: 'active',
      severity: events.some(e => e.connectionType === 'tor') ? 'high' : 'medium',
      firstDetectedAt: firstEvent.createdAt || now,
      lastDetectedAt: lastEvent.createdAt || now,
      createdAt: now,
      updatedAt: now,
    };
  }

  // =====================
  // MÉTODOS AUXILIARES NUEVOS PARA THREAT INTELLIGENCE
  // =====================

  /**
   * Agrupa eventos por IP address
   */
  private groupEventsByIP(events: SecurityEventSnapshot[]): Map<string, SecurityEventSnapshot[]> {
    const grouped = new Map<string, SecurityEventSnapshot[]>();
    
    for (const event of events) {
      const existing = grouped.get(event.ipAddress) || [];
      existing.push(event);
      grouped.set(event.ipAddress, existing);
    }
    
    return grouped;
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
    return hash.toString(16);
  }

  /**
   * Calcula span temporal entre eventos
   */
  private calculateTimeSpan(events: SecurityEventSnapshot[]): number {
    if (events.length < 2) return 0;
    
    const timestamps = events
      .map(e => e.createdAt?.getTime() || 0)
      .filter(t => t > 0)
      .sort((a, b) => a - b);
    
    if (timestamps.length < 2) return 0;
    
    return timestamps[timestamps.length - 1] - timestamps[0];
  }

  /**
   * Detecta si hay patrones repetitivos en los eventos
   */
  private hasRepeatingPatterns(events: SecurityEventSnapshot[]): boolean {
    const patterns = events.map(e => `${e.eventType}_${e.endpoint}_${e.method}`);
    const uniquePatterns = new Set(patterns);
    return patterns.length > uniquePatterns.size * 1.5; // 50% o más de repetición
  }

  /**
   * Calcula confianza de correlación
   */
  private calculateCorrelationConfidence(events: SecurityEventSnapshot[], correlationType: string): number {
    let confidence = 0;

    // Confianza base por tipo de correlación
    const baseConfidence = {
      'temporal': 60,
      'spatial': 70,
      'behavioral': 80,
      'pattern_based': 85
    };
    
    confidence += baseConfidence[correlationType as keyof typeof baseConfidence] || 50;

    // Ajustar por número de eventos
    confidence += Math.min(20, events.length * 2);

    // Ajustar por consistencia
    const threatLevels = events.map(e => e.threatLevel).filter(Boolean);
    const uniqueThreatLevels = new Set(threatLevels);
    if (uniqueThreatLevels.size === 1) {
      confidence += 10; // Consistencia en nivel de amenaza
    }

    return Math.min(100, Math.max(0, confidence));
  }

  /**
   * Detecta correlaciones avanzadas entre eventos
   */
  private async detectAdvancedCorrelations(events: SecurityEventSnapshot[]): Promise<any[]> {
    // TODO: Implementar correlaciones avanzadas usando las nuevas tablas
    // Esto podría incluir análisis de IOCs, feeds externos, etc.
    return [];
  }

  /**
   * Detecta escalación de riesgo en patrones
   */
  private detectRiskEscalation(patterns: AttackPatternSnapshot[]): boolean {
    if (patterns.length < 2) return false;

    // Ordenar por tiempo de detección
    const sortedPatterns = patterns.sort((a, b) => 
      (a.firstDetectedAt?.getTime() || 0) - (b.firstDetectedAt?.getTime() || 0)
    );

    // Verificar si la severidad aumenta con el tiempo
    for (let i = 1; i < sortedPatterns.length; i++) {
      const prevSeverity = this.mapSeverityToNumber(sortedPatterns[i - 1].severity);
      const currSeverity = this.mapSeverityToNumber(sortedPatterns[i].severity);
      
      if (currSeverity > prevSeverity) {
        return true; // Escalación detectada
      }
    }

    return false;
  }

  /**
   * Mapea severidad a número para comparación
   */
  private mapSeverityToNumber(severity: string): number {
    const severityMap = {
      'low': 1,
      'medium': 2,
      'high': 3,
      'critical': 4
    };
    return severityMap[severity as keyof typeof severityMap] || 0;
  }

  /**
   * Crea correlación vacía para casos de error
   */
  private createEmptyCorrelation(): ThreatCorrelation {
    return {
      correlationId: `empty_${Date.now()}`,
      relatedEvents: [],
      confidence: 0,
      correlationType: 'temporal'
    };
  }

  /**
   * Crea evaluación de riesgo baseline
   */
  private createBaselineRiskAssessment(): RiskAssessmentResult {
    return {
      overallRisk: 10, // Riesgo mínimo baseline
      riskFactors: ['NO_PATTERNS_DETECTED'],
      recommendedActions: ['Continue monitoring for emerging threats']
    };
  }

  /**
   * ✅ NUEVO: Guarda indicadores de amenaza derivados de eventos críticos
   */
  private async saveThreatIndicatorsFromEvents(events: SecurityEventSnapshot[], confidence: number): Promise<void> {
    try {
      const indicatorsToSave: ThreatIndicator[] = [];

      for (const event of events) {
        // Crear indicador de IP maliciosa
        const ipIndicator: ThreatIndicator = {
          id: `ti_ip_${event.ipAddress}_${Date.now()}`,
          type: 'ip',
          value: event.ipAddress,
          source: 'automated_detection',
          confidence: confidence,
          threatLevel: event.threatLevel,
          description: `Automated detection from security event ${event.id}`,
          tags: [event.eventType, 'automated_detection', event.outcome],
          firstSeenAt: event.createdAt,
          lastSeenAt: event.createdAt,
          isActive: true
        };

        indicatorsToSave.push(ipIndicator);

        // Si hay un endpoint específico, crear indicador de URL
        if (event.endpoint && event.endpoint !== '/') {
          const urlIndicator: ThreatIndicator = {
            id: `ti_url_${event.endpoint.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}`,
            type: 'url',
            value: event.endpoint,
            source: 'automated_detection',
            confidence: confidence * 0.8, // Menor confianza para endpoints
            threatLevel: event.threatLevel,
            description: `Targeted endpoint from security event ${event.id}`,
            tags: [event.eventType, 'targeted_endpoint', event.outcome],
            firstSeenAt: event.createdAt,
            lastSeenAt: event.createdAt,
            isActive: true
          };

          indicatorsToSave.push(urlIndicator);
        }

        // Si hay user agent específico, crear indicador de patrón
        if (event.userAgent && event.userAgent.length > 10) {
          const uaIndicator: ThreatIndicator = {
            id: `ti_ua_${event.userAgent.substring(0, 20).replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}`,
            type: 'user_agent',
            value: event.userAgent,
            source: 'automated_detection',
            confidence: confidence * 0.6, // Menor confianza para user agents
            threatLevel: event.threatLevel,
            description: `Suspicious user agent from security event ${event.id}`,
            tags: [event.eventType, 'suspicious_ua', event.outcome],
            firstSeenAt: event.createdAt,
            lastSeenAt: event.createdAt,
            isActive: true
          };

          indicatorsToSave.push(uaIndicator);
        }
      }

      // Guardar indicadores en batch
      for (const indicator of indicatorsToSave) {
        await this.threatIntelligenceRepository.saveThreatIndicator(indicator);
      }

      this.logger.info('ThreatIntelligence: Saved threat indicators from events', {
        indicatorsSaved: indicatorsToSave.length,
        eventsProcessed: events.length,
        averageConfidence: confidence
      });

    } catch (error) {
      this.logger.error('ThreatIntelligence: Error saving threat indicators', {
        error: error instanceof Error ? error.message : 'Unknown error',
        eventsCount: events.length
      });
      // No re-throw para no afectar el flujo principal
    }
  }

  /**
   * ✅ NUEVO: Correlaciona patrones identificados con patrones existentes
   */
  private async correlateWithExistingPatterns(
    newPatterns: AttackPatternSnapshot[], 
    existingPatterns: AttackPatternSnapshot[]
  ): Promise<AttackPatternSnapshot[]> {
    const correlatedPatterns: AttackPatternSnapshot[] = [];

    for (const newPattern of newPatterns) {
      for (const existingPattern of existingPatterns) {
        // Verificar correlación por tipo de ataque y timing
        if (this.isPatternCorrelated(newPattern, existingPattern)) {
          const correlatedPattern = await this.createCorrelatedPattern(newPattern, existingPattern);
          correlatedPatterns.push(correlatedPattern);
        }
      }
    }

    return correlatedPatterns;
  }

  /**
   * ✅ NUEVO: Detecta evolución de patrones basado en IPs bloqueadas
   */
  private async detectPatternEvolution(
    events: SecurityEventSnapshot[], 
    blockedIPs: BlockedIPSnapshot[]
  ): Promise<AttackPatternSnapshot[]> {
    const evolvedPatterns: AttackPatternSnapshot[] = [];

    if (blockedIPs.length === 0) return evolvedPatterns;

    // Buscar eventos que involucren IPs previamente bloqueadas
    const evolvedEvents = events.filter(event => 
      blockedIPs.some(blocked => blocked.ipAddress === event.ipAddress)
    );

    if (evolvedEvents.length > 0) {
      const uniqueIPs = new Set(evolvedEvents.map(e => e.ipAddress));
      const evolvedPattern: AttackPatternSnapshot = {
        id: `evolved_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
        patternName: 'IP Evolution Pattern',
        patternType: 'evasion',
        sourceIpCount: uniqueIPs.size,
        sourceIpsHash: 'evolved_' + Array.from(uniqueIPs).join('').substring(0, 32),
        targetEndpoints: [...new Set(evolvedEvents.map(e => e.endpoint))],
        attackDuration: Math.max(...evolvedEvents.map(e => e.createdAt.getTime())) - 
                       Math.min(...evolvedEvents.map(e => e.createdAt.getTime())),
        requestCount: evolvedEvents.length,
        successRate: 85, // High success rate for evolved patterns
        status: 'active',
        severity: 'high',
        firstDetectedAt: new Date(Math.min(...evolvedEvents.map(e => e.createdAt.getTime()))),
        lastDetectedAt: new Date(Math.max(...evolvedEvents.map(e => e.createdAt.getTime()))),
        createdAt: new Date(),
        updatedAt: new Date()
      };

      evolvedPatterns.push(evolvedPattern);
    }

    return evolvedPatterns;
  }

  /**
   * ✅ NUEVO: Verifica si dos patrones están correlacionados
   */
  private isPatternCorrelated(pattern1: AttackPatternSnapshot, pattern2: AttackPatternSnapshot): boolean {
    // Correlación por tipo de patrón
    if (pattern1.patternType === pattern2.patternType) {
      return true;
    }

    // Correlación temporal (dentro de 1 hora)
    const timeDiff = Math.abs(
      pattern1.firstDetectedAt.getTime() - pattern2.firstDetectedAt.getTime()
    );
    if (timeDiff < 3600000) { // 1 hora en ms
      return true;
    }

    // Correlación por endpoints objetivo
    const commonEndpoints = pattern1.targetEndpoints.filter(endpoint => 
      pattern2.targetEndpoints.includes(endpoint)
    );
    
    return commonEndpoints.length > 0;
  }

  /**
   * ✅ NUEVO: Crea un patrón correlacionado combinando dos patrones
   */
  private async createCorrelatedPattern(
    pattern1: AttackPatternSnapshot, 
    pattern2: AttackPatternSnapshot
  ): Promise<AttackPatternSnapshot> {
    return {
      id: `corr_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
      patternName: `Correlated: ${pattern1.patternName} + ${pattern2.patternName}`,
      patternType: 'coordinated_attack',
      sourceIpCount: pattern1.sourceIpCount + pattern2.sourceIpCount,
      sourceIpsHash: `corr_${pattern1.sourceIpsHash}_${pattern2.sourceIpsHash}`.substring(0, 64),
      targetEndpoints: [...new Set([...pattern1.targetEndpoints, ...pattern2.targetEndpoints])],
      attackDuration: Math.max(pattern1.attackDuration, pattern2.attackDuration),
      requestCount: pattern1.requestCount + pattern2.requestCount,
      successRate: Math.max(pattern1.successRate, pattern2.successRate),
      status: 'active',
      severity: pattern1.severity === 'critical' || pattern2.severity === 'critical' ? 'critical' : 'high',
      firstDetectedAt: new Date(Math.min(
        pattern1.firstDetectedAt.getTime(),
        pattern2.firstDetectedAt.getTime()
      )),
      lastDetectedAt: new Date(Math.max(
        pattern1.lastDetectedAt.getTime(),
        pattern2.lastDetectedAt.getTime()
      )),
      createdAt: new Date(),
      updatedAt: new Date()
    };
  }

  /**
   * Mapea la fuerza de correlación a tipo de correlación específico
   */
  private mapCorrelationStrengthToType(strength: ThreatCorrelationStrength): 'temporal' | 'spatial' | 'behavioral' | 'pattern_based' {
    switch (strength) {
      case 'critical':
        return 'pattern_based'; // Correlación crítica indica patrones claros
      case 'strong':
        return 'behavioral';    // Correlación fuerte sugiere comportamiento coordinado
      case 'medium':
        return 'spatial';       // Correlación moderada puede ser geográfica
      case 'weak':
      default:
        return 'temporal';      // Correlación débil es principalmente temporal
    }
  }
}
