/**
 * 🛡️ SECURITY MODULE - PATTERN CORRELATION DOMAIN SERVICE
 * Servicio de dominio para correlación y análisis de patrones de seguridad
 * 
 * @description
 * Contiene toda la lógica pura de negocio para:
 * - Correlación temporal de eventos de seguridad
 * - Análisis de patrones combinados y su severidad
 * - Detección de correlaciones espaciales (IP, geografía)
 * - Correlación de comportamientos sospechosos
 * - Enriquecimiento de análisis con threat intelligence
 * - Cálculo de scores de correlación multi-factor
 * 
 * @architecture Clean Architecture - Domain Service Layer
 * @principles SOLID, Pure Functions, No Side Effects
 */

import type { EventType, AttackCategory } from '../types';
import type { 
  ThreatCorrelationType,
  ThreatCorrelationStrength 
} from '../types/threat-correlation.types';
import type { ThreatIndicator } from '../interfaces';
import type { SecurityEventSnapshot } from '../entities';
import { ThreatCorrelationEntity } from '../entities/threat-correlation.entity';

// =============================================================================
// 📋 TIPOS E INTERFACES DE DOMINIO
// =============================================================================

export interface PatternCorrelationInput {
  readonly events: SecurityEventSnapshot[];
  readonly currentPatterns: string[];
  readonly threatIndicators?: ThreatIndicator[];
  readonly timeWindowMs?: number;
  readonly spatialRadius?: number;
}

export interface PatternCorrelationResult {
  readonly correlatedEvents: SecurityEventSnapshot[];
  readonly correlationStrength: ThreatCorrelationStrength;
  readonly correlationType: ThreatCorrelationType;
  readonly confidence: number;
  readonly severityBoost: number;
  readonly matchedPatterns: string[];
  readonly correlationFactors: CorrelationFactor[];
}

export interface CorrelationFactor {
  readonly type: 'temporal' | 'spatial' | 'behavioral' | 'pattern' | 'indicator';
  readonly description: string;
  readonly weight: number;
  readonly contribution: number;
}

export interface EnrichedPatternAnalysis {
  readonly originalCategories: AttackCategory[];
  readonly enrichedCategories: AttackCategory[];
  readonly originalSeverity: number;
  readonly enrichedSeverity: number;
  readonly correlationBoost: number;
  readonly threatIntelligenceBoost: number;
  readonly combinedPatterns: string[];
}

export interface MultiFactorCorrelation {
  readonly temporalScore: number;
  readonly spatialScore: number;
  readonly behavioralScore: number;
  readonly patternScore: number;
  readonly indicatorScore: number;
  readonly combinedScore: number;
  readonly dominantFactor: string;
  readonly correlationStrength: ThreatCorrelationStrength;
}

// =============================================================================
// 📋 CONSTANTES DE DOMINIO
// =============================================================================

export const CORRELATION_WEIGHTS = {
  TEMPORAL: 0.25,
  SPATIAL: 0.20,
  BEHAVIORAL: 0.20,
  PATTERN: 0.25,
  INDICATOR: 0.10,
} as const;

export const CORRELATION_THRESHOLDS = {
  WEAK: 30,
  MEDIUM: 55,
  STRONG: 75,
  CRITICAL: 90,
} as const;

export const TIME_WINDOWS = {
  IMMEDIATE: 60000,      // 1 minuto
  SHORT_TERM: 300000,    // 5 minutos
  MEDIUM_TERM: 1800000,  // 30 minutos
  LONG_TERM: 3600000,    // 1 hora
} as const;

export const SPATIAL_WEIGHTS = {
  SAME_IP: 100,
  SAME_SUBNET_24: 80,
  SAME_SUBNET_16: 60,
  SAME_ASN: 40,
  SAME_COUNTRY: 20,
} as const;

// =============================================================================
// 🧮 SERVICIO DE DOMINIO - CORRELACIÓN DE PATRONES
// =============================================================================

export class PatternCorrelationDomainService {

  // =============================================================================
  // 🔍 CORRELACIÓN TEMPORAL
  // =============================================================================

  /**
   * Analiza correlaciones temporales entre eventos de seguridad
   * 
   * @param events - Array de eventos para analizar
   * @param timeWindowMs - Ventana temporal en milisegundos
   * @returns Score de correlación temporal (0-100)
   */
  static analyzeTemporalCorrelation(
    events: SecurityEventSnapshot[],
    timeWindowMs: number = TIME_WINDOWS.MEDIUM_TERM
  ): number {
    if (events.length < 2) return 0;

    // Ordenar eventos por timestamp
    const sortedEvents = events
      .filter(e => e.createdAt)
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());

    if (sortedEvents.length < 2) return 0;

    let correlationScore = 0;
    let correlatedPairs = 0;

    // Analizar pares de eventos consecutivos
    for (let i = 0; i < sortedEvents.length - 1; i++) {
      const current = sortedEvents[i];
      const next = sortedEvents[i + 1];
      
      const timeDiff = next.createdAt.getTime() - current.createdAt.getTime();
      
      if (timeDiff <= timeWindowMs) {
        // Calcular score basado en proximidad temporal y severidad
        const proximityScore = Math.max(0, 100 - (timeDiff / timeWindowMs * 100));
        const severityWeight = this.calculateSeverityWeight(current, next);
        
        correlationScore += proximityScore * severityWeight;
        correlatedPairs++;
      }
    }

    // Normalizar por número de pares analizados
    return correlatedPairs > 0 ? Math.min(100, correlationScore / correlatedPairs) : 0;
  }

  /**
   * Detecta patrones de escalación temporal
   * 
   * @param events - Eventos ordenados temporalmente
   * @returns Score de escalación (0-100)
   */
  static detectEscalationPattern(events: SecurityEventSnapshot[]): number {
    if (events.length < 3) return 0;

    const threatLevelWeights = { low: 1, medium: 2, high: 3, critical: 4 };
    let escalationScore = 0;
    let validTransitions = 0;

    for (let i = 0; i < events.length - 1; i++) {
      const current = events[i];
      const next = events[i + 1];
      
      if (!current.threatLevel || !next.threatLevel) continue;

      const currentWeight = threatLevelWeights[current.threatLevel];
      const nextWeight = threatLevelWeights[next.threatLevel];
      
      // Detectar escalación (aumento de severidad)
      if (nextWeight > currentWeight) {
        const escalationMagnitude = nextWeight - currentWeight;
        escalationScore += escalationMagnitude * 25; // Max 75 por transición
        validTransitions++;
      }
    }

    return validTransitions > 0 ? Math.min(100, escalationScore / validTransitions) : 0;
  }

  // =============================================================================
  // 🔍 CORRELACIÓN ESPACIAL
  // =============================================================================

  /**
   * Analiza correlaciones espaciales (IP, geografía, red)
   * 
   * @param events - Eventos para analizar
   * @returns Score de correlación espacial (0-100)
   */
  static analyzeSpatialCorrelation(events: SecurityEventSnapshot[]): number {
    if (events.length < 2) return 0;

    // Agrupar por IP
    const ipGroups = new Map<string, SecurityEventSnapshot[]>();
    events.forEach(event => {
      if (!event.ipAddress) return;
      
      if (!ipGroups.has(event.ipAddress)) {
        ipGroups.set(event.ipAddress, []);
      }
      ipGroups.get(event.ipAddress)!.push(event);
    });

    let totalScore = 0;
    let comparisons = 0;

    // Analizar correlaciones por IP
    for (const [ip, ipEvents] of ipGroups) {
      if (ipEvents.length > 1) {
        // Múltiples eventos de la misma IP = correlación fuerte
        const sameIpScore = Math.min(100, ipEvents.length * 30);
        const avgSeverity = this.calculateAverageSeverity(ipEvents);
        
        totalScore += sameIpScore * (avgSeverity / 100);
        comparisons++;
      }
    }

    // Análisis adicional: subredes relacionadas
    const subnetScore = this.analyzeSubnetCorrelation(events);
    if (subnetScore > 0) {
      totalScore += subnetScore;
      comparisons++;
    }

    return comparisons > 0 ? Math.min(100, totalScore / comparisons) : 0;
  }

  /**
   * Analiza correlaciones entre subredes relacionadas
   */
  private static analyzeSubnetCorrelation(events: SecurityEventSnapshot[]): number {
    const subnets = new Map<string, number>();
    
    events.forEach(event => {
      if (!event.ipAddress) return;
      
      // Extraer subnet /24
      const ipParts = event.ipAddress.split('.');
      if (ipParts.length === 4) {
        const subnet = `${ipParts[0]}.${ipParts[1]}.${ipParts[2]}.0/24`;
        subnets.set(subnet, (subnets.get(subnet) || 0) + 1);
      }
    });

    // Calcular score basado en concentración de subredes
    let maxSubnetEvents = 0;
    for (const count of subnets.values()) {
      maxSubnetEvents = Math.max(maxSubnetEvents, count);
    }

    return maxSubnetEvents > 1 ? Math.min(80, maxSubnetEvents * 20) : 0;
  }

  // =============================================================================
  // 🔍 CORRELACIÓN COMPORTAMENTAL
  // =============================================================================

  /**
   * Analiza patrones de comportamiento sospechoso
   * 
   * @param events - Eventos para analizar
   * @returns Score de correlación comportamental (0-100)
   */
  static analyzeBehavioralCorrelation(events: SecurityEventSnapshot[]): number {
    if (events.length < 2) return 0;

    let behavioralScore = 0;
    let factors = 0;

    // Patrón 1: Múltiples tipos de ataque del mismo origen
    const attackVarietyScore = this.analyzeAttackVariety(events);
    if (attackVarietyScore > 0) {
      behavioralScore += attackVarietyScore;
      factors++;
    }

    // Patrón 2: Secuencia de reconocimiento → explotación
    const exploitationSequenceScore = this.analyzeExploitationSequence(events);
    if (exploitationSequenceScore > 0) {
      behavioralScore += exploitationSequenceScore;
      factors++;
    }

    // Patrón 3: Volumen anormal de requests
    const volumeAnomalyScore = this.analyzeVolumeAnomaly(events);
    if (volumeAnomalyScore > 0) {
      behavioralScore += volumeAnomalyScore;
      factors++;
    }

    // Patrón 4: Evasión de detección
    const evasionScore = this.analyzeEvasionPatterns(events);
    if (evasionScore > 0) {
      behavioralScore += evasionScore;
      factors++;
    }

    return factors > 0 ? Math.min(100, behavioralScore / factors) : 0;
  }

  /**
   * Analiza variedad de tipos de ataque (polimorfismo)
   */
  private static analyzeAttackVariety(events: SecurityEventSnapshot[]): number {
    const attackTypes = new Set(events.map(e => e.eventType));
    const varietyCount = attackTypes.size;

    if (varietyCount <= 1) return 0;
    if (varietyCount >= 5) return 90; // Muy sospechoso

    return Math.min(80, varietyCount * 15);
  }

  /**
   * Detecta secuencias de reconocimiento seguidas de explotación
   */
  private static analyzeExploitationSequence(events: SecurityEventSnapshot[]): number {
    const reconnaissanceTypes = ['SUSPICIOUS_ACTIVITY', 'ANOMALOUS_BEHAVIOR'];
    const exploitationTypes = [
      'SQL_INJECTION_ATTEMPT', 
      'XSS_ATTEMPT', 
      'COMMAND_INJECTION_ATTEMPT',
      'PATH_TRAVERSAL_ATTEMPT'
    ];

    const sortedEvents = events.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
    
    let sequenceScore = 0;
    let hasReconnaissance = false;

    for (const event of sortedEvents) {
      if (reconnaissanceTypes.includes(event.eventType)) {
        hasReconnaissance = true;
      } else if (hasReconnaissance && exploitationTypes.includes(event.eventType)) {
        sequenceScore += 40; // Secuencia detectada
        hasReconnaissance = false; // Reset para detectar nuevas secuencias
      }
    }

    return Math.min(100, sequenceScore);
  }

  /**
   * Detecta anomalías de volumen de requests
   */
  private static analyzeVolumeAnomaly(events: SecurityEventSnapshot[]): number {
    if (events.length < 5) return 0;

    // Calcular requests por minuto
    const timeSpan = this.calculateTimeSpan(events);
    const requestsPerMinute = (events.length / timeSpan) * 60000;

    // Umbrales de anomalía
    if (requestsPerMinute > 100) return 95; // Muy anormal
    if (requestsPerMinute > 50) return 80;  // Anormal
    if (requestsPerMinute > 20) return 60;  // Sospechoso
    if (requestsPerMinute > 10) return 30;  // Elevado

    return 0;
  }

  /**
   * Detecta patrones de evasión de detección
   */
  private static analyzeEvasionPatterns(events: SecurityEventSnapshot[]): number {
    let evasionScore = 0;

    // Patrón 1: User-Agents variables o ausentes
    const userAgents = new Set(events.map(e => e.userAgent || 'MISSING'));
    if (userAgents.has('MISSING') || userAgents.size > events.length * 0.7) {
      evasionScore += 30;
    }

    // Patrón 2: Headers inconsistentes o manipulados
    const hasInconsistentHeaders = events.some(e => 
      !e.userAgent || e.userAgent.length < 10 || e.headersSensitiveCount > 15
    );
    if (hasInconsistentHeaders) {
      evasionScore += 25;
    }

    // Patrón 3: Payloads encodificados múltiples
    const hasEncodedPayloads = events.some(e => 
      (e.requestPayloadSize || 0) > 1000 && (e.maliciousPattern?.includes('encoded') || false)
    );
    if (hasEncodedPayloads) {
      evasionScore += 35;
    }

    return Math.min(100, evasionScore);
  }

  // =============================================================================
  // 🔍 CORRELACIÓN DE PATRONES
  // =============================================================================

  /**
   * Analiza correlaciones entre patrones de ataque detectados
   * 
   * @param events - Eventos con patrones detectados
   * @returns Score de correlación de patrones (0-100)
   */
  static analyzePatternCorrelation(events: SecurityEventSnapshot[]): number {
    if (events.length < 2) return 0;

    // Extraer y normalizar patrones
    const allPatterns = events
      .map(e => e.maliciousPattern || e.attackSignature || '')
      .filter(p => p.length > 0)
      .map(p => p.toLowerCase());

    if (allPatterns.length < 2) return 0;

    let correlationScore = 0;
    let comparisons = 0;

    // Análisis de similitud entre patrones
    for (let i = 0; i < allPatterns.length - 1; i++) {
      for (let j = i + 1; j < allPatterns.length; j++) {
        const similarity = this.calculatePatternSimilarity(allPatterns[i], allPatterns[j]);
        if (similarity > 0.3) { // Umbral de similitud
          correlationScore += similarity * 100;
          comparisons++;
        }
      }
    }

    // Análisis de patrones complementarios
    const complementaryScore = this.analyzeComplementaryPatterns(allPatterns);
    if (complementaryScore > 0) {
      correlationScore += complementaryScore;
      comparisons++;
    }

    return comparisons > 0 ? Math.min(100, correlationScore / comparisons) : 0;
  }

  /**
   * Calcula similitud entre dos patrones usando algoritmo simple
   */
  private static calculatePatternSimilarity(pattern1: string, pattern2: string): number {
    // Algoritmo de Jaccard simple para palabras clave
    const words1 = new Set(pattern1.split(/\s+/));
    const words2 = new Set(pattern2.split(/\s+/));
    
    const intersection = new Set([...words1].filter(x => words2.has(x)));
    const union = new Set([...words1, ...words2]);
    
    return union.size > 0 ? intersection.size / union.size : 0;
  }

  /**
   * Analiza patrones complementarios (secuencias de ataque)
   */
  private static analyzeComplementaryPatterns(patterns: string[]): number {
    const complementaryPairs = [
      ['reconnaissance', 'injection'],
      ['enumeration', 'traversal'],
      ['bypass', 'escalation'],
      ['scan', 'exploit']
    ];

    let complementaryScore = 0;

    for (const [first, second] of complementaryPairs) {
      const hasFirst = patterns.some(p => p.includes(first));
      const hasSecond = patterns.some(p => p.includes(second));
      
      if (hasFirst && hasSecond) {
        complementaryScore += 40;
      }
    }

    return Math.min(100, complementaryScore);
  }

  // =============================================================================
  // 🔍 ENRIQUECIMIENTO CON THREAT INTELLIGENCE
  // =============================================================================

  /**
   * Enriquece análisis de patrones con datos de threat intelligence
   * 
   * @param originalPatterns - Patrones detectados originalmente
   * @param originalSeverity - Severidad original
   * @param threatIndicators - Indicadores de threat intelligence
   * @returns Análisis enriquecido
   */
  static enrichPatternAnalysis(
    originalPatterns: string[],
    originalSeverity: number,
    threatIndicators: ThreatIndicator[] = []
  ): EnrichedPatternAnalysis {
    if (threatIndicators.length === 0) {
      return {
        originalCategories: [],
        enrichedCategories: [],
        originalSeverity,
        enrichedSeverity: originalSeverity,
        correlationBoost: 0,
        threatIntelligenceBoost: 0,
        combinedPatterns: originalPatterns,
      };
    }

    // Calcular boost basado en threat intelligence
    const avgConfidence = threatIndicators.reduce((sum, ti) => sum + ti.confidence, 0) / threatIndicators.length;
    const threatIntelligenceBoost = Math.round(avgConfidence * 0.4); // Máximo 40 puntos

    // Calcular correlación entre patrones detectados e indicadores
    const correlationBoost = this.calculateThreatIntelCorrelation(originalPatterns, threatIndicators);

    // Combinar patrones
    const threatIntelPatterns = threatIndicators.map(ti => `ThreatIntel: ${ti.type} (confidence: ${ti.confidence})`);
    const combinedPatterns = [...originalPatterns, ...threatIntelPatterns];

    // Calcular severidad enriquecida
    const enrichedSeverity = Math.min(100, originalSeverity + threatIntelligenceBoost + correlationBoost);

    return {
      originalCategories: [],
      enrichedCategories: ['ENDPOINT_ABUSE'], // Categoría agregada por threat intel
      originalSeverity,
      enrichedSeverity,
      correlationBoost,
      threatIntelligenceBoost,
      combinedPatterns,
    };
  }

  /**
   * Calcula correlación entre patrones detectados e indicadores de threat intelligence
   */
  private static calculateThreatIntelCorrelation(
    patterns: string[],
    indicators: ThreatIndicator[]
  ): number {
    let correlationScore = 0;
    let matches = 0;

    for (const indicator of indicators) {
      for (const pattern of patterns) {
        // Buscar correlaciones simples por palabras clave
        if (this.findPatternKeywordMatch(pattern, indicator.type)) {
          correlationScore += indicator.confidence * 0.3; // Máximo 30 puntos por match
          matches++;
        }
      }
    }

    return matches > 0 ? Math.min(30, correlationScore / matches) : 0;
  }

  /**
   * Busca coincidencias de palabras clave entre patrón e indicador
   */
  private static findPatternKeywordMatch(pattern: string, indicatorType: string): boolean {
    const patternLower = pattern.toLowerCase();
    const typeLower = indicatorType.toLowerCase();
    
    const keywords = ['injection', 'xss', 'traversal', 'malicious', 'suspicious', 'attack'];
    return keywords.some(keyword => 
      patternLower.includes(keyword) && typeLower.includes(keyword)
    );
  }

  // =============================================================================
  // 🔍 ANÁLISIS MULTI-FACTOR
  // =============================================================================

  /**
   * Realiza análisis de correlación multi-factor completo
   * 
   * @param input - Datos de entrada para correlación
   * @returns Resultado de correlación multi-factor
   */
  static performMultiFactorCorrelation(input: PatternCorrelationInput): MultiFactorCorrelation {
    const { events, threatIndicators = [], timeWindowMs = TIME_WINDOWS.MEDIUM_TERM } = input;

    // Calcular scores individuales
    const temporalScore = this.analyzeTemporalCorrelation(events, timeWindowMs);
    const spatialScore = this.analyzeSpatialCorrelation(events);
    const behavioralScore = this.analyzeBehavioralCorrelation(events);
    const patternScore = this.analyzePatternCorrelation(events);
    const indicatorScore = threatIndicators.length > 0 
      ? this.calculateThreatIntelligenceScore(threatIndicators)
      : 0;

    // Calcular score combinado usando pesos
    const combinedScore = Math.round(
      (temporalScore * CORRELATION_WEIGHTS.TEMPORAL) +
      (spatialScore * CORRELATION_WEIGHTS.SPATIAL) +
      (behavioralScore * CORRELATION_WEIGHTS.BEHAVIORAL) +
      (patternScore * CORRELATION_WEIGHTS.PATTERN) +
      (indicatorScore * CORRELATION_WEIGHTS.INDICATOR)
    );

    // Determinar factor dominante
    const scores = {
      temporal: temporalScore,
      spatial: spatialScore,
      behavioral: behavioralScore,
      pattern: patternScore,
      indicator: indicatorScore,
    };

    const dominantFactor = Object.entries(scores)
      .sort(([,a], [,b]) => b - a)[0][0];

    // Determinar strength de correlación
    const correlationStrength = this.determineCorrelationStrength(combinedScore);

    return {
      temporalScore,
      spatialScore,
      behavioralScore,
      patternScore,
      indicatorScore,
      combinedScore,
      dominantFactor,
      correlationStrength,
    };
  }

  /**
   * Determina la fuerza de correlación basada en el score combinado
   */
  private static determineCorrelationStrength(combinedScore: number): ThreatCorrelationStrength {
    if (combinedScore >= CORRELATION_THRESHOLDS.CRITICAL) return 'critical';
    if (combinedScore >= CORRELATION_THRESHOLDS.STRONG) return 'strong';
    if (combinedScore >= CORRELATION_THRESHOLDS.MEDIUM) return 'medium';
    return 'weak';
  }

  /**
   * Calcula score de threat intelligence
   */
  private static calculateThreatIntelligenceScore(indicators: ThreatIndicator[]): number {
    if (indicators.length === 0) return 0;

    const avgConfidence = indicators.reduce((sum, ti) => sum + ti.confidence, 0) / indicators.length;
    const varietyBonus = Math.min(20, indicators.length * 5);
    
    return Math.min(100, avgConfidence + varietyBonus);
  }

  // =============================================================================
  // 🔧 UTILIDADES DE SOPORTE
  // =============================================================================

  /**
   * Combina múltiples scores de seguridad con pesos opcionales
   * MIGRADO desde ThreatAnalysisDomainService
   * 
   * @param scores - Array de scores individuales
   * @param weights - Pesos opcionales para cada score
   * @returns Score combinado normalizado
   */
  static combineSecurityScores(scores: number[], weights?: number[]): number {
    if (!Array.isArray(scores) || scores.length === 0) {
      return 0;
    }
    
    // Validar scores
    scores.forEach((score, index) => {
      if (typeof score !== 'number' || score < 0 || score > 100) {
        throw new Error(`Score at index ${index} must be a number between 0 and 100`);
      }
    });
    
    // Usar pesos uniformes si no se proporcionan
    const normalizedWeights = weights || scores.map(() => 1 / scores.length);
    
    if (normalizedWeights.length !== scores.length) {
      throw new Error('Weights array must have the same length as scores array');
    }
    
    // Calcular score ponderado
    const weightedSum = scores.reduce((sum, score, index) => {
      return sum + (score * normalizedWeights[index]);
    }, 0);
    
    return Math.min(100, Math.max(0, Math.round(weightedSum)));
  }

  /**
   * Calcula la correlación entre múltiples factores de riesgo
   * MIGRADO desde ThreatAnalysisDomainService
   * 
   * @param factors - Array de factores con sus scores
   * @returns Score de correlación (0-100)
   */
  static calculateRiskFactorCorrelation(factors: Array<{ category: string; score: number }>): number {
    if (!Array.isArray(factors) || factors.length < 2) {
      return 0;
    }
    
    // Buscar patrones de correlación
    const categoryGroups = new Map<string, number[]>();
    
    factors.forEach(factor => {
      const category = factor.category.split('_')[0]; // Agrupar por prefijo
      if (!categoryGroups.has(category)) {
        categoryGroups.set(category, []);
      }
      categoryGroups.get(category)!.push(factor.score);
    });
    
    // Calcular score de correlación basado en diversidad y consistencia
    let correlationScore = 0;
    
    // Bonus por múltiples categorías (diversidad)
    if (categoryGroups.size > 1) {
      correlationScore += Math.min(30, categoryGroups.size * 10);
    }
    
    // Bonus por consistencia dentro de categorías
    categoryGroups.forEach(scores => {
      if (scores.length > 1) {
        const avgScore = scores.reduce((sum, s) => sum + s, 0) / scores.length;
        const variance = scores.reduce((sum, s) => sum + Math.pow(s - avgScore, 2), 0) / scores.length;
        
        // Menor varianza = mayor correlación
        if (variance < 100) {
          correlationScore += Math.min(20, (100 - variance) / 5);
        }
      }
    });
    
    return Math.min(100, Math.round(correlationScore));
  }

  /**
   * Calcula peso de severidad para correlación temporal
   */
  private static calculateSeverityWeight(
    event1: SecurityEventSnapshot,
    event2: SecurityEventSnapshot
  ): number {
    const threatLevelWeights = { low: 0.5, medium: 0.7, high: 0.9, critical: 1.0 };
    
    const weight1 = threatLevelWeights[event1.threatLevel] || 0.3;
    const weight2 = threatLevelWeights[event2.threatLevel] || 0.3;
    
    return (weight1 + weight2) / 2;
  }

  /**
   * Calcula severidad promedio de un grupo de eventos
   */
  private static calculateAverageSeverity(events: SecurityEventSnapshot[]): number {
    const threatLevelScores = { low: 25, medium: 50, high: 75, critical: 100 };
    
    const totalScore = events.reduce((sum, event) => {
      return sum + (threatLevelScores[event.threatLevel] || 0);
    }, 0);

    return events.length > 0 ? totalScore / events.length : 0;
  }

  /**
   * Calcula el rango temporal de eventos en milisegundos
   */
  private static calculateTimeSpan(events: SecurityEventSnapshot[]): number {
    if (events.length < 2) return 0;

    const timestamps = events
      .map(e => e.createdAt.getTime())
      .sort((a, b) => a - b);

    return timestamps[timestamps.length - 1] - timestamps[0];
  }
}
