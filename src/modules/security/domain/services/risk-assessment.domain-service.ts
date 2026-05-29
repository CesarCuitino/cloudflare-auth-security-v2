/**
 * 🛡️ SECURITY MODULE - RISK ASSESSMENT DOMAIN SERVICE
 * Servicio de dominio para evaluación de riesgo y cálculos de amenazas
 * 
 * @description
 * Contiene toda la lógica pura de negocio para:
 * - Cálculo de scores de riesgo combinados
 * - Determinación de niveles de amenaza
 * - Mapeo de categorías de ataque a tipos de evento
 * - Evaluación de acciones recomendadas
 * - Análisis de factores de riesgo
 * 
 * @architecture Clean Architecture - Domain Service Layer
 * @principles SOLID, Pure Functions, No Side Effects
 */
import { EventType, AttackCategory } from '../types';
import { PatternCorrelationDomainService } from './pattern-correlation.domain-service';

// =============================================================================
// 📋 TIPOS Y CONSTANTES DE DOMINIO
// =============================================================================

export type ThreatLevel = 'low' | 'medium' | 'high' | 'critical';
export type RecommendedAction = 'allow' | 'monitor' | 'challenge' | 'block';
export type ConfidenceLevel = 'low' | 'medium' | 'high' | 'very_high';

// =============================================================================
// 📋 INTERFACES DE DOMINIO
// =============================================================================

export interface RiskCalculationInput {
  readonly patternSeverity: number;
  readonly contextRisk: number;
  readonly threatIntelligenceBoost?: number;
  readonly weights?: RiskWeights;
}

export interface RiskWeights {
  readonly pattern: number;
  readonly context: number;
  readonly threatIntelligence: number;
}

export interface RiskAssessmentResult {
  readonly riskScore: number;
  readonly threatLevel: ThreatLevel;
  readonly recommendedAction: RecommendedAction;
  readonly confidenceLevel: ConfidenceLevel;
  readonly factors: RiskFactor[];
}

export interface RiskFactor {
  readonly category: string;
  readonly description: string;
  readonly weight: number;
  readonly contribution: number;
}

export interface ThreatLevelThresholds {
  readonly low: number;
  readonly medium: number;
  readonly high: number;
  readonly critical: number;
}

export interface ActionThresholds {
  readonly monitor: number;
  readonly challenge: number;
  readonly block: number;
}

// =============================================================================
// 📋 CONSTANTES DE DOMINIO
// =============================================================================

export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  pattern: 0.7,
  context: 0.25,
  threatIntelligence: 0.05,
} as const;

export const DEFAULT_THREAT_THRESHOLDS: ThreatLevelThresholds = {
  low: 25,
  medium: 50,
  high: 75,
  critical: 90,
} as const;

export const DEFAULT_ACTION_THRESHOLDS: ActionThresholds = {
  monitor: 50,
  challenge: 70,
  block: 85,
} as const;

export const ATTACK_CATEGORY_TO_EVENT_TYPE_MAP: Record<AttackCategory, EventType> = {
  SQL_INJECTION: 'SQL_INJECTION_ATTEMPT',
  XSS: 'XSS_ATTEMPT',
  COMMAND_INJECTION: 'COMMAND_INJECTION_ATTEMPT',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL_ATTEMPT',
  LDAP_INJECTION: 'LDAP_INJECTION_ATTEMPT',
  NOSQL_INJECTION: 'NOSQL_INJECTION_ATTEMPT',
  GRAPHQL_ABUSE: 'GRAPHQL_INTROSPECTION',
  USER_AGENT_ABUSE: 'SUSPICIOUS_ACTIVITY',
  HEADER_MANIPULATION: 'ANOMALOUS_BEHAVIOR',
  ENDPOINT_ABUSE: 'API_ABUSE',
  BYPASS_ATTEMPT: 'BUSINESS_LOGIC_BYPASS',
} as const;

export const CONFIDENCE_LEVEL_THRESHOLDS = {
  low: 30,
  medium: 60,
  high: 80,
  very_high: 95,
} as const;

// =============================================================================
// 🧮 SERVICIO DE DOMINIO - EVALUACIÓN DE RIESGO
// =============================================================================

export class RiskAssessmentDomainService {
  
  /**
   * Calcula el score de riesgo combinado usando múltiples factores
   * 
   * @param input - Datos de entrada para el cálculo
   * @returns Score de riesgo normalizado (0-100)
   */
  static calculateCombinedRiskScore(input: RiskCalculationInput): number {
    const weights = input.weights || DEFAULT_RISK_WEIGHTS;
    const threatBoost = input.threatIntelligenceBoost || 0;
    
    // Validar entrada
    this.validateRiskInput(input);
    this.validateWeights(weights);
    
    // Calcular score combinado
    const combinedScore = 
      (input.patternSeverity * weights.pattern) +
      (input.contextRisk * weights.context) +
      (threatBoost * weights.threatIntelligence);
    
    // Normalizar y limitar entre 0-100
    return Math.min(100, Math.max(0, Math.round(combinedScore)));
  }
  
  /**
   * Determina el nivel de amenaza basado en el score de riesgo
   * 
   * @param riskScore - Score de riesgo (0-100)
   * @param thresholds - Umbrales personalizados (opcional)
   * @returns Nivel de amenaza
   */
  static determineThreatLevel(
    riskScore: number, 
    thresholds: ThreatLevelThresholds = DEFAULT_THREAT_THRESHOLDS
  ): ThreatLevel {
    this.validateRiskScore(riskScore);
    this.validateThresholds(thresholds);
    
    if (riskScore >= thresholds.critical) return 'critical';
    if (riskScore >= thresholds.high) return 'high';
    if (riskScore >= thresholds.medium) return 'medium';
    return 'low';
  }
  
  /**
   * Determina la acción recomendada basada en el score de riesgo
   * 
   * @param riskScore - Score de riesgo (0-100)
   * @param thresholds - Umbrales de acción personalizados (opcional)
   * @returns Acción recomendada
   */
  static determineRecommendedAction(
    riskScore: number,
    thresholds: ActionThresholds = DEFAULT_ACTION_THRESHOLDS
  ): RecommendedAction {
    this.validateRiskScore(riskScore);
    this.validateActionThresholds(thresholds);
    
    if (riskScore >= thresholds.block) return 'block';
    if (riskScore >= thresholds.challenge) return 'challenge';
    if (riskScore >= thresholds.monitor) return 'monitor';
    return 'allow';
  }
  
  /**
   * Calcula el nivel de confianza basado en múltiples factores
   * 
   * @param riskScore - Score de riesgo
   * @param patternMatches - Número de patrones coincidentes
   * @param contextFactors - Número de factores de contexto
   * @returns Nivel de confianza
   */
  static calculateConfidenceLevel(
    riskScore: number,
    patternMatches: number,
    contextFactors: number
  ): ConfidenceLevel {
    this.validateRiskScore(riskScore);
    
    // Score base de confianza basado en el riesgo
    let confidenceScore = riskScore;
    
    // Bonus por múltiples patrones coincidentes
    if (patternMatches > 1) {
      confidenceScore += Math.min(15, patternMatches * 3);
    }
    
    // Bonus por múltiples factores de contexto
    if (contextFactors > 2) {
      confidenceScore += Math.min(10, contextFactors * 2);
    }
    
    // Penalización si hay pocos indicadores
    if (patternMatches === 0 && contextFactors <= 1) {
      confidenceScore = Math.max(0, confidenceScore - 20);
    }
    
    // Normalizar
    confidenceScore = Math.min(100, confidenceScore);
    
    // Determinar nivel
    if (confidenceScore >= CONFIDENCE_LEVEL_THRESHOLDS.very_high) return 'very_high';
    if (confidenceScore >= CONFIDENCE_LEVEL_THRESHOLDS.high) return 'high';
    if (confidenceScore >= CONFIDENCE_LEVEL_THRESHOLDS.medium) return 'medium';
    return 'low';
  }
  
  /**
   * Mapea categorías de ataque a tipos de evento
   * 
   * @param categories - Array de categorías de ataque
   * @returns Array de tipos de evento correspondientes
   */
  static mapAttackCategoriesToEventTypes(categories: AttackCategory[]): EventType[] {
    if (!Array.isArray(categories)) {
      throw new Error('Categories must be an array');
    }
    
    return categories
      .map(category => ATTACK_CATEGORY_TO_EVENT_TYPE_MAP[category])
      .filter(Boolean); // Filtrar valores undefined
  }
  
  /**
   * Calcula factores de riesgo detallados con contribuciones
   * 
   * @param patternAnalysis - Análisis de patrones
   * @param contextAnalysis - Análisis de contexto
   * @param weights - Pesos para el cálculo
   * @returns Array de factores de riesgo con contribuciones
   */
  static calculateDetailedRiskFactors(
    patternAnalysis: { matchedPatterns: string[]; severityScore: number },
    contextAnalysis: { factors: string[]; riskScore: number },
    weights: RiskWeights = DEFAULT_RISK_WEIGHTS
  ): RiskFactor[] {
    const factors: RiskFactor[] = [];
    
    // Factores de patrones
    if (patternAnalysis.matchedPatterns.length > 0) {
      const patternContribution = patternAnalysis.severityScore * weights.pattern;
      factors.push({
        category: 'PATTERN_ANALYSIS',
        description: `${patternAnalysis.matchedPatterns.length} malicious patterns detected`,
        weight: weights.pattern,
        contribution: Math.round(patternContribution),
      });
      
      // Detalles de patrones individuales
      patternAnalysis.matchedPatterns.forEach((pattern, index) => {
        if (index < 3) { // Limitar a top 3 para evitar spam
          factors.push({
            category: 'PATTERN_DETAIL',
            description: pattern,
            weight: weights.pattern / patternAnalysis.matchedPatterns.length,
            contribution: Math.round(patternContribution / patternAnalysis.matchedPatterns.length),
          });
        }
      });
    }
    
    // Factores de contexto
    if (contextAnalysis.factors.length > 0) {
      const contextContribution = contextAnalysis.riskScore * weights.context;
      factors.push({
        category: 'CONTEXT_ANALYSIS',
        description: `${contextAnalysis.factors.length} suspicious context factors`,
        weight: weights.context,
        contribution: Math.round(contextContribution),
      });
      
      // Detalles de factores de contexto
      contextAnalysis.factors.forEach((factor, index) => {
        if (index < 3) { // Limitar a top 3
          factors.push({
            category: 'CONTEXT_DETAIL',
            description: factor,
            weight: weights.context / contextAnalysis.factors.length,
            contribution: Math.round(contextContribution / contextAnalysis.factors.length),
          });
        }
      });
    }
    
    return factors;
  }
  
  /**
   * Realiza una evaluación completa de riesgo
   * 
   * @param input - Datos de entrada para la evaluación
   * @param patternAnalysis - Análisis de patrones
   * @param contextAnalysis - Análisis de contexto
   * @returns Resultado completo de la evaluación de riesgo
   */
  static performCompleteRiskAssessment(
    input: RiskCalculationInput,
    patternAnalysis: { matchedPatterns: string[]; severityScore: number },
    contextAnalysis: { factors: string[]; riskScore: number }
  ): RiskAssessmentResult {
    // Calcular score de riesgo
    const riskScore = this.calculateCombinedRiskScore(input);
    
    // Determinar nivel de amenaza
    const threatLevel = this.determineThreatLevel(riskScore);
    
    // Determinar acción recomendada
    const recommendedAction = this.determineRecommendedAction(riskScore);
    
    // Calcular nivel de confianza
    const confidenceLevel = this.calculateConfidenceLevel(
      riskScore,
      patternAnalysis.matchedPatterns.length,
      contextAnalysis.factors.length
    );
    
    // Calcular factores detallados
    const factors = this.calculateDetailedRiskFactors(
      patternAnalysis,
      contextAnalysis,
      input.weights
    );
    
    return {
      riskScore,
      threatLevel,
      recommendedAction,
      confidenceLevel,
      factors,
    };
  }
  
  /**
   * Determina si se debe bloquear basado en configuración
   * 
   * @param riskScore - Score de riesgo
   * @param autoBlockingEnabled - Si el auto-bloqueo está habilitado
   * @param blockingThreshold - Umbral para bloqueo automático
   * @returns True si se debe bloquear
   */
  static shouldAutoBlock(
    riskScore: number,
    autoBlockingEnabled: boolean = true,
    blockingThreshold: number = DEFAULT_ACTION_THRESHOLDS.block
  ): boolean {
    if (!autoBlockingEnabled) {
      return false;
    }
    
    this.validateRiskScore(riskScore);
    
    if (blockingThreshold < 0 || blockingThreshold > 100) {
      throw new Error('Blocking threshold must be between 0 and 100');
    }
    
    return riskScore >= blockingThreshold;
  }
  
  /**
   * Calcula el boost de threat intelligence basado en indicadores
   * 
   * @param indicators - Array de indicadores de amenaza
   * @returns Score de boost (0-100)
   */
  static calculateThreatIntelligenceBoost(
    indicators: Array<{ confidence: number; severity: 'low' | 'medium' | 'high' | 'critical' }>
  ): number {
    if (!Array.isArray(indicators) || indicators.length === 0) {
      return 0;
    }
    
    // Mapear severidad a multiplicadores
    const severityMultipliers = {
      low: 1,
      medium: 1.5,
      high: 2,
      critical: 3,
    };
    
    // Calcular score promedio ponderado
    let totalWeightedScore = 0;
    let totalWeight = 0;
    
    indicators.forEach(indicator => {
      const multiplier = severityMultipliers[indicator.severity];
      const weightedScore = indicator.confidence * multiplier;
      totalWeightedScore += weightedScore;
      totalWeight += multiplier;
    });
    
    if (totalWeight === 0) return 0;
    
    const averageScore = totalWeightedScore / totalWeight;
    
    // Normalizar y limitar
    return Math.min(100, Math.max(0, Math.round(averageScore)));
  }
  
  // =============================================================================
  // 🔍 MÉTODOS DE VALIDACIÓN PRIVADOS
  // =============================================================================
  
  private static validateRiskInput(input: RiskCalculationInput): void {
    if (!input || typeof input !== 'object') {
      throw new Error('Risk calculation input must be an object');
    }
    
    if (typeof input.patternSeverity !== 'number' || input.patternSeverity < 0 || input.patternSeverity > 100) {
      throw new Error('Pattern severity must be a number between 0 and 100');
    }
    
    if (typeof input.contextRisk !== 'number' || input.contextRisk < 0 || input.contextRisk > 100) {
      throw new Error('Context risk must be a number between 0 and 100');
    }
    
    if (input.threatIntelligenceBoost !== undefined) {
      if (typeof input.threatIntelligenceBoost !== 'number' || 
          input.threatIntelligenceBoost < 0 || 
          input.threatIntelligenceBoost > 100) {
        throw new Error('Threat intelligence boost must be a number between 0 and 100');
      }
    }
  }
  
  private static validateWeights(weights: RiskWeights): void {
    if (!weights || typeof weights !== 'object') {
      throw new Error('Weights must be an object');
    }
    
    const { pattern, context, threatIntelligence } = weights;
    
    if (typeof pattern !== 'number' || pattern < 0 || pattern > 1) {
      throw new Error('Pattern weight must be a number between 0 and 1');
    }
    
    if (typeof context !== 'number' || context < 0 || context > 1) {
      throw new Error('Context weight must be a number between 0 and 1');
    }
    
    if (typeof threatIntelligence !== 'number' || threatIntelligence < 0 || threatIntelligence > 1) {
      throw new Error('Threat intelligence weight must be a number between 0 and 1');
    }
    
    const totalWeight = pattern + context + threatIntelligence;
    if (Math.abs(totalWeight - 1) > 0.001) {
      throw new Error(`Weights must sum to 1, got ${totalWeight}`);
    }
  }
  
  private static validateRiskScore(riskScore: number): void {
    if (typeof riskScore !== 'number' || riskScore < 0 || riskScore > 100) {
      throw new Error('Risk score must be a number between 0 and 100');
    }
  }
  
  private static validateThresholds(thresholds: ThreatLevelThresholds): void {
    const { low, medium, high, critical } = thresholds;
    
    if (typeof low !== 'number' || low < 0 || low > 100) {
      throw new Error('Low threshold must be a number between 0 and 100');
    }
    
    if (typeof medium !== 'number' || medium < 0 || medium > 100) {
      throw new Error('Medium threshold must be a number between 0 and 100');
    }
    
    if (typeof high !== 'number' || high < 0 || high > 100) {
      throw new Error('High threshold must be a number between 0 and 100');
    }
    
    if (typeof critical !== 'number' || critical < 0 || critical > 100) {
      throw new Error('Critical threshold must be a number between 0 and 100');
    }
    
    if (low >= medium || medium >= high || high >= critical) {
      throw new Error('Thresholds must be ordered: low < medium < high < critical');
    }
  }
  
  private static validateActionThresholds(thresholds: ActionThresholds): void {
    const { monitor, challenge, block } = thresholds;
    
    if (typeof monitor !== 'number' || monitor < 0 || monitor > 100) {
      throw new Error('Monitor threshold must be a number between 0 and 100');
    }
    
    if (typeof challenge !== 'number' || challenge < 0 || challenge > 100) {
      throw new Error('Challenge threshold must be a number between 0 and 100');
    }
    
    if (typeof block !== 'number' || block < 0 || block > 100) {
      throw new Error('Block threshold must be a number between 0 and 100');
    }
    
    if (monitor >= challenge || challenge >= block) {
      throw new Error('Action thresholds must be ordered: monitor < challenge < block');
    }
  }
}

// =============================================================================
// 🧮 SERVICIO DE DOMINIO - UTILIDADES DE ANÁLISIS
// =============================================================================

export class ThreatAnalysisDomainService {
  
  /**
   * Determina la prioridad de un evento de seguridad
   * 
   * @param riskScore - Score de riesgo
   * @param threatLevel - Nivel de amenaza
   * @param attackTypes - Tipos de ataque detectados
   * @returns Prioridad (1-5, donde 5 es más crítico)
   */
  static determinePriority(
    riskScore: number,
    threatLevel: ThreatLevel,
    attackTypes: EventType[]
  ): number {
    let priority = 1;
    
    // Base priority basada en threat level
    switch (threatLevel) {
      case 'critical':
        priority = 5;
        break;
      case 'high':
        priority = 4;
        break;
      case 'medium':
        priority = 3;
        break;
      case 'low':
        priority = 2;
        break;
    }
    
    // Ajustar por tipos de ataque críticos
    const criticalAttackTypes = [
      'SQL_INJECTION_ATTEMPT',
      'COMMAND_INJECTION_ATTEMPT',
      'PATH_TRAVERSAL_ATTEMPT',
    ];
    
    const hasCriticalAttack = attackTypes.some(type => criticalAttackTypes.includes(type));
    if (hasCriticalAttack && priority < 5) {
      priority = Math.min(5, priority + 1);
    }
    
    // Ajustar por score muy alto
    if (riskScore >= 95 && priority < 5) {
      priority = 5;
    }
    
    return priority;
  }

  // =============================================================================
  // 🔍 ANÁLISIS DE PATRONES - NUEVA FUNCIONALIDAD
  // =============================================================================

  /**
   * Analiza patrones maliciosos en el request usando ThreatSignatures inyectados
   * @param requestData Datos del request a analizar
   * @param dependencies Dependencias inyectadas desde la capa de aplicación
   */
  static async analyzePatterns(
    requestData: {
      payload?: string;
      endpoint: string;
      userAgent: string;
      headers: Record<string, string>;
    },
    dependencies: {
      patterns: Record<string, any[]>;
      executePatternSafely: (pattern: RegExp, input: string, cacheKey: string) => Promise<any>;
      hashString: (str: string) => string;
      suspiciousUserAgents: string[];
    }
  ): Promise<{
    detectedCategories: string[];
    matchedPatterns: string[];
    severityScore: number;
  }> {
    try {
      // ✅ Usar método consolidado para todo el análisis
      const results = await this.analyzeAllPatterns(
        requestData.payload,
        requestData.endpoint,
        requestData.userAgent,
        requestData.headers,
        dependencies.patterns,
        dependencies.executePatternSafely,
        dependencies.hashString,
        dependencies.suspiciousUserAgents
      );

      return {
        detectedCategories: [...new Set(results.categories)],
        matchedPatterns: results.patterns,
        severityScore: Math.min(100, results.severity),
      };

    } catch (error) {
      console.warn('[ThreatAnalysisDomainService] Pattern analysis error:', error);
      return {
        detectedCategories: [],
        matchedPatterns: ['Pattern analysis failed - using safe defaults'],
        severityScore: 0,
      };
    }
  }

  /**
   * Analiza el contexto completo del request para detectar patrones sospechosos
   */
  static analyzeRequestContext(requestData: {
    method: string;
    endpoint: string;
    headers: Record<string, string>;
    payload?: string;
    userAgent: string;
  }): { factors: string[]; riskScore: number } {
    const factors: string[] = [];
    let riskScore = 0;

    // Análisis de endpoint sensible
    if (/\/admin|\/api.*admin|\/debug|\/config|\/management/.test(requestData.endpoint)) {
      factors.push('Sensitive endpoint access');
      riskScore += 25;
    }

    // Análisis de endpoint de autenticación
    if (/\/auth|\/login|\/signin|\/oauth/.test(requestData.endpoint)) {
      factors.push('Authentication endpoint access');
      riskScore += 15;
    }

    // Análisis de método HTTP de alto riesgo
    if (['DELETE', 'PUT', 'PATCH'].includes(requestData.method)) {
      factors.push('High-risk HTTP method');
      riskScore += 15;
    }

    // Análisis de headers estándar faltantes
    const requiredHeaders = ['accept', 'user-agent'];
    const missingHeaders = requiredHeaders.filter(h => !requestData.headers[h]);
    if (missingHeaders.length > 0) {
      factors.push(`Missing standard headers: ${missingHeaders.join(', ')}`);
      riskScore += missingHeaders.length * 5;
    }

    // Análisis de payload grande
    if (requestData.payload && requestData.payload.length > 10000) {
      factors.push('Large payload size');
      riskScore += 10;
    }

    // Análisis de payload extremadamente grande
    if (requestData.payload && requestData.payload.length > 100000) {
      factors.push('Extremely large payload size');
      riskScore += 20;
    }

    // Análisis de User Agent sospechoso
    if (!requestData.userAgent || requestData.userAgent.trim().length === 0) {
      factors.push('Missing User Agent');
      riskScore += 15;
    } else if (requestData.userAgent.length < 10) {
      factors.push('Unusually short User Agent');
      riskScore += 10;
    }

    // Análisis de headers de proxy/forwarding
    const proxyHeaders = ['x-forwarded-for', 'x-real-ip', 'x-cluster-client-ip'];
    const foundProxyHeaders = proxyHeaders.filter(h => requestData.headers[h]);
    if (foundProxyHeaders.length > 1) {
      factors.push('Multiple proxy headers detected');
      riskScore += 10;
    }

    // Análisis de Content-Type inconsistente
    if (requestData.method === 'POST' && requestData.payload && !requestData.headers['content-type']) {
      factors.push('POST request without Content-Type header');
      riskScore += 8;
    }

    return {
      factors,
      riskScore: Math.min(100, riskScore)
    };
  }

  /**
   * Analiza todos los patrones de forma consolidada
   */
  private static async analyzeAllPatterns(
    payload: string | undefined,
    endpoint: string,
    userAgent: string,
    headers: Record<string, string>,
    patterns: Record<string, any[]>,
    executePatternSafely: (pattern: RegExp, input: string, cacheKey: string) => Promise<any>,
    hashString: (str: string) => string,
    suspiciousUserAgents: string[]
  ): Promise<{ categories: string[]; patterns: string[]; severity: number }> {
    const results = { categories: [] as string[], patterns: [] as string[], severity: 0 };

    // Análisis consolidado del payload
    if (payload) {
      for (const [category, categoryPatterns] of Object.entries(patterns)) {
        if (!Array.isArray(categoryPatterns)) continue;
        
        for (const pattern of categoryPatterns) {
          const cacheKey = `${category.toLowerCase()}_${pattern.id}_${hashString(payload)}`;
          const execution = await executePatternSafely(pattern.pattern, payload, cacheKey);
          
          if (execution.match) {
            results.categories.push(category);
            results.patterns.push(`${category}: ${pattern.description}`);
            results.severity += pattern.severity;
          }
        }
      }
    }

    // Análisis del endpoint (solo Path Traversal)
    const pathPatterns = patterns.PATH_TRAVERSAL || [];
    for (const pattern of pathPatterns) {
      const cacheKey = `path_${pattern.id}_${hashString(endpoint)}`;
      const execution = await executePatternSafely(pattern.pattern, endpoint, cacheKey);
      
      if (execution.match) {
        results.categories.push('PATH_TRAVERSAL');
        results.patterns.push(`Path Traversal: ${pattern.description}`);
        results.severity += pattern.severity;
      }
    }

    // Análisis del User Agent
    if (!userAgent || userAgent.trim().length === 0) {
      results.categories.push('USER_AGENT_ABUSE');
      results.patterns.push('Missing User Agent');
      results.severity += 20;
    } else {
      const userAgentLower = userAgent.toLowerCase();
      
      for (const suspiciousUA of suspiciousUserAgents) {
        if (userAgentLower.includes(suspiciousUA.toLowerCase())) {
          results.categories.push('USER_AGENT_ABUSE');
          results.patterns.push(`Suspicious User Agent: ${suspiciousUA}`);
          results.severity += 15;
        }
      }

      if (userAgent.length < 10) {
        results.categories.push('USER_AGENT_ABUSE');
        results.patterns.push('Unusually short User Agent');
        results.severity += 10;
      }
    }

    // Análisis de headers
    const suspiciousHeaders = ['x-cluster-client-ip', 'x-forwarded-for', 'x-real-ip'];
    for (const header of suspiciousHeaders) {
      if (headers[header]) {
        results.categories.push('HEADER_MANIPULATION');
        results.patterns.push(`Suspicious header present: ${header}`);
        results.severity += 5;
      }
    }

    for (const [key, value] of Object.entries(headers)) {
      if (value && value.length > 1000) {
        results.categories.push('HEADER_MANIPULATION');
        results.patterns.push(`Oversized header: ${key}`);
        results.severity += 10;
      }
    }

    return results;
  }
}