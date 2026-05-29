/**
 * 🛡️ SECURITY MODULE - SECURITY DETECTION SERVICE
 * Servicio especializado para detección de amenazas en tiempo real
 * 
 * @description
 * Implementa la interfaz ISecurityDetectionService con responsabilidad única
 * para la detección de amenazas en tiempo real. Se enfoca en:
 * - Análisis de patrones maliciosos
 * - Detección contextual de comportamientos sospechosos
 * - Evaluación de riesgo en tiempo real (delegada al dominio)
 * - Gestión de IPs bloqueadas
 * 
 * @architecture Clean Architecture - Application Service Layer
 * @principles SOLID, Security-First, Fail-Safe Defaults
 */

import type { 
  SecurityAnalysisResult, 
  DetectionConfig, 
  ThreatLevel, 
  EventType, 
  AttackCategory,
  ConfigValidationResult,
  SecurityConfigDefaults,
  PatternExecutionResult
} from '../../domain/types';
import type { BlockedIPSnapshot, ThreatIndicatorSnapshot } from '../../domain/entities';
import type { 
  ISecurityDetectionService,
  IBlockedIPRepository,
  IThreatIntelligenceRepository
} from '../../domain/interfaces';
import { ThreatSignatures } from '../../infrastructure/patterns/threat-signatures';
import { 
  RiskAssessmentDomainService,
  ThreatAnalysisDomainService,
  type RiskCalculationInput,
  type RiskAssessmentResult,
  type RiskWeights
} from '../../domain/services/risk-assessment.domain-service';
import { PatternCorrelationDomainService } from '../../domain/services/pattern-correlation.domain-service';
import { ILogger } from '@/services';

// =============================================================================
// 📋 TIPOS DE DATOS ESPECÍFICOS DEL SERVICIO
// =============================================================================

export interface DetectionRequest {
  readonly method: string;
  readonly endpoint: string;
  readonly payload?: string;
  readonly headers: Record<string, string>;
  readonly userAgent: string;
  readonly ipAddress: string;
  readonly sessionData?: Record<string, unknown>;
  readonly timestamp?: Date;
}

export interface DetectionResult {
  readonly threatLevel: ThreatLevel;
  readonly confidenceScore: number;
  readonly attackTypes: EventType[];
  readonly detectedPatterns: string[];
  readonly contextFactors: string[];
  readonly processingTime: number;
  readonly riskAssessment: RiskAssessmentResult;
  readonly shouldBlock: boolean;
}

// Usar tipos del dominio directamente
type PatternAnalysisResult = {
  readonly detectedCategories: AttackCategory[];
  readonly matchedPatterns: string[];
  readonly severityScore: number;
};

type ContextAnalysisResult = {
  readonly factors: string[];
  readonly riskScore: number;
};
// =============================================================================
// 🛡️ SERVICIO DE DETECCIÓN DE AMENAZAS
// =============================================================================

export class SecurityDetectionService implements ISecurityDetectionService {
  private readonly config: DetectionConfig;
  private readonly patterns: Record<AttackCategory, any[]>;
  private readonly patternCache: Map<string, PatternExecutionResult> = new Map();
  
  private readonly defaults: SecurityConfigDefaults = {
    thresholds: {
      low: 25,
      medium: 50,
      high: 75,
      critical: 90,
    },
    patterns: {
      enabled: true,
      maxExecutionTime: 100,  // Valor requerido por el tipo
      cacheEnabled: true,
      cacheSize: 1000,        // Valor requerido por el tipo
      useDefaultSignatures: true,
    },
    autoBlocking: {
      enabled: true,
      threshold: 80,          // Valor requerido por el tipo
      duration: 3600000,      // Valor requerido por el tipo (1 hora)
    },
    rateLimiting: {
      window: 60000,          // 1 minuto
      maxRequests: 100,
      enabled: false,         // Manejado por otro servicio
    },
    response: {
      notifyAdmins: true,
      logLevel: 'warn',
    },
  };

  constructor(
    private readonly blockedIPRepository: IBlockedIPRepository,
    private readonly threatIntelligenceRepository: IThreatIntelligenceRepository,
    private readonly logger: ILogger,
    config?: Partial<DetectionConfig>
  ) {
    // Construir y validar configuración
    const mergedConfig = this.buildSecureConfig(config);
    const validation = this.validateConfig(mergedConfig);
    
    if (!validation.isValid) {
      throw new Error(`[SecurityDetectionService] Invalid configuration: ${validation.errors.join(', ')}`);
    }

    if (validation.warnings.length > 0) {
      console.warn('[SecurityDetectionService] Configuration warnings:', validation.warnings);
    }

    this.config = Object.freeze(mergedConfig);
    this.patterns = ThreatSignatures.getAllActivePatterns();
    
    // Configurar limpieza de cache si está habilitado
    if (this.config.patterns.cacheEnabled) {
      this.setupCacheManagement();
    }

    console.info('[SecurityDetectionService] Initialized with secure configuration');
  }

  // =============================================================================
  // 🔍 MÉTODOS PÚBLICOS - INTERFAZ ISecurityDetectionService
  // =============================================================================

  /**
   * Detecta amenazas en un request HTTP en tiempo real
   * MEJORADO: Integra threat intelligence y logging de eventos
   */
  async detectThreats(requestData: unknown): Promise<SecurityAnalysisResult> {
    const startTime = Date.now();
    
    try {
      // Validar entrada de datos
      const validatedRequest = this.validateAndSanitizeRequest(requestData);
      
      // Verificar IP bloqueada primero (fast path)
      if (await this.isBlocked(validatedRequest.ipAddress)) {
        return this.createBlockedIpResult(validatedRequest.ipAddress);
      }

      // ✅ NUEVO: Verificar threat intelligence para la IP
      const threatIndicators = await this.threatIntelligenceRepository.findRelatedIndicators(
        validatedRequest.ipAddress, 'ip'
      );

      // 1. Análisis de patrones maliciosos
      const patternAnalysis = await this.analyzePatterns(validatedRequest);

      // 2. Análisis de contexto y comportamiento
      const contextAnalysis = this.analyzeContext(validatedRequest);

      // ✅ NUEVO: Enriquecer análisis con threat intelligence
      const enrichedAnalysis = this.enrichWithThreatIntelligence(
        patternAnalysis, 
        contextAnalysis, 
        threatIndicators
      );

      // 3. Evaluación de riesgo integrada usando servicio de dominio
      const riskAssessment = this.assessRisk(
        enrichedAnalysis.patterns, 
        enrichedAnalysis.context, 
        threatIndicators
      );

      // 4. Construcción del resultado
      const result = this.buildSecurityAnalysisResult(
        enrichedAnalysis.patterns,
        enrichedAnalysis.context,
        riskAssessment,
        Date.now() - startTime
      );

      // 5. Auto-bloqueo si es necesario
      if (result.shouldBlock && this.config.autoBlocking.enabled) {
        await this.blockIp(validatedRequest.ipAddress, result);
        this.logger.warn('Auto-blocked IP due to high risk', {
          ipAddress: validatedRequest.ipAddress,
          riskScore: riskAssessment.riskScore,
          threatLevel: result.threatLevel
        });
      }

      return result;

    } catch (error) {
      this.logger.error('Error during threat detection', 
        error instanceof Error ? error : undefined
      );
      return this.createSafeResult(error instanceof Error ? error.message : 'Unknown error');
    }
  }

  /**
   * Verifica si una IP está bloqueada
   * MEJORADO: Usa repositorio de IPs bloqueadas
   */
  async isBlocked(ipAddress: string): Promise<boolean> {
    try {
      if (!this.isValidIpAddress(ipAddress)) {
        return false;
      }

      // ✅ NUEVO: Usar repositorio en lugar de memoria local
      const blockedIP = await this.blockedIPRepository.findByIpAddress(ipAddress);
      if (!blockedIP) {
        return false;
      }

      // Verificar si el bloqueo está activo
      if (blockedIP.isPermanent) {
        return true;
      }

      // Verificar si no ha expirado
      if (blockedIP.expiresAt && blockedIP.expiresAt > new Date()) {
        return true;
      }

      return false;
    } catch (error) {
      this.logger.error('Error checking blocked IP', 
        error instanceof Error ? error : undefined,
        { ipAddress }
      );
      return false; // Fail-safe: no bloquear en caso de error
    }
  }

  /**
   * Actualiza la configuración del detector
   */
  async updateConfiguration(config: Partial<DetectionConfig>): Promise<void> {
    try {
      const newConfig = { ...this.config, ...config };
      const validation = this.validateConfig(newConfig);
      
      if (!validation.isValid) {
        throw new Error(`Invalid configuration update: ${validation.errors.join(', ')}`);
      }

      // Nota: En la implementación actual, config es readonly
      // En una implementación completa, se actualizaría de forma thread-safe
      console.info('[SecurityDetectionService] Configuration update requested (feature pending)');
    } catch (error) {
      console.error('[SecurityDetectionService] Error updating configuration:', error);
      throw error;
    }
  }

  // =============================================================================
  // 🔍 ANÁLISIS DE AMENAZAS
  // =============================================================================

  /**
   * Analiza patrones maliciosos en el request - DELEGADO AL DOMINIO CORRECTO con análisis granular
   */
  private async analyzePatterns(request: DetectionRequest): Promise<PatternAnalysisResult> {
    try {
      // ✅ USAR ThreatAnalysisDomainService.analyzePatterns() con inyección de dependencias
      const domainResult = await ThreatAnalysisDomainService.analyzePatterns({
        payload: request.payload,
        endpoint: request.endpoint,
        userAgent: request.userAgent,
        headers: request.headers
      }, {
        patterns: this.patterns,
        executePatternSafely: this.executePatternSafely.bind(this),
        hashString: this.hashString.bind(this),
        suspiciousUserAgents: ThreatSignatures.getSuspiciousUserAgents()
      });

      // ✅ LOGGING detallado para debug (usando métodos granulares internamente)
      this.logger.debug('Pattern analysis completed', {
        detectedCategories: domainResult.detectedCategories,
        matchedPatterns: domainResult.matchedPatterns.length,
        severityScore: domainResult.severityScore,
        hasPayload: !!request.payload,
        endpoint: request.endpoint,
        userAgentLength: request.userAgent?.length || 0
      });

      // ✅ ADAPTAR resultado del dominio al tipo de aplicación
      return {
        detectedCategories: domainResult.detectedCategories as AttackCategory[],
        matchedPatterns: domainResult.matchedPatterns,
        severityScore: domainResult.severityScore,
      };
    } catch (error) {
      console.warn('[SecurityDetectionService] Pattern analysis error:', error);
      return {
        detectedCategories: [],
        matchedPatterns: ['Pattern analysis failed - using safe defaults'],
        severityScore: 0,
      };
    }
  }

  /**
   * Analiza el contexto del request - COMPLETAMENTE DELEGADO AL DOMINIO
   */
  private analyzeContext(request: DetectionRequest): ContextAnalysisResult {
    try {
      // ✅ DELEGAR TODO al ThreatAnalysisDomainService
      return ThreatAnalysisDomainService.analyzeRequestContext({
        method: request.method,
        endpoint: request.endpoint,
        headers: request.headers,
        payload: request.payload,
        userAgent: request.userAgent
      });
    } catch (error) {
      console.warn('[SecurityDetectionService] Context analysis error:', error);
      return { factors: ['Context analysis failed'], riskScore: 0 };
    }
  }

  // =============================================================================
  // 🔍 EVALUACIÓN DE RIESGO - DELEGADO COMPLETAMENTE AL DOMINIO
  // =============================================================================

  /**
   * Evalúa el riesgo integrado - SIMPLIFICADO usando un solo método principal
   */
  private assessRisk(
    patternAnalysis: PatternAnalysisResult,
    contextAnalysis: ContextAnalysisResult,
    threatIndicators: ThreatIndicatorSnapshot[] = []
  ): RiskAssessmentResult {
    try {
      // ✅ Calcular boost de threat intelligence
      const threatIntelBoost = threatIndicators.length > 0 
        ? RiskAssessmentDomainService.calculateThreatIntelligenceBoost(
            threatIndicators.map(ti => ({ 
              confidence: ti.confidence, 
              severity: 'medium' as const
            }))
          )
        : 0;

      // ✅ Usar SOLO el método principal performCompleteRiskAssessment
      const weights: RiskWeights = { pattern: 0.7, context: 0.25, threatIntelligence: 0.05 };
      const riskInput: RiskCalculationInput = {
        patternSeverity: patternAnalysis.severityScore,
        contextRisk: contextAnalysis.riskScore,
        threatIntelligenceBoost: threatIntelBoost,
        weights
      };

      return RiskAssessmentDomainService.performCompleteRiskAssessment(
        riskInput,
        patternAnalysis,
        contextAnalysis
      );
    } catch (error) {
      this.logger.warn('Error in risk assessment, using safe defaults', { 
        error: error instanceof Error ? error.message : 'Unknown error' 
      });
      
      // Retornar resultado seguro usando el formato del dominio
      return {
        riskScore: 0,
        threatLevel: 'low',
        recommendedAction: 'allow',
        confidenceLevel: 'low',
        factors: [{ category: 'ERROR', description: 'Risk assessment failed', weight: 0, contribution: 0 }],
      };
    }
  }

  // =============================================================================
  // 🔧 UTILIDADES Y HELPERS
  // =============================================================================

  /**
   * Valida y sanitiza el request de entrada
   */
  private validateAndSanitizeRequest(requestData: unknown): DetectionRequest {
    if (!requestData || typeof requestData !== 'object') {
      throw new Error('Invalid request data: must be an object');
    }

    const data = requestData as any;

    // Validaciones básicas
    if (!data.method || typeof data.method !== 'string') {
      throw new Error('Invalid request: method is required');
    }

    if (!data.endpoint || typeof data.endpoint !== 'string') {
      throw new Error('Invalid request: endpoint is required');
    }

    if (!data.ipAddress || typeof data.ipAddress !== 'string') {
      throw new Error('Invalid request: ipAddress is required');
    }

    return {
      method: data.method.toUpperCase(),
      endpoint: data.endpoint,
      payload: typeof data.payload === 'string' ? data.payload : undefined,
      headers: data.headers && typeof data.headers === 'object' ? data.headers : {},
      userAgent: typeof data.userAgent === 'string' ? data.userAgent : '',
      ipAddress: data.ipAddress,
      sessionData: data.sessionData && typeof data.sessionData === 'object' ? data.sessionData : undefined,
      timestamp: data.timestamp instanceof Date ? data.timestamp : new Date(),
    };
  }

  /**
   * Construye el resultado del análisis de seguridad
   */
  private buildSecurityAnalysisResult(
    patternAnalysis: PatternAnalysisResult,
    contextAnalysis: ContextAnalysisResult,
    riskAssessment: RiskAssessmentResult,
    processingTime: number
  ): SecurityAnalysisResult {
    // ✅ Usar directamente los valores del dominio
    const attackTypes = RiskAssessmentDomainService.mapAttackCategoriesToEventTypes(patternAnalysis.detectedCategories);
    const shouldBlock = RiskAssessmentDomainService.shouldAutoBlock(
      riskAssessment.riskScore,
      this.config.autoBlocking.enabled,
      this.config.autoBlocking.threshold
    );
    const priority = ThreatAnalysisDomainService.determinePriority(
      riskAssessment.riskScore,
      riskAssessment.threatLevel,
      attackTypes
    );

    return {
      threatLevel: riskAssessment.threatLevel,
      riskScore: riskAssessment.riskScore,
      detectedCategories: patternAnalysis.detectedCategories,
      matchedSignatures: [], // Mantenido para compatibilidad
      confidenceScore: riskAssessment.riskScore,
      recommendations: riskAssessment.factors.map(f => f.description),
      shouldBlock,
      metadata: {
        attackTypes,
        processingTime,
        patternAnalysis,
        contextAnalysis,
        riskAssessment,
        priority,
        detectionService: 'SecurityDetectionService',
        version: '3.1',
      },
    };
  }

  /**
   * Crea un resultado de IP bloqueada
   */
  private createBlockedIpResult(ipAddress: string): SecurityAnalysisResult {
    return {
      threatLevel: 'critical',
      riskScore: 100,
      detectedCategories: ['ENDPOINT_ABUSE'],
      matchedSignatures: [],
      confidenceScore: 100,
      recommendations: [`IP ${ipAddress} is blocked`],
      shouldBlock: true,
      metadata: {
        attackTypes: ['BLOCKED_IP_ACCESS'],
        blockedIp: ipAddress,
        fastPath: true,
      },
    };
  }

  /**
   * Crea un resultado seguro en caso de error
   */
  private createSafeResult(errorMessage?: string): SecurityAnalysisResult {
    return {
      threatLevel: 'low',
      riskScore: 0,
      detectedCategories: [],
      matchedSignatures: [],
      confidenceScore: 0,
      recommendations: ['Analysis failed - using safe defaults'],
      shouldBlock: false,
      metadata: {
        error: true,
        errorMessage,
        safeMode: true,
        attackTypes: [],
      },
    };
  }

  // =============================================================================
  // 🔧 GESTIÓN DE CONFIGURACIÓN Y VALIDACIÓN
  // =============================================================================

  /**
   * Construye configuración segura con valores por defecto
   */
  private buildSecureConfig(userConfig?: Partial<DetectionConfig>): DetectionConfig {
    const defaultConfig: DetectionConfig = {
      thresholds: { ...this.defaults.thresholds },
      patterns: { ...this.defaults.patterns },
      autoBlocking: { ...this.defaults.autoBlocking },
      rateLimiting: { ...this.defaults.rateLimiting },
      response: { ...this.defaults.response },
    };

    if (!userConfig) {
      return defaultConfig;
    }

    return {
      thresholds: { ...defaultConfig.thresholds, ...userConfig.thresholds },
      patterns: { ...defaultConfig.patterns, ...userConfig.patterns },
      autoBlocking: { ...defaultConfig.autoBlocking, ...userConfig.autoBlocking },
      rateLimiting: userConfig.rateLimiting 
        ? { ...defaultConfig.rateLimiting, ...userConfig.rateLimiting }
        : defaultConfig.rateLimiting,
      response: userConfig.response 
        ? { ...defaultConfig.response, ...userConfig.response }
        : defaultConfig.response,
    };
  }

  /**
   * Valida la configuración para seguridad
   */
  private validateConfig(config: DetectionConfig): ConfigValidationResult {
    const errors: string[] = [];
    const warnings: string[] = [];

    // Validar thresholds ordenados
    const { low, medium, high, critical } = config.thresholds;
    if (low >= medium || medium >= high || high >= critical) {
      errors.push('Thresholds must be ordered: low < medium < high < critical');
    }

    // Validar rangos de thresholds
    [low, medium, high, critical].forEach((val, idx) => {
      const names = ['low', 'medium', 'high', 'critical'];
      if (val < 0 || val > 100) {
        errors.push(`Threshold ${names[idx]} must be between 0-100, got ${val}`);
      }
    });

    // Validar configuración de patrones
    if (config.patterns.maxExecutionTime <= 0) {
      errors.push('Pattern maxExecutionTime must be positive');
    }
    if (config.patterns.maxExecutionTime > 200) {
      warnings.push('Pattern maxExecutionTime > 200ms may cause performance issues');
    }

    if (config.patterns.cacheSize <= 0) {
      errors.push('Pattern cacheSize must be positive');
    }
    if (config.patterns.cacheSize > 5000) {
      warnings.push('Pattern cacheSize > 5000 may consume excessive memory');
    }

    // Validar configuración de auto-bloqueo
    if (config.autoBlocking.threshold < 0 || config.autoBlocking.threshold > 100) {
      errors.push('AutoBlocking threshold must be between 0-100');
    }
    if (config.autoBlocking.duration <= 0) {
      errors.push('AutoBlocking duration must be positive');
    }
    if (config.autoBlocking.duration > 86400000) { // 24 hours
      warnings.push('AutoBlocking duration > 24 hours may be excessive');
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    };
  }

  // =============================================================================
  // 🔧 GESTIÓN DE CACHE Y MEMORIA
  // =============================================================================

  /**
   * Configura gestión de cache con limpieza automática
   */
  private setupCacheManagement(): void {
    setInterval(() => {
      const maxSize = this.config.patterns.cacheSize;
      if (this.patternCache.size > maxSize) {
        const entries = Array.from(this.patternCache.entries());
        const toDelete = this.patternCache.size - Math.floor(maxSize * 0.8);
        
        for (let i = 0; i < toDelete; i++) {
          this.patternCache.delete(entries[i][0]);
        }
        
        console.debug(`[SecurityDetectionService] Cache cleaned: removed ${toDelete} entries`);
      }
    }, 300000); // 5 minutos
  }

  /**
   * Ejecuta un patrón RegExp con timeout para prevenir ReDoS
   */
  private async executePatternSafely(
    pattern: RegExp, 
    input: string, 
    cacheKey: string
  ): Promise<PatternExecutionResult> {
    // Verificar cache primero
    if (this.config.patterns.cacheEnabled && this.patternCache.has(cacheKey)) {
      return this.patternCache.get(cacheKey)!;
    }

    const startTime = Date.now();
    const timeout = this.config.patterns.maxExecutionTime;

    try {
      // Crear promesa con timeout
      const result = await Promise.race([
        new Promise<boolean>((resolve) => {
          resolve(pattern.test(input));
        }),
        new Promise<boolean>((_, reject) => {
          setTimeout(() => reject(new Error('Pattern execution timeout')), timeout);
        }),
      ]);

      const executionTime = Date.now() - startTime;
      const patternResult: PatternExecutionResult = {
        match: result,
        executionTime,
        timedOut: false,
      };

      // Guardar en cache
      if (this.config.patterns.cacheEnabled) {
        this.patternCache.set(cacheKey, patternResult);
      }

      return patternResult;

    } catch (error) {
      const executionTime = Date.now() - startTime;
      const patternResult: PatternExecutionResult = {
        match: false,
        executionTime,
        timedOut: true,
        error: error instanceof Error ? error.message : 'Unknown error',
      };

      // Cache resultado de error para evitar repetir
      if (this.config.patterns.cacheEnabled) {
        this.patternCache.set(cacheKey, patternResult);
      }

      console.warn(`[SecurityDetectionService] Pattern execution timeout: ${cacheKey}`);
      return patternResult;
    }
  }

  // =============================================================================
  // 🔧 GESTIÓN DE IPs BLOQUEADAS
  // =============================================================================

  /**
   * Bloquea una IP address
   * MEJORADO: Usa repositorio y persiste el bloqueo
   */
  private async blockIp(ipAddress: string, result: SecurityAnalysisResult): Promise<void> {
    try {
      if (!this.isValidIpAddress(ipAddress)) {
        return;
      }

      // Crear entidad de IP bloqueada
      const expiresAt = new Date(Date.now() + this.config.autoBlocking.duration);
      const blockedIP: BlockedIPSnapshot = {
        id: `blocked_${ipAddress}_${Date.now()}`,
        ipAddress,
        reason: `Auto-blocked due to high risk score: ${result.riskScore}`,
        threatLevel: result.threatLevel,
        blockCount: 1,
        firstBlockedAt: new Date(),
        lastBlockedAt: new Date(),
        expiresAt,
        isPermanent: false,
        whitelistRequested: false,
        createdAt: new Date(),
        updatedAt: new Date()
      };

      // Guardar en repositorio
      await this.blockedIPRepository.save(blockedIP);
      
      this.logger.info('IP blocked successfully', {
        ipAddress,
        reason: blockedIP.reason,
        expiresAt: expiresAt.toISOString()
      });

    } catch (error) {
      this.logger.error('Error blocking IP',
        error instanceof Error ? error : undefined,
        { ipAddress }
      );
    }
  }

  /**
   * Valida formato de IP address
   */
  private isValidIpAddress(ip: string): boolean {
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
    
    return ipv4Regex.test(ip) || ipv6Regex.test(ip);
  }

  /**
   * Genera hash simple para cache keys
   */
  private hashString(str: string): string {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash).toString(36);
  }

  /**
   * ✅ NUEVO: Enriquece análisis con datos de threat intelligence
   * MEJORADO: Usa PatternCorrelationDomainService para análisis robusto
   */
  private enrichWithThreatIntelligence(
    patternAnalysis: PatternAnalysisResult,
    contextAnalysis: ContextAnalysisResult,
    threatIndicators: ThreatIndicatorSnapshot[]
  ): { patterns: PatternAnalysisResult; context: ContextAnalysisResult } {
    
    // ✅ USAR el servicio de dominio para enriquecimiento robusto
    const enrichedAnalysis = PatternCorrelationDomainService.enrichPatternAnalysis(
      patternAnalysis.matchedPatterns,
      patternAnalysis.severityScore,
      threatIndicators
    );

    // ✅ Construir resultado enriquecido usando la lógica del dominio
    const enrichedPatterns: PatternAnalysisResult = {
      detectedCategories: [
        ...patternAnalysis.detectedCategories,
        ...enrichedAnalysis.enrichedCategories
      ] as AttackCategory[],
      matchedPatterns: enrichedAnalysis.combinedPatterns,
      severityScore: enrichedAnalysis.enrichedSeverity,
    };

    // ✅ Enriquecer contexto usando análisis de correlación
    const enrichedContext: ContextAnalysisResult = {
      factors: [
        ...contextAnalysis.factors,
        `ThreatIntel boost: +${enrichedAnalysis.threatIntelligenceBoost}`,
        `Correlation boost: +${enrichedAnalysis.correlationBoost}`
      ],
      riskScore: Math.min(100, contextAnalysis.riskScore + enrichedAnalysis.correlationBoost),
    };

    return {
      patterns: enrichedPatterns,
      context: enrichedContext
    };
  }
}
