import type { SecurityEventSnapshot, AttackPatternSnapshot } from '../entities';
import type { SecurityAnalysisResult, TimeRange, DetectionConfig, SecurityPatternAnalysis } from '../types';

// =============================================================================
// 📋 TIPOS AUXILIARES BÁSICOS
// =============================================================================



export interface SecurityPipelineResult {
  allowed: boolean;
  reasons: string[];
  actions: string[];
}

// Tipos mínimos para threat intelligence existente
export interface ThreatCorrelation {
  correlationId: string;
  relatedEvents: string[];
  confidence: number;
  correlationType: 'temporal' | 'spatial' | 'behavioral' | 'pattern_based';
}

export interface RiskAssessmentResult {
  overallRisk: number; // 0-100
  riskFactors: string[];
  recommendedActions: string[];
}

// Tipo básico para reportes (sin expandir)
export interface BasicSecurityReport {
  summary: {
    totalEvents: number;
    threatsBlocked: number;
    topThreats: string[];
  };
  timeRange: TimeRange;
  generatedAt: Date;
}

// =============================================================================
// 🔍 DETECCIÓN DE AMENAZAS EN TIEMPO REAL
// =============================================================================

export interface ISecurityDetectionService {
  detectThreats(requestData: unknown): Promise<SecurityAnalysisResult>;
  isBlocked(ipAddress: string): Promise<boolean>;
  updateConfiguration(config: Partial<DetectionConfig>): Promise<void>;
}

// =============================================================================
// 🧠 INTELIGENCIA DE AMENAZAS (con correlación avanzada)
// =============================================================================

export interface IThreatIntelligenceService {
  analyzeSecurityEvent(event: SecurityEventSnapshot): Promise<SecurityAnalysisResult>;
  identifyAttackPatterns(events: SecurityEventSnapshot[]): Promise<AttackPatternSnapshot[]>;
  correlateThreatIndicators(events: SecurityEventSnapshot[]): Promise<ThreatCorrelation>;
  assessRiskScore(patterns: AttackPatternSnapshot[]): Promise<RiskAssessmentResult>;
  
  /**
   * ✅ NUEVO: Analiza patrones de seguridad en un rango temporal específico
   * Usado por el caso de uso AnalyzeSecurityPatternsUseCase
   */
  analyzePatterns(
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
  ): Promise<SecurityPatternAnalysis>;
}

// =============================================================================
// 📊 REPORTES BÁSICOS (sin expandir demasiado)
// =============================================================================

export interface ISecurityReportingService {
  /**
   * Genera reporte básico sin métricas complejas
   */
  generateSecurityReport(timeRange: TimeRange): Promise<BasicSecurityReport>;
}

// =============================================================================
// 🎯 ORQUESTACIÓN Y RESPUESTA
// =============================================================================

export interface ISecurityOrchestrationService {
  orchestrateSecurityPipeline(requestData: unknown): Promise<SecurityPipelineResult>;
  applyMitigations(threatAnalysis: SecurityAnalysisResult): Promise<void>;
}