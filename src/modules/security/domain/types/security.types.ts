/**
 * 🛡️ SECURITY MODULE - SECURITY TYPES
 * Tipos e interfaces migrados del módulo legacy de seguridad
 */

import { ALL_EVENT_TYPES, SECURITY_EVENT_TYPES, AUTH_EVENT_TYPES, EVENT_CATEGORIES, EVENT_OUTCOMES, THREAT_LEVELS, SECURITY_LEVEL, ATTACK_CATEGORIES, PATTERN_TYPES, DEVICE_CATEGORIES, CONNECTION_TYPES } from '../constants';

// =====================
// TIPOS BÁSICOS
// =====================

export type AuthEventType = typeof AUTH_EVENT_TYPES[number];
export type SecurityEventType = typeof SECURITY_EVENT_TYPES[number];
export type EventType = typeof ALL_EVENT_TYPES[number];
export type EventCategory = typeof EVENT_CATEGORIES[number];
export type EventOutcome = typeof EVENT_OUTCOMES[keyof typeof EVENT_OUTCOMES];
export type AttackPatternStatus = 'active' | 'mitigated' | 'resolved' | 'false_positive';
export type ThreatLevel = typeof THREAT_LEVELS[number];
export type AttackCategory = typeof ATTACK_CATEGORIES[number];
export type PatternType = typeof PATTERN_TYPES[number];
export type DeviceCategory = typeof DEVICE_CATEGORIES[number];
export type ConnectionType = typeof CONNECTION_TYPES[number];
export type SecurityLevel = typeof SECURITY_LEVEL[keyof typeof SECURITY_LEVEL];

// =====================
// INTERFACES DE CONFIGURACIÓN
// =====================

export interface ThreatSignature {
  id: string;
  pattern: RegExp;
  severity: number;
  category: AttackCategory;
  description: string;
  lastUpdated: Date;
  isActive: boolean;
  // Protección ReDoS: timeout en ms
  timeout?: number;
}

export interface DetectionConfig {
  // Thresholds configurables (validación: low < medium < high < critical)
  thresholds: {
    low: number;      // 0-100
    medium: number;   // 0-100 
    high: number;     // 0-100
    critical: number; // 0-100
  };
  
  // Configuración de patrones con protección ReDoS
  patterns: {
    enabled: boolean;
    maxExecutionTime: number;      // Timeout en ms para evitar ReDoS
    cacheEnabled: boolean;
    cacheSize: number;            // Límite de memoria para cache
    enabledCategories?: AttackCategory[];     // Opcional para flexibilidad
    customSignatures?: ThreatSignature[];    // Opcional para extensibilidad
    useDefaultSignatures?: boolean;          // Opcional, default true
  };

  // Configuración de auto-bloqueo
  autoBlocking: {
    enabled: boolean;
    threshold: number;      // Score mínimo (0-100) para bloqueo automático
    duration: number;       // Duración del bloqueo en ms
  };

  // Configuración de rate limiting (opcional)
  rateLimiting?: {
    window: number;         // Ventana de tiempo en ms
    maxRequests: number;    // Máximo de requests por ventana
    enabled: boolean;
  };

  // Configuración de respuesta y logging
  response?: {
    notifyAdmins: boolean;
    logLevel: 'error' | 'warn' | 'info' | 'debug';
  };
}

// =====================
// INTERFACES DE VALIDACIÓN Y CONFIGURACIÓN SEGURA
// =====================

export interface ConfigValidationResult {
  isValid: boolean;
  errors: string[];
  warnings: string[];
}

export interface PatternExecutionResult {
  match: boolean;
  executionTime: number;
  timedOut: boolean;
  error?: string;
}

export interface SecurityConfigDefaults {
  readonly thresholds: {
    readonly low: 25;
    readonly medium: 50;
    readonly high: 75;
    readonly critical: 90;
  };
  readonly patterns: {
    readonly enabled: true;
    readonly maxExecutionTime: 100;  // 100ms max por patrón
    readonly cacheEnabled: true;
    readonly cacheSize: 1000;        // Máximo 1000 entradas en cache
    readonly useDefaultSignatures: true;
  };
  readonly autoBlocking: {
    readonly enabled: true;
    readonly threshold: 80;          // Bloquear con score >= 80
    readonly duration: 3600000;      // 1 hora en ms
  };
  readonly rateLimiting: {
    readonly window: 60000;          // 1 minuto
    readonly maxRequests: 100;
    readonly enabled: false;         // Disabled por defecto
  };
  readonly response: {
    readonly notifyAdmins: true;
    readonly logLevel: 'warn';
  };
}

// =====================
// INTERFACES DE ANÁLISIS
// =====================

export interface SecurityAnalysisResult {
  threatLevel: ThreatLevel;
  riskScore: number; // 0-100
  detectedCategories: AttackCategory[];
  matchedSignatures: ThreatSignature[];
  confidenceScore: number; // 0-100 - Consistente con DB confidence_score
  recommendations: string[];
  shouldBlock: boolean;
  metadata: Record<string, any>;
}

export interface NetworkAnalysisResult {
  ipAddress: string;
  isProxy: boolean;
  isVPN: boolean;
  isTor: boolean;
  isCloudProvider: boolean;
  isDatacenter: boolean;
  provider?: string;
  country?: string;
  city?: string;
  asn?: number;
  confidence: number; // 0-100
  riskFlags: string[];
}

export interface DeviceAnalysisResult {
  fingerprint: string;
  deviceCategory: 'mobile' | 'tablet' | 'desktop' | 'bot' | 'unknown';
  isBot: boolean;
  browserName?: string;
  browserVersion?: string;
  osName?: string;
  osVersion?: string;
  engineName?: string;
  confidence: number;
  anomalies: string[];
}

// =====================
// INTERFACES DE EVENTOS
// =====================

export interface SecurityEventContext {
  requestId: string;
  sessionId?: string;
  userId?: string;
  ipAddress: string;
  userAgent: string;
  endpoint: string;
  method: string;
  timestamp: Date;
  headers: Record<string, string>;
  payload?: any;
  geolocation?: {
    country?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
  };
}

export interface ThreatDetectionResult {
  detected: boolean;
  threatLevel: ThreatLevel;
  category: AttackCategory;
  confidence: number;
  signature: ThreatSignature;
  context: SecurityEventContext;
  mitigationAction?: string;
}

// =====================
// INTERFACES DE MÉTRICAS
// =====================

export interface SecurityMetrics {
  totalEvents: number;
  blockedEvents: number;
  threatsDetected: number;
  falsePositives: number;
  averageResponseTime: number;
  topAttackCategories: Array<{
    category: AttackCategory;
    count: number;
    percentage: number;
  }>;
  topSourceIPs: Array<{
    ip: string;
    count: number;
    lastSeen: Date;
  }>;
  detectionAccuracy: number; // 0-100
}

export interface AttackPatternMetrics {
  patternId: string;
  patternName: string;
  detectionCount: number;
  firstDetected: Date;
  lastDetected: Date;
  affectedIPs: number;
  targetEndpoints: string[];
  averageSeverity: number;
  mitigationSuccess: number; // 0-100
}

// =====================
// INTERFACES DE CONFIGURACIÓN AVANZADA
// =====================

export interface SecurityRuleConfig {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  conditions: Array<{
    field: string;
    operator: 'equals' | 'contains' | 'matches' | 'greater_than' | 'less_than';
    value: any;
  }>;
  actions: Array<{
    type: 'block' | 'log' | 'notify' | 'throttle' | 'challenge';
    parameters: Record<string, any>;
  }>;
  metadata: Record<string, any>;
}

export interface IPWhitelistEntry {
  ip: string;
  reason: string;
  addedBy: string;
  addedAt: Date;
  expiresAt?: Date;
  isActive: boolean;
}

export interface SecurityAlert {
  id: string;
  severity: ThreatLevel;
  title: string;
  description: string;
  category: AttackCategory;
  affectedIPs: string[];
  affectedEndpoints: string[];
  detectedAt: Date;
  resolvedAt?: Date;
  status: 'active' | 'investigating' | 'resolved' | 'false_positive';
  assignedTo?: string;
  metadata: Record<string, any>;
}

// =====================
// DEFINICIONES ÚNICAS MIGRADAS
// =====================

// Migrado desde security-analysis.types.ts
export interface SecurityScore {
  total: number;
  breakdown: {
    requestAnalysis: number;
    deviceTrust: number;
    networkReputation: number;
    behaviorPattern: number;
  };
}

export interface AttackIntelligence {
  patternId: string;
  attackFamily: string;
  severity: ThreatLevel;
  description: string;
  indicators: string[];
  mitigation: string[];
}

export interface SecurityPatternAnalysis {
  timeRange: {
    startDate: Date;
    endDate: Date;
  };
  totalEvents: number;
  detectedPatterns: Array<{
    id: string;
    type: string;
    frequency: number;
    confidence: number;
    attributes: {
      sourceIP?: string;
      attackTypes?: string[];
      endpoints?: string[];
      userAgents?: string[];
    };
  }>;
  threatPatterns: Array<{
    type: string;
    frequency: number;
    severity: ThreatLevel;
    confidence: number;
    description: string;
  }>;
  confidenceScore: number;
}

export interface SecurityFingerprintData {
  id: string;
  type: 'device' | 'network' | 'behavior' | 'attack';
  hash: string;
  attributes: Record<string, any>;
  confidence: number;
  firstSeen: Date;
  lastSeen: Date;
  occurrences: number;
  indicators: string[];
  mitigationSuggestions: string[];
}

export interface TimeRange {
  start: Date;
  end: Date;
}