/**
 * 🛡️ SECURITY MODULE - SECURITY EVENTS
 * Eventos de dominio para el módulo de seguridad
 */

import type { AttackCategory, ThreatLevel } from '../types';
import type { AttackPatternSnapshot } from '../entities';
import { DomainEvent } from '@/shared/domain/domain-event-dispatcher';

// =====================
// ✅ NUEVOS EVENTOS PARA ANÁLISIS DE PATRONES
// =====================

/**
 * 🚨 EVENTO: Análisis de patrones críticos detectados
 */
export class CriticalSecurityPatternsDetectedEvent extends DomainEvent {
  readonly eventName = 'CriticalSecurityPatternsDetected';

  constructor(
    aggregateId: string,
    public readonly analysisId: string,
    public readonly criticalAnomalies: Array<{
      id: string;
      type: AttackCategory;
      severity: ThreatLevel;
      confidence: number;
      affectedEntities: string[];
      riskScore: number;
    }>,
    public readonly criticalPatterns: AttackPatternSnapshot[],
    public readonly overallRiskScore: number,
    public readonly recommendedActions: string[]
  ) {
    super(aggregateId);
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      analysisId: this.analysisId,
      criticalAnomalies: this.criticalAnomalies,
      criticalPatterns: this.criticalPatterns.map(p => ({
        id: p.id,
        patternName: p.patternName,
        patternType: p.patternType,
        severity: p.severity,
        sourceIpCount: p.sourceIpCount,
        requestCount: p.requestCount,
      })),
      overallRiskScore: this.overallRiskScore,
      recommendedActions: this.recommendedActions,
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

/**
 * 🎯 EVENTO: Threat Intelligence correlacionado
 */
export class ThreatIntelligenceCorrelationEvent extends DomainEvent {
  readonly eventName = 'ThreatIntelligenceCorrelation';

  constructor(
    aggregateId: string,
    public readonly correlationId: string,
    public readonly correlatedIndicators: number,
    public readonly newIndicatorsGenerated: number,
    public readonly affectedIPs: string[],
    public readonly confidenceLevel: 'low' | 'medium' | 'high'
  ) {
    super(aggregateId);
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      correlationId: this.correlationId,
      correlatedIndicators: this.correlatedIndicators,
      newIndicatorsGenerated: this.newIndicatorsGenerated,
      affectedIPs: this.affectedIPs,
      confidenceLevel: this.confidenceLevel,
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

/**
 * 📊 EVENTO: Fingerprints de seguridad generados
 */
export class SecurityFingerprintsGeneratedEvent extends DomainEvent {
  readonly eventName = 'SecurityFingerprintsGenerated';

  constructor(
    aggregateId: string,
    public readonly analysisId: string,
    public readonly fingerprintTypes: string[],
    public readonly fingerprintCount: number,
    public readonly highConfidenceCount: number,
    public readonly timeRange: { start: Date; end: Date }
  ) {
    super(aggregateId);
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      analysisId: this.analysisId,
      fingerprintTypes: this.fingerprintTypes,
      fingerprintCount: this.fingerprintCount,
      highConfidenceCount: this.highConfidenceCount,
      timeRange: {
        start: this.timeRange.start.toISOString(),
        end: this.timeRange.end.toISOString(),
      },
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

/**
 * ⚠️ EVENTO: Escalación de riesgo detectada
 */
export class RiskEscalationDetectedEvent extends DomainEvent {
  readonly eventName = 'RiskEscalationDetected';

  constructor(
    aggregateId: string,
    public readonly escalationId: string,
    public readonly previousRiskScore: number,
    public readonly currentRiskScore: number,
    public readonly escalationFactors: string[],
    public readonly affectedAssets: string[],
    public readonly requiresImmediateAction: boolean
  ) {
    super(aggregateId);
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      escalationId: this.escalationId,
      previousRiskScore: this.previousRiskScore,
      currentRiskScore: this.currentRiskScore,
      escalationFactors: this.escalationFactors,
      affectedAssets: this.affectedAssets,
      requiresImmediateAction: this.requiresImmediateAction,
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

// =====================
// ✅ EVENTOS EXISTENTES MEJORADOS
// =====================

export interface SecurityIncidentCreatedEvent {
  readonly eventId: string;
  readonly eventType: 'SecurityIncidentCreated';
  readonly timestamp: Date;
  readonly payload: {
    incidentId: string;
    title: string;
    description: string;
    severity: ThreatLevel;
    category: AttackCategory;
    affectedAssets: string[];
    sourceIPs: string[];
    targetEndpoints: string[];
    detectionMethod: 'automated' | 'manual' | 'external_report';
    evidence: {
      logEntries: string[];
      networkTraffic?: string;
      forensicData?: string;
    };
    assignedTo?: string;
    escalationLevel: 'low' | 'medium' | 'high' | 'critical';
    estimatedImpact: {
      confidentiality: 'none' | 'low' | 'medium' | 'high';
      integrity: 'none' | 'low' | 'medium' | 'high';
      availability: 'none' | 'low' | 'medium' | 'high';
    };
    containmentStatus: 'none' | 'partial' | 'full';
    reportedBy: string;
    organizationalUnit?: string;
    complianceFlags: string[];
    metadata: Record<string, any>;
  };
  readonly correlationId?: string;
  readonly causationId?: string;
}

export class SecurityIncidentCreated {
  constructor(
    public readonly incidentId: string,
    public readonly title: string,
    public readonly description: string,
    public readonly severity: ThreatLevel,
    public readonly category: AttackCategory,
    public readonly affectedAssets: string[],
    public readonly sourceIPs: string[],
    public readonly targetEndpoints: string[],
    public readonly detectionMethod: 'automated' | 'manual' | 'external_report',
    public readonly reportedBy: string,
    public readonly metadata: Record<string, any> = {}
  ) {}

  toEvent(): SecurityIncidentCreatedEvent {
    return {
      eventId: crypto.randomUUID(),
      eventType: 'SecurityIncidentCreated',
      timestamp: new Date(),
      payload: {
        incidentId: this.incidentId,
        title: this.title,
        description: this.description,
        severity: this.severity,
        category: this.category,
        affectedAssets: this.affectedAssets,
        sourceIPs: this.sourceIPs,
        targetEndpoints: this.targetEndpoints,
        detectionMethod: this.detectionMethod,
        evidence: {
          logEntries: [],
        },
        escalationLevel: this.severity === 'critical' ? 'critical' : 
                        this.severity === 'high' ? 'high' : 
                        this.severity === 'medium' ? 'medium' : 'low',
        estimatedImpact: {
          confidentiality: 'medium',
          integrity: 'medium',
          availability: 'low',
        },
        containmentStatus: 'none',
        reportedBy: this.reportedBy,
        complianceFlags: [],
        metadata: this.metadata,
      },
    };
  }
}

/**
 * 🛡️ SECURITY MODULE - IP BLOCKED EVENT
 * Evento de dominio cuando se bloquea una IP
 */

export class IPBlockedEvent {
  readonly eventName = 'IPBlocked';
  readonly occurredOn: Date;

  constructor(
    public readonly ipAddress: string,
    public readonly reason: string,
    public readonly threatLevel: ThreatLevel,
    public readonly isPermanent: boolean,
    public readonly expiresAt?: Date
  ) {
    this.occurredOn = new Date();
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      ipAddress: this.ipAddress,
      reason: this.reason,
      threatLevel: this.threatLevel,
      isPermanent: this.isPermanent,
      expiresAt: this.expiresAt?.toISOString(),
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

/**
 * 🛡️ SECURITY MODULE - ATTACK PATTERN IDENTIFIED EVENT
 * Evento de dominio cuando se identifica un patrón de ataque
 */

export class AttackPatternIdentifiedEvent {
  readonly eventName = 'AttackPatternIdentified';
  readonly occurredOn: Date;

  constructor(
    public readonly patternId: string,
    public readonly patternName: string,
    public readonly patternType: string,
    public readonly severity: ThreatLevel,
    public readonly sourceIpCount: number,
    public readonly requestCount: number,
    public readonly targetEndpoints: string[]
  ) {
    this.occurredOn = new Date();
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      patternId: this.patternId,
      patternName: this.patternName,
      patternType: this.patternType,
      severity: this.severity,
      sourceIpCount: this.sourceIpCount,
      requestCount: this.requestCount,
      targetEndpoints: this.targetEndpoints,
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

/**
 * 🛡️ SECURITY MODULE - THREAT DETECTED EVENT
 * Evento de dominio cuando se detecta una amenaza
 */

export class ThreatDetectedEvent {
  readonly eventName = 'ThreatDetected';
  readonly occurredOn: Date;

  constructor(
    public readonly threatId: string,
    public readonly ipAddress: string,
    public readonly threatLevel: ThreatLevel,
    public readonly eventType: string,
    public readonly confidenceScore: number,
    public readonly reasons: string[]
  ) {
    this.occurredOn = new Date();
  }

  toPrimitive() {
    return {
      eventName: this.eventName,
      threatId: this.threatId,
      ipAddress: this.ipAddress,
      threatLevel: this.threatLevel,
      eventType: this.eventType,
      confidenceScore: this.confidenceScore,
      reasons: this.reasons,
      occurredOn: this.occurredOn.toISOString(),
    };
  }
}

