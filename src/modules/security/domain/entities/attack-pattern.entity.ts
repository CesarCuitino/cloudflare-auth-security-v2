/**
 * 🛡️ SECURITY MODULE - ATTACK PATTERN ENTITY
 * Entidad de dominio para patrones de ataque detectados
 */

import type { AttackPatternStatus, ThreatLevel, PatternType } from '../types';
import { ThreatScore } from '../value-objects/threat-score.vo';
import { SecurityFingerprint } from '../value-objects/security-fingerprint.vo';
import { IdValue } from '@/shared/domain/shared.value-objects';

// Interfaz para la creación de patrones de ataque
export interface AttackPatternProps {
  id?: string;
  patternName: string;
  patternType: PatternType;
  sourceIpCount: number;
  sourceIpsHash: SecurityFingerprint;
  targetEndpoints: string[];
  attackDuration: number; // milliseconds
  requestCount: number;
  successRate: ThreatScore; // 0-100
  averageRequestSize?: number;
  peakRequestsPerMinute?: number;
  uniqueUserAgents?: number;
  geoDistribution?: Record<string, number>; // country -> count
  mitigationApplied?: string;
  status?: AttackPatternStatus;
  severity: ThreatLevel;
  firstDetectedAt?: Date;
  lastDetectedAt?: Date;
  createdAt?: Date;
  updatedAt?: Date;
}

// Interfaz para snapshot de patrón de ataque
export interface AttackPatternSnapshot {
  id: string;
  patternName: string;
  patternType: PatternType;
  sourceIpCount: number;
  sourceIpsHash: string;
  targetEndpoints: string[];
  attackDuration: number;
  requestCount: number;
  successRate: number;
  averageRequestSize?: number;
  peakRequestsPerMinute?: number;
  uniqueUserAgents?: number;
  geoDistribution?: Record<string, number>;
  mitigationApplied?: string;
  status: AttackPatternStatus;
  severity: ThreatLevel;
  firstDetectedAt: Date;
  lastDetectedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

/**
 * AttackPattern - Entidad principal de patrón de ataque
 */
export class AttackPatternEntity {
  readonly id: IdValue;
  readonly patternName: string;
  readonly patternType: PatternType;
  readonly sourceIpCount: number;
  readonly sourceIpsHash: SecurityFingerprint;
  readonly targetEndpoints: string[];
  readonly attackDuration: number; // milliseconds
  readonly requestCount: number;
  readonly successRate: ThreatScore; // 0-100
  readonly averageRequestSize?: number;
  readonly peakRequestsPerMinute?: number;
  readonly uniqueUserAgents?: number;
  readonly geoDistribution?: Record<string, number>; // country -> count
  readonly mitigationApplied?: string;
  readonly status: AttackPatternStatus;
  readonly severity: ThreatLevel;
  readonly firstDetectedAt: Date;
  readonly lastDetectedAt: Date;
  readonly createdAt: Date;
  readonly updatedAt: Date;

  private constructor(props: AttackPatternProps) {
    // Validaciones de dominio
    if (!props.patternName) {
      throw new Error('Pattern name is required');
    }
    
    if (props.sourceIpCount < 1) {
      throw new Error('Source IP count must be at least 1');
    }
    
    if (props.requestCount < 1) {
      throw new Error('Request count must be at least 1');
    }
    
    // ThreatScore ya valida internamente el rango 0-100
    
    if (props.attackDuration < 0) {
      throw new Error('Attack duration cannot be negative');
    }
    
    if (props.targetEndpoints.length === 0) {
      throw new Error('At least one target endpoint is required');
    }

    // Generar ID si no se proporciona
    this.id = props.id ? new IdValue(props.id) : new IdValue();
    this.patternName = props.patternName;
    this.patternType = props.patternType;
    this.sourceIpCount = props.sourceIpCount;
    this.sourceIpsHash = props.sourceIpsHash;
    this.targetEndpoints = props.targetEndpoints;
    this.attackDuration = props.attackDuration;
    this.requestCount = props.requestCount;
    this.successRate = props.successRate;
    this.averageRequestSize = props.averageRequestSize;
    this.peakRequestsPerMinute = props.peakRequestsPerMinute;
    this.uniqueUserAgents = props.uniqueUserAgents;
    this.geoDistribution = props.geoDistribution;
    this.mitigationApplied = props.mitigationApplied;
    this.status = props.status || 'active';
    this.severity = props.severity;
    this.firstDetectedAt = props.firstDetectedAt || new Date();
    this.lastDetectedAt = props.lastDetectedAt || new Date();
    this.createdAt = props.createdAt || new Date();
    this.updatedAt = props.updatedAt || new Date();
  }

  /**
   * Verifica si el patrón está activo
   */
  isActive(): boolean {
    return this.status === 'active';
  }

  /**
   * Verifica si ha sido mitigado
   */
  isMitigated(): boolean {
    return this.status === 'mitigated' || this.status === 'resolved';
  }

  /**
   * Verifica si es un ataque distribuido
   */
  isDistributedAttack(): boolean {
    return this.sourceIpCount >= 5;
  }

  /**
   * Verifica si es un ataque de alta velocidad
   */
  isHighVelocityAttack(): boolean {
    return (this.peakRequestsPerMinute || 0) > 100;
  }

  /**
   * Calcula la duración del ataque en minutos
   */
  getAttackDurationMinutes(): number {
    return Math.round(this.attackDuration / (1000 * 60));
  }

  /**
   * Calcula la tasa de requests por minuto promedio
   */
  getAverageRequestsPerMinute(): number {
    const durationMinutes = this.getAttackDurationMinutes();
    return durationMinutes > 0 ? Math.round(this.requestCount / durationMinutes) : 0;
  }

  /**
   * Verifica si el patrón necesita atención inmediata
   */
  requiresImmediateAttention(): boolean {
    return this.isActive() && 
           (this.severity === 'critical' || 
            this.severity === 'high' ||
            this.isHighVelocityAttack());
  }

  /**
   * Marca el patrón como mitigado
   */
  markAsMitigated(mitigationAction: string): AttackPatternEntity {
    return new AttackPatternEntity({
      id: this.id.value,
      patternName: this.patternName,
      patternType: this.patternType,
      sourceIpCount: this.sourceIpCount,
      sourceIpsHash: this.sourceIpsHash,
      targetEndpoints: this.targetEndpoints,
      attackDuration: this.attackDuration,
      requestCount: this.requestCount,
      successRate: this.successRate,
      averageRequestSize: this.averageRequestSize,
      peakRequestsPerMinute: this.peakRequestsPerMinute,
      uniqueUserAgents: this.uniqueUserAgents,
      geoDistribution: this.geoDistribution,
      mitigationApplied: mitigationAction,
      status: 'mitigated' as AttackPatternStatus,
      severity: this.severity,
      firstDetectedAt: this.firstDetectedAt,
      lastDetectedAt: this.lastDetectedAt,
      createdAt: this.createdAt,
      updatedAt: new Date(),
    });
  }

  /**
   * Marca el patrón como resuelto
   */
  markAsResolved(): AttackPatternEntity {
    return new AttackPatternEntity({
      id: this.id.value,
      patternName: this.patternName,
      patternType: this.patternType,
      sourceIpCount: this.sourceIpCount,
      sourceIpsHash: this.sourceIpsHash,
      targetEndpoints: this.targetEndpoints,
      attackDuration: this.attackDuration,
      requestCount: this.requestCount,
      successRate: this.successRate,
      averageRequestSize: this.averageRequestSize,
      peakRequestsPerMinute: this.peakRequestsPerMinute,
      uniqueUserAgents: this.uniqueUserAgents,
      geoDistribution: this.geoDistribution,
      mitigationApplied: this.mitigationApplied,
      status: 'resolved' as AttackPatternStatus,
      severity: this.severity,
      firstDetectedAt: this.firstDetectedAt,
      lastDetectedAt: this.lastDetectedAt,
      createdAt: this.createdAt,
      updatedAt: new Date(),
    });
  }

  /**
   * Actualiza la última detección
   */
  updateLastDetection(newLastDetectedAt: Date): AttackPatternEntity {
    return new AttackPatternEntity({
      id: this.id.value,
      patternName: this.patternName,
      patternType: this.patternType,
      sourceIpCount: this.sourceIpCount,
      sourceIpsHash: this.sourceIpsHash,
      targetEndpoints: this.targetEndpoints,
      attackDuration: this.attackDuration,
      requestCount: this.requestCount,
      successRate: this.successRate,
      averageRequestSize: this.averageRequestSize,
      peakRequestsPerMinute: this.peakRequestsPerMinute,
      uniqueUserAgents: this.uniqueUserAgents,
      geoDistribution: this.geoDistribution,
      mitigationApplied: this.mitigationApplied,
      status: this.status,
      severity: this.severity,
      firstDetectedAt: this.firstDetectedAt,
      lastDetectedAt: newLastDetectedAt,
      createdAt: this.createdAt,
      updatedAt: new Date(),
    });
  }

  /**
   * Snapshot para persistencia
   */
  toSnapshot(): AttackPatternSnapshot {
    return {
      id: this.id.value,
      patternName: this.patternName,
      patternType: this.patternType,
      sourceIpCount: this.sourceIpCount,
      sourceIpsHash: this.sourceIpsHash.getValue(),
      targetEndpoints: this.targetEndpoints,
      attackDuration: this.attackDuration,
      requestCount: this.requestCount,
      successRate: this.successRate.getValue(),
      averageRequestSize: this.averageRequestSize,
      peakRequestsPerMinute: this.peakRequestsPerMinute,
      uniqueUserAgents: this.uniqueUserAgents,
      geoDistribution: this.geoDistribution,
      mitigationApplied: this.mitigationApplied,
      status: this.status,
      severity: this.severity,
      firstDetectedAt: this.firstDetectedAt,
      lastDetectedAt: this.lastDetectedAt,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }

  /**
   * Crea una instancia desde un snapshot
   */
  static fromSnapshot(snapshot: AttackPatternSnapshot): AttackPatternEntity {
    return new AttackPatternEntity({
      id: snapshot.id,
      patternName: snapshot.patternName,
      patternType: snapshot.patternType,
      sourceIpCount: snapshot.sourceIpCount,
      sourceIpsHash: new SecurityFingerprint(snapshot.sourceIpsHash),
      targetEndpoints: snapshot.targetEndpoints,
      attackDuration: snapshot.attackDuration,
      requestCount: snapshot.requestCount,
      successRate: new ThreatScore(snapshot.successRate),
      averageRequestSize: snapshot.averageRequestSize,
      peakRequestsPerMinute: snapshot.peakRequestsPerMinute,
      uniqueUserAgents: snapshot.uniqueUserAgents,
      geoDistribution: snapshot.geoDistribution,
      mitigationApplied: snapshot.mitigationApplied,
      status: snapshot.status,
      severity: snapshot.severity,
      firstDetectedAt: snapshot.firstDetectedAt,
      lastDetectedAt: snapshot.lastDetectedAt,
      createdAt: snapshot.createdAt,
      updatedAt: snapshot.updatedAt,
    });
  }

  // Método estático privado para creación (siguiendo el patrón de UserEntity)
  static _create(props: AttackPatternProps): AttackPatternEntity {
    return new AttackPatternEntity(props);
  }
}

/**
 * Clase dedicada para métodos de fábrica
 */
export class AttackPatternFactory {
  static create(props: AttackPatternProps): AttackPatternEntity {
    return AttackPatternEntity._create(props);
  }

  static createBruteForcePattern(
    sourceIpsHash: SecurityFingerprint,
    targetEndpoints: string[],
    sourceIpCount: number,
    requestCount: number,
    attackDuration: number,
    additionalProps: Partial<AttackPatternProps> = {}
  ): AttackPatternEntity {
    return AttackPatternEntity._create({
      patternName: 'Brute Force Attack',
      patternType: 'distributed_brute_force',
      sourceIpsHash,
      targetEndpoints,
      sourceIpCount,
      requestCount,
      attackDuration,
      successRate: new ThreatScore(0), // Asumimos 0% de éxito inicialmente
      severity: sourceIpCount > 10 ? 'critical' : 'high',
      ...additionalProps,
    });
  }

  static createDDoSPattern(
    sourceIpsHash: SecurityFingerprint,
    targetEndpoints: string[],
    sourceIpCount: number,
    requestCount: number,
    attackDuration: number,
    peakRequestsPerMinute: number,
    additionalProps: Partial<AttackPatternProps> = {}
  ): AttackPatternEntity {
    return AttackPatternEntity._create({
      patternName: 'DDoS Attack',
      patternType: 'coordinated_attack',
      sourceIpsHash,
      targetEndpoints,
      sourceIpCount,
      requestCount,
      attackDuration,
      peakRequestsPerMinute,
      successRate: new ThreatScore(95), // DDoS típicamente tiene alta "tasa de éxito"
      severity: 'critical',
      ...additionalProps,
    });
  }

  static createSQLInjectionPattern(
    sourceIpsHash: SecurityFingerprint,
    targetEndpoints: string[],
    sourceIpCount: number,
    requestCount: number,
    attackDuration: number,
    additionalProps: Partial<AttackPatternProps> = {}
  ): AttackPatternEntity {
    return AttackPatternEntity._create({
      patternName: 'SQL Injection Attack',
      patternType: 'injection_attempt_pattern',
      sourceIpsHash,
      targetEndpoints,
      sourceIpCount,
      requestCount,
      attackDuration,
      successRate: new ThreatScore(5), // Baja tasa de éxito típica
      severity: 'high',
      ...additionalProps,
    });
  }
}
