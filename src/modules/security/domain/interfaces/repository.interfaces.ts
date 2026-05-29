/**
 * 🛡️ SECURITY MODULE - REPOSITORY INTERFACES
 * Contratos del dominio para repositorios de seguridad
 */

import type { 
  EventType,
  ThreatLevel,
  TimeRange
} from '../types';

import type { ExternalThreatFeedSnapshot, SecurityMetricSnapshot, ThreatCorrelationSnapshot, AttackPatternSnapshot, SecurityEventSnapshot, BlockedIPSnapshot, ThreatIndicatorSnapshot } from '../entities';

// =============================================================================
// 🗂️ INTERFACES DE REPOSITORIOS PRINCIPALES
// =============================================================================

export interface ISecurityEventRepository {
  save(event: SecurityEventSnapshot): Promise<SecurityEventSnapshot>;
  findById(id: string): Promise<SecurityEventSnapshot | null>;
  findByIpAddress(ipAddress: string, limit?: number): Promise<SecurityEventSnapshot[]>;
  findByEventType(eventType: EventType, limit?: number): Promise<SecurityEventSnapshot[]>;
  findByTimeRange(startDate: Date, endDate: Date): Promise<SecurityEventSnapshot[]>;
  findSuspiciousActivities(threshold: number): Promise<SecurityEventSnapshot[]>;
  
  // Métodos adicionales para análisis avanzado
  findByOutcome(outcome: string, limit?: number): Promise<SecurityEventSnapshot[]>;
  findByThreatLevel(threatLevel: ThreatLevel, limit?: number): Promise<SecurityEventSnapshot[]>;
  findCorrelatedEvents(eventId: string): Promise<SecurityEventSnapshot[]>;
  countEventsByTimeRange(startDate: Date, endDate: Date): Promise<number>;
  getTopAttackedEndpoints(timeRange: TimeRange, limit?: number): Promise<Array<{ endpoint: string; count: number }>>;
}

export interface IBlockedIPRepository {
  save(blockedIp: BlockedIPSnapshot): Promise<BlockedIPSnapshot>;
  findByIpAddress(ipAddress: string): Promise<BlockedIPSnapshot | null>;
  findActiveBlocks(): Promise<BlockedIPSnapshot[]>;
  findExpiredBlocks(): Promise<BlockedIPSnapshot[]>;
  updateBlockCount(ipAddress: string): Promise<void>;
  removeExpiredBlocks(): Promise<number>;
  whitelist(ipAddress: string): Promise<void>;
  
  // Métodos adicionales para gestión avanzada
  findByThreatLevel(threatLevel: ThreatLevel): Promise<BlockedIPSnapshot[]>;
  findRecentBlocks(hours: number): Promise<BlockedIPSnapshot[]>;
  getBlockStatistics(): Promise<{ total: number; permanent: number; temporary: number }>;
}

export interface IAttackPatternRepository {
  save(pattern: AttackPatternSnapshot): Promise<AttackPatternSnapshot>;
  findById(id: string): Promise<AttackPatternSnapshot | null>;
  findActivePatterns(): Promise<AttackPatternSnapshot[]>;
  findByTimeRange(startDate: Date, endDate: Date): Promise<AttackPatternSnapshot[]>;
  updateStatus(patternId: string, status: AttackPatternSnapshot['status']): Promise<void>;
  
  // Métodos adicionales para análisis de patrones
  findBySeverity(severity: ThreatLevel): Promise<AttackPatternSnapshot[]>;
  findByPatternType(patternType: string): Promise<AttackPatternSnapshot[]>;
  findEscalatingPatterns(): Promise<AttackPatternSnapshot[]>;
}

export interface IThreatIntelligenceRepository {
  // Métodos básicos existentes
  checkReputationScore(ipAddress: string): Promise<number>;
  isKnownMaliciousIP(ipAddress: string): Promise<boolean>;
  reportMaliciousActivity(ipAddress: string, evidence: any): Promise<void>;
  
  // Métodos avanzados para indicadores de amenaza
  saveThreatIndicator(indicator: ThreatIndicatorSnapshot): Promise<ThreatIndicatorSnapshot>;
  findThreatIndicators(type: string, isActive?: boolean): Promise<ThreatIndicatorSnapshot[]>;
  updateThreatIndicator(id: string, updates: Partial<ThreatIndicatorSnapshot>): Promise<void>;
  findExpiredIndicators(): Promise<ThreatIndicatorSnapshot[]>;

  // Métodos para reputación y análisis
  checkDomainReputation(domain: string): Promise<number>;
  checkHashReputation(hash: string): Promise<number>;
  bulkCheckReputation(values: string[], type: string): Promise<Array<{ value: string; score: number }>>;
  // Métodos para análisis de indicadores
  findRelatedIndicators(value: string, type: string): Promise<ThreatIndicatorSnapshot[]>;
  getIndicatorHistory(value: string, type: string): Promise<ThreatIndicatorSnapshot[]>;
}

// =============================================================================
// 🔗 INTERFACES DE REPOSITORIOS AUXILIARES
// =============================================================================

export interface IThreatCorrelationRepository {
  save(correlation: ThreatCorrelationSnapshot): Promise<ThreatCorrelationSnapshot>;
  findById(id: string): Promise<ThreatCorrelationSnapshot | null>;
  findByEventId(eventId: string): Promise<ThreatCorrelationSnapshot[]>;
  findByAttackPattern(attackPatternId: string): Promise<ThreatCorrelationSnapshot[]>;
  findByCorrelationType(type: string): Promise<ThreatCorrelationSnapshot[]>;
  validateCorrelation(correlationId: string, validatedBy: string): Promise<void>;
  findUnvalidatedCorrelations(): Promise<ThreatCorrelationSnapshot[]>;
  findStrongCorrelations(minConfidence: number): Promise<ThreatCorrelationSnapshot[]>;
}

export interface ISecurityMetricsRepository {
  save(metric: SecurityMetricSnapshot): Promise<SecurityMetricSnapshot>;
  findByMetricType(type: string, period?: string): Promise<SecurityMetricSnapshot[]>;
  findByTimeRange(startDate: Date, endDate: Date): Promise<SecurityMetricSnapshot[]>;
  findLatestMetrics(type: string, limit?: number): Promise<SecurityMetricSnapshot[]>;
  deleteOldMetrics(olderThan: Date): Promise<number>;
  aggregateMetrics(type: string, period: string, timeRange: TimeRange): Promise<any>;
}

export interface IExternalThreatFeedRepository {
  save(feed: ExternalThreatFeedSnapshot): Promise<ExternalThreatFeedSnapshot>;
  findById(id: string): Promise<ExternalThreatFeedSnapshot | null>;
  findByStatus(status: string): Promise<ExternalThreatFeedSnapshot[]>;
  findByFeedType(feedType: string): Promise<ExternalThreatFeedSnapshot[]>;
  updateLastUpdate(feedId: string, timestamp: Date, success: boolean): Promise<void>;
  findDueForUpdate(): Promise<ExternalThreatFeedSnapshot[]>;
  incrementRecordCount(feedId: string, count: number): Promise<void>;
  setError(feedId: string, errorMessage: string): Promise<void>;
}
