/**
 * 🛡️ SECURITY MODULE - SECURITY METRIC ENTITY (DOMAIN LAYER)
 * Entidad de dominio para métricas de seguridad pre-calculadas
 * 
 * RESPONSABILIDADES DEL DOMINIO:
 * ✅ Representar métricas de seguridad con sus reglas de negocio
 * ✅ Validar tipos de métricas y períodos según políticas del dominio
 * ✅ Implementar lógica de agregación temporal de métricas
 * ✅ Gestionar ciclo de vida de métricas (frescura, expiración)
 * ✅ Aplicar reglas de consistencia de datos métricos
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { SECURITY_METRIC_CONSTANTS } from '../constants/security-metric.constants';
import type { SecurityMetricType, SecurityMetricPeriod, SecurityMetricPriority } from '../types/security-metrics.types';
import { MetricValueObject } from '../value-objects/metric-value.value-object';
import { PeriodRangeValue } from '../value-objects/period-range.value-object';

export interface SecurityMetricSnapshot {
  readonly id: string;
  readonly metricType: SecurityMetricType;
  readonly period: SecurityMetricPeriod;
  readonly periodStart: Date;
  readonly periodEnd: Date;
  readonly value: Record<string, any>; // JSON con los datos métricos
  readonly calculatedAt: Date;
}

export interface CreateSecurityMetricData {
  readonly metricType: SecurityMetricType;
  readonly period: SecurityMetricPeriod;
  readonly periodStart: Date;
  readonly periodEnd: Date;
  readonly value: Record<string, any>;
}

export interface UpdateSecurityMetricData {
  readonly value?: Record<string, any>;
}

/**
 * Entidad de dominio SecurityMetric
 * Representa una métrica de seguridad pre-calculada con sus reglas de negocio
 */
export class SecurityMetricEntity {
  
  constructor(
    private readonly _id: IdValue,
    private readonly _metricType: SecurityMetricType,
    private readonly _periodRange: PeriodRangeValue,
    private _metricValue: MetricValueObject,
    private readonly _calculatedAt: Date
  ) {
    this.validateInvariants();
  }

  /**
   * Factory method para crear una nueva SecurityMetric
   */
  static create(data: CreateSecurityMetricData): SecurityMetricEntity {
    const now = new Date();
    const id = IdValue.generate();

    // Crear Value Objects con validación integrada
    const periodRange = PeriodRangeValue.create(data.periodStart, data.periodEnd, data.period);
    const metricValue = MetricValueObject.create(data.metricType, data.value);

    // Validaciones de dominio adicionales
    SecurityMetricEntity.validateBusinessRules(data.metricType, periodRange, metricValue);

    return new SecurityMetricEntity(
      id,
      data.metricType,
      periodRange,
      metricValue,
      now
    );
  }

  /**
   * Factory method para crear desde snapshot
   */
  static fromSnapshot(snapshot: SecurityMetricSnapshot): SecurityMetricEntity {
    const id = new IdValue(snapshot.id);
    const periodRange = PeriodRangeValue.create(
      snapshot.periodStart, 
      snapshot.periodEnd, 
      snapshot.period
    );
    const metricValue = MetricValueObject.create(snapshot.metricType, snapshot.value);

    return new SecurityMetricEntity(
      id,
      snapshot.metricType,
      periodRange,
      metricValue,
      snapshot.calculatedAt
    );
  }

  /**
   * Factory method para crear métrica del período actual
   */
  static createForCurrentPeriod(metricType: SecurityMetricType, period: SecurityMetricPeriod, value: Record<string, any>): SecurityMetricEntity {
    const periodRange = PeriodRangeValue.createCurrentPeriod(period);
    const metricValue = MetricValueObject.create(metricType, value);
    
    return new SecurityMetricEntity(
      IdValue.generate(),
      metricType,
      periodRange,
      metricValue,
      new Date()
    );
  }

  // =====================
  // GETTERS (READ-ONLY ACCESS)
  // =====================

  get id(): string { 
    return this._id.value; 
  }
  
  get metricType(): SecurityMetricType { 
    return this._metricType; 
  }
  
  get period(): SecurityMetricPeriod { 
    return this._periodRange.getPeriod(); 
  }
  
  get periodStart(): Date { 
    return this._periodRange.getStartDate(); 
  }
  
  get periodEnd(): Date { 
    return this._periodRange.getEndDate(); 
  }
  
  get value(): Record<string, any> { 
    return this._metricValue.toPlainObject(); 
  }
  
  get calculatedAt(): Date { 
    return new Date(this._calculatedAt); 
  }

  get periodRange(): PeriodRangeValue {
    return this._periodRange;
  }

  get metricValue(): MetricValueObject {
    return this._metricValue;
  }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Actualiza el valor de la métrica
   */
  updateValue(newValue: Record<string, any>): void {
    const updatedMetricValue = MetricValueObject.create(this._metricType, newValue);
    this._metricValue = updatedMetricValue;
    this.validateInvariants();
  }

  /**
   * Fusiona nuevos datos con el valor existente
   */
  mergeValue(additionalData: Record<string, any>): void {
    const mergedMetricValue = this._metricValue.merge(additionalData);
    this._metricValue = mergedMetricValue;
    this.validateInvariants();
  }

  /**
   * Obtiene un valor específico de la métrica
   */
  getValue<T = any>(key: string): T | undefined {
    return this._metricValue.getValue<T>(key);
  }

  /**
   * Verifica si la métrica contiene una clave específica
   */
  hasValue(key: string): boolean {
    return this._metricValue.hasValue(key);
  }

  /**
   * Obtiene todas las claves de la métrica
   */
  getValueKeys(): string[] {
    return this._metricValue.getKeys();
  }

  // =====================
  // REGLAS DE NEGOCIO
  // =====================

  /**
   * Verifica si la métrica está actualizada (calculada recientemente)
   */
  isFresh(): boolean {
    return this._periodRange.isFresh() && this.isCalculatedRecently();
  }

  /**
   * Verifica si la métrica ha expirado
   */
  isExpired(): boolean {
    return !this.isFresh();
  }

  /**
   * Verifica si el período de la métrica incluye una fecha específica
   */
  includesDate(date: Date): boolean {
    return this._periodRange.contains(date);
  }

  /**
   * Verifica si la métrica se superpone con otro período
   */
  overlapsWith(start: Date, end: Date): boolean {
    const otherRange = PeriodRangeValue.create(start, end, this._periodRange.getPeriod());
    return this._periodRange.overlaps(otherRange);
  }

  /**
   * Calcula la duración del período en milisegundos
   */
  getPeriodDurationMs(): number {
    return this._periodRange.getDurationMs();
  }

  /**
   * Calcula la duración del período en días
   */
  getPeriodDurationDays(): number {
    return this._periodRange.getDurationDays();
  }

  /**
   * Verifica si la métrica corresponde al período actual
   */
  isCurrentPeriod(): boolean {
    const now = new Date();
    return this.includesDate(now);
  }

  /**
   * Calcula la edad de la métrica en horas
   */
  getAgeInHours(): number {
    const now = new Date();
    const ageMs = now.getTime() - this._calculatedAt.getTime();
    return Math.floor(ageMs / (1000 * 60 * 60));
  }

  /**
   * Verifica si la métrica fue calculada recientemente
   */
  private isCalculatedRecently(): boolean {
    const now = new Date();
    const ageMs = now.getTime() - this._calculatedAt.getTime();
    const maxAgeMs = this.getMaxCalculationAge();
    
    return ageMs <= maxAgeMs;
  }

  /**
   * Obtiene el tiempo máximo de edad de cálculo según el tipo de período
   */
  private getMaxCalculationAge(): number {
    switch (this._periodRange.getPeriod()) {
      case 'hourly':
        return SECURITY_METRIC_CONSTANTS.FRESHNESS_TIME.HOURLY_MS;
      case 'daily':
        return SECURITY_METRIC_CONSTANTS.FRESHNESS_TIME.DAILY_MS;
      case 'weekly':
        return SECURITY_METRIC_CONSTANTS.FRESHNESS_TIME.WEEKLY_MS;
      default:
        return SECURITY_METRIC_CONSTANTS.FRESHNESS_TIME.DEFAULT_MS;
    }
  }

  /**
   * Verifica si la métrica necesita recálculo
   */
  needsRecalculation(): boolean {
    if (this.isExpired()) return true;
    
    if (this.isCurrentPeriod()) {
      const ageHours = this.getAgeInHours();
      return ageHours > SECURITY_METRIC_CONSTANTS.RECALCULATION.CURRENT_PERIOD_AGE_THRESHOLD_HOURS;
    }
    
    return false;
  }

  /**
   * Obtiene la prioridad de recálculo
   */
  getRecalculationPriority(): SecurityMetricPriority {
    if (this.isCurrentPeriod() && this.isExpired()) {
      return 'high';
    }
    
    if (this.isExpired()) {
      const ageHours = this.getAgeInHours();
      if (ageHours > SECURITY_METRIC_CONSTANTS.RECALCULATION.HIGH_PRIORITY_THRESHOLD_HOURS) {
        return 'high';
      }
      return 'medium';
    }
    
    return 'low';
  }

  /**
   * Obtiene el siguiente período para esta métrica
   */
  getNextPeriod(): PeriodRangeValue {
    return this._periodRange.getNext();
  }

  /**
   * Obtiene el período anterior para esta métrica
   */
  getPreviousPeriod(): PeriodRangeValue {
    return this._periodRange.getPrevious();
  }

  // =====================
  // MÉTODOS ESPECÍFICOS POR TIPO DE MÉTRICA (delegados a MetricValueObject)
  // =====================

  /**
   * Para métricas de eventos diarios - obtiene el conteo total
   */
  getDailyEventCount(): number {
    return this._metricValue.getDailyEventCount();
  }

  /**
   * Para métricas de nivel de amenaza - obtiene distribución
   */
  getThreatLevelDistribution(): Record<string, number> {
    return this._metricValue.getThreatLevelDistribution();
  }

  /**
   * Para métricas de endpoints atacados - obtiene top N
   */
  getTopAttackedEndpoints(limit?: number): Array<{ endpoint: string; count: number }> {
    return this._metricValue.getTopAttackedEndpoints(limit);
  }

  /**
   * Para métricas de IPs bloqueadas - obtiene el conteo
   */
  getBlockedIPsCount(): number {
    return this._metricValue.getBlockedIPsCount();
  }

  // =====================
  // VALIDACIONES DE DOMINIO
  // =====================

  private validateInvariants(): void {
    // Los Value Objects ya validan sus propias reglas
    // Aquí validamos las reglas de negocio específicas de la entidad
    
    if (!this._id || !this._metricType || !this._periodRange || !this._metricValue || !this._calculatedAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'securityMetricEntity',
        reason: 'All entity fields must be properly initialized'
      });
    }

    // Validar que el tipo de métrica coincida entre entidad y value object
    if (this._metricType !== this._metricValue.getMetricType()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricTypeConsistency',
        reason: 'Entity metric type must match value object metric type',
        value: { entityType: this._metricType, valueObjectType: this._metricValue.getMetricType() }
      });
    }

    // Validar fecha de cálculo
    if (this._calculatedAt > new Date()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'calculatedAt',
        reason: 'Calculation date cannot be in the future',
        value: this._calculatedAt
      });
    }
  }

  private static validateBusinessRules(
    metricType: SecurityMetricType, 
    periodRange: PeriodRangeValue, 
    metricValue: MetricValueObject
  ): void {
    // Validar que el período no sea demasiado lejano en el pasado
    const now = new Date();
    const maxPastDays = SECURITY_METRIC_CONSTANTS.PERIOD_LIMITS.MAX_PERIOD_DAYS;
    const maxPastMs = maxPastDays * 24 * 60 * 60 * 1000;
    
    if (now.getTime() - periodRange.getStartDate().getTime() > maxPastMs) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'periodAge',
        reason: `Period start cannot be more than ${maxPastDays} days in the past`,
        value: periodRange.getStartDate()
      });
    }

    // Validar que el tipo de métrica sea válido
    const validTypes: SecurityMetricType[] = ['daily_events', 'threat_level_summary', 'top_attacked_endpoints', 'blocked_ips_count'];
    if (!validTypes.includes(metricType)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricType',
        reason: `Invalid metric type. Must be one of: ${validTypes.join(', ')}`,
        value: metricType
      });
    }

    // Validar consistencia entre tipo de métrica y value object
    if (metricType !== metricValue.getMetricType()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricTypeConsistency',
        reason: 'Metric type must match between entity and value object',
        value: { expected: metricType, actual: metricValue.getMetricType() }
      });
    }
  }

  // =====================
  // SERIALIZACIÓN
  // =====================

  toSnapshot(): SecurityMetricSnapshot {
    return {
      id: this._id.value,
      metricType: this._metricType,
      period: this._periodRange.getPeriod(),
      periodStart: this._periodRange.getStartDate(),
      periodEnd: this._periodRange.getEndDate(),
      value: this._metricValue.toPlainObject(),
      calculatedAt: new Date(this._calculatedAt),
    };
  }

  equals(other: SecurityMetricEntity): boolean {
    return this._id.equals(other._id);
  }

  toString(): string {
    return `SecurityMetric[${this._metricType}:${this._periodRange.getPeriod()}:${this._periodRange.getStartDate().toISOString()}]`;
  }
}
