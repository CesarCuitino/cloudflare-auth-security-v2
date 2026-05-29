/**
 * 🛡️ SECURITY MODULE - METRIC VALUE VALUE OBJECT
 * Value Object para representar y validar valores de métricas de seguridad
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { 
  SECURITY_METRIC_CONSTANTS
} from '../constants/security-metric.constants';
import type { SecurityMetricType, ThreatLevel } from '../types/';


export class MetricValueObject extends ValueObject<Record<string, any>> {

  constructor(
    private readonly metricType: SecurityMetricType,
    value: Record<string, any>
  ) {
    const validatedValue = MetricValueObject.validateAndNormalize(metricType, value);
    super(Object.freeze({ ...validatedValue }));
  }

  static create(metricType: SecurityMetricType, value: Record<string, any>): MetricValueObject {
    return new MetricValueObject(metricType, value);
  }

  getMetricType(): SecurityMetricType {
    return this.metricType;
  }

  /**
   * Obtiene un valor específico con tipo seguro
   */
  getValue<T = any>(key: string): T | undefined {
    return this.value[key] as T;
  }

  /**
   * Verifica si contiene una clave específica
   */
  hasValue(key: string): boolean {
    return key in this.value;
  }

  /**
   * Obtiene todas las claves
   */
  getKeys(): string[] {
    return Object.keys(this.value);
  }

  /**
   * Fusiona con nuevos datos manteniendo inmutabilidad
   */
  merge(additionalData: Record<string, any>): MetricValueObject {
    const mergedValue = { ...this.value, ...additionalData };
    return new MetricValueObject(this.metricType, mergedValue);
  }

  /**
   * Actualiza completamente el valor manteniendo inmutabilidad
   */
  update(newValue: Record<string, any>): MetricValueObject {
    return new MetricValueObject(this.metricType, newValue);
  }

  // =====================
  // MÉTODOS ESPECÍFICOS POR TIPO DE MÉTRICA
  // =====================

  /**
   * Para métricas de eventos diarios - obtiene el conteo total
   */
  getDailyEventCount(): number {
    if (this.metricType !== 'daily_events') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricType',
        reason: 'This method is only available for daily_events metrics',
        value: this.metricType
      });
    }
    return this.value.totalEvents || 0;
  }

  /**
   * Para métricas de nivel de amenaza - obtiene distribución
   */
  getThreatLevelDistribution(): Record<string, number> {
    if (this.metricType !== 'threat_level_summary') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricType',
        reason: 'This method is only available for threat_level_summary metrics',
        value: this.metricType
      });
    }
    return this.value.distribution || {};
  }

  /**
   * Para métricas de endpoints atacados - obtiene top N
   */
  getTopAttackedEndpoints(limit: number = SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_ENDPOINTS_COUNT): Array<{ endpoint: string; count: number }> {
    if (this.metricType !== 'top_attacked_endpoints') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricType',
        reason: 'This method is only available for top_attacked_endpoints metrics',
        value: this.metricType
      });
    }
    const endpoints = this.value.endpoints || [];
    return endpoints.slice(0, limit);
  }

  /**
   * Para métricas de IPs bloqueadas - obtiene el conteo
   */
  getBlockedIPsCount(): number {
    if (this.metricType !== 'blocked_ips_count') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricType',
        reason: 'This method is only available for blocked_ips_count metrics',
        value: this.metricType
      });
    }
    return this.value.count || 0;
  }

  // =====================
  // VALIDACIONES POR TIPO
  // =====================

  private static validateAndNormalize(metricType: SecurityMetricType, value: Record<string, any>): Record<string, any> {
    if (!value || typeof value !== 'object') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricValue',
        reason: 'Metric value must be a valid object'
      });
    }

    if (Array.isArray(value)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metricValue',
        reason: 'Metric value cannot be an array'
      });
    }

    switch (metricType) {
      case 'daily_events':
        return this.validateDailyEventsValue(value);
      case 'threat_level_summary':
        return this.validateThreatLevelSummaryValue(value);
      case 'top_attacked_endpoints':
        return this.validateTopAttackedEndpointsValue(value);
      case 'blocked_ips_count':
        return this.validateBlockedIPsCountValue(value);
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'metricType',
          reason: 'Unknown metric type',
          value: metricType
        });
    }
  }

  private static validateDailyEventsValue(value: Record<string, any>): Record<string, any> {
    if (typeof value.totalEvents !== 'number' || value.totalEvents < SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MIN_COUNT_VALUE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'totalEvents',
        reason: 'daily_events metric must have a valid totalEvents number',
        value: value.totalEvents
      });
    }

    if (value.totalEvents > SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_COUNT_VALUE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'totalEvents',
        reason: 'totalEvents value exceeds maximum allowed',
        value: value.totalEvents
      });
    }

    return { ...value };
  }

  private static validateThreatLevelSummaryValue(value: Record<string, any>): Record<string, any> {
    if (!value.distribution || typeof value.distribution !== 'object') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'distribution',
        reason: 'threat_level_summary metric must have a distribution object'
      });
    }

    const validLevels = SECURITY_METRIC_CONSTANTS.VALID_THREAT_LEVELS;
    const distributionEntries = Object.entries(value.distribution);

    if (distributionEntries.length > SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_THREAT_LEVELS) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'distribution',
        reason: `Too many threat levels. Maximum ${SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_THREAT_LEVELS} allowed`,
        value: distributionEntries.length
      });
    }

    for (const [level, count] of distributionEntries) {
      if (!validLevels.includes(level as ThreatLevel)) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'threatLevel',
          reason: `Invalid threat level. Must be one of: ${validLevels.join(', ')}`,
          value: level
        });
      }
      
      if (typeof count !== 'number' || count < SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MIN_COUNT_VALUE) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'threatLevelCount',
          reason: `Invalid count for threat level ${level}`,
          value: count
        });
      }
    }

    return { ...value };
  }

  private static validateTopAttackedEndpointsValue(value: Record<string, any>): Record<string, any> {
    if (!Array.isArray(value.endpoints)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'endpoints',
        reason: 'top_attacked_endpoints metric must have an endpoints array'
      });
    }

    if (value.endpoints.length > SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_ENDPOINTS_COUNT) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'endpoints',
        reason: `Too many endpoints. Maximum ${SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_ENDPOINTS_COUNT} allowed`,
        value: value.endpoints.length
      });
    }

    for (let i = 0; i < value.endpoints.length; i++) {
      const endpoint = value.endpoints[i];
      
      if (!endpoint.endpoint || typeof endpoint.endpoint !== 'string') {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'endpoint',
          reason: `Endpoint at index ${i} must have a valid endpoint string`,
          value: endpoint.endpoint
        });
      }

      if (endpoint.endpoint.trim().length === 0) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'endpoint',
          reason: `Endpoint at index ${i} cannot be empty after trimming`
        });
      }
      
      if (typeof endpoint.count !== 'number' || endpoint.count < SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MIN_COUNT_VALUE) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'endpointCount',
          reason: `Endpoint at index ${i} must have a valid count number`,
          value: endpoint.count
        });
      }
    }

    return { ...value };
  }

  private static validateBlockedIPsCountValue(value: Record<string, any>): Record<string, any> {
    if (typeof value.count !== 'number' || value.count < SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MIN_COUNT_VALUE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'count',
        reason: 'blocked_ips_count metric must have a valid count number',
        value: value.count
      });
    }

    if (value.count > SECURITY_METRIC_CONSTANTS.VALUE_VALIDATION.MAX_COUNT_VALUE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'count',
        reason: 'count value exceeds maximum allowed',
        value: value.count
      });
    }

    return { ...value };
  }

  equals(other: MetricValueObject): boolean {
    return this.metricType === other.metricType && 
           JSON.stringify(this.value) === JSON.stringify(other.value);
  }

  toString(): string {
    return `MetricValue[${this.metricType}]`;
  }

  /**
   * Convierte a objeto plano para serialización
   */
  toPlainObject(): Record<string, any> {
    return { ...this.value };
  }
}
