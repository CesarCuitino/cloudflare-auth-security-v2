/**
 * 🛡️ SECURITY MODULE - FEED STATUS VALUE OBJECT
 * Value Object para el estado y métricas de feeds externos de threat intelligence
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { 
  EXTERNAL_THREAT_FEED_CONSTANTS
} from '../constants/external-threat-feed.constants';
import type { ExternalThreatFeedStatus, FeedEffectivenessLevel, FeedLifecycleStage } from '../types/external-threat-feed.types';

interface FeedStatusProps {
  readonly status: ExternalThreatFeedStatus;
  readonly recordCount: number;
  readonly lastUpdateAt?: Date;
  readonly lastSuccessAt?: Date;
  readonly errorMessage?: string;
  readonly createdAt: Date;
}

export class FeedStatusValue extends ValueObject<FeedStatusProps> {

  constructor(
    status: ExternalThreatFeedStatus,
    recordCount: number,
    createdAt: Date,
    lastUpdateAt?: Date,
    lastSuccessAt?: Date,
    errorMessage?: string
  ) {
    const props = FeedStatusValue.validateAndCreate(
      status,
      recordCount,
      createdAt,
      lastUpdateAt,
      lastSuccessAt,
      errorMessage
    );
    super(props);
  }

  static create(
    status: ExternalThreatFeedStatus,
    recordCount: number = 0,
    createdAt: Date = new Date(),
    lastUpdateAt?: Date,
    lastSuccessAt?: Date,
    errorMessage?: string
  ): FeedStatusValue {
    return new FeedStatusValue(status, recordCount, createdAt, lastUpdateAt, lastSuccessAt, errorMessage);
  }

  /**
   * Factory para crear estado inicial
   */
  static createInitial(): FeedStatusValue {
    return new FeedStatusValue('pending', 0, new Date());
  }

  /**
   * Factory para crear estado activo
   */
  static createActive(recordCount: number, lastSuccessAt: Date): FeedStatusValue {
    return new FeedStatusValue('active', recordCount, new Date(), lastSuccessAt, lastSuccessAt);
  }

  /**
   * Factory para crear estado de error
   */
  static createError(errorMessage: string, lastUpdateAt: Date, createdAt: Date): FeedStatusValue {
    return new FeedStatusValue('error', 0, createdAt, lastUpdateAt, undefined, errorMessage);
  }

  // =====================
  // GETTERS
  // =====================

  getStatus(): ExternalThreatFeedStatus {
    return this.value.status;
  }

  getRecordCount(): number {
    return this.value.recordCount;
  }

  getLastUpdateAt(): Date | undefined {
    return this.value.lastUpdateAt ? new Date(this.value.lastUpdateAt) : undefined;
  }

  getLastSuccessAt(): Date | undefined {
    return this.value.lastSuccessAt ? new Date(this.value.lastSuccessAt) : undefined;
  }

  getErrorMessage(): string | undefined {
    return this.value.errorMessage;
  }

  getCreatedAt(): Date {
    return new Date(this.value.createdAt);
  }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Verifica si el feed está operativo
   */
  isOperational(): boolean {
    return this.value.status === 'active' && this.value.recordCount > 0;
  }

  /**
   * Verifica si el feed está en estado de error
   */
  hasError(): boolean {
    return this.value.status === 'error';
  }

  /**
   * Verifica si el feed está deshabilitado
   */
  isDisabled(): boolean {
    return this.value.status === 'disabled';
  }

  /**
   * Verifica si el feed está pendiente
   */
  isPending(): boolean {
    return this.value.status === 'pending';
  }

  /**
   * Verifica si el feed tiene errores persistentes
   */
  hasRepeatedErrors(updateFrequency: number): boolean {
    if (!this.hasError()) return false;
    
    // Si nunca ha tenido éxito, es error persistente
    if (!this.value.lastSuccessAt) return true;

    const now = new Date();
    const timeSinceLastSuccess = now.getTime() - this.value.lastSuccessAt.getTime();
    const maxTimeSinceSuccess = updateFrequency * EXTERNAL_THREAT_FEED_CONSTANTS.ERROR_HANDLING.MAX_RETRY_INTERVALS * 1000;

    return timeSinceLastSuccess > maxTimeSinceSuccess;
  }

  /**
   * Calcula la efectividad del feed (ratio de éxito)
   */
  calculateEffectiveness(): number {
    if (!this.value.lastUpdateAt || !this.value.lastSuccessAt) {
      return EXTERNAL_THREAT_FEED_CONSTANTS.EFFECTIVENESS_METRICS.MIN_EFFECTIVENESS_PERCENT;
    }

    const now = new Date();
    const totalTime = now.getTime() - this.value.createdAt.getTime();
    const successTime = this.value.lastSuccessAt.getTime() - this.value.createdAt.getTime();

    if (totalTime <= 0) return EXTERNAL_THREAT_FEED_CONSTANTS.EFFECTIVENESS_METRICS.MIN_EFFECTIVENESS_PERCENT;

    const effectiveness = Math.round((successTime / totalTime) * 100);
    return Math.min(effectiveness, EXTERNAL_THREAT_FEED_CONSTANTS.EFFECTIVENESS_METRICS.MAX_EFFECTIVENESS_PERCENT);
  }

  /**
   * Obtiene el nivel de efectividad
   */
  getEffectivenessLevel(): FeedEffectivenessLevel {
    const effectiveness = this.calculateEffectiveness();
    
    if (effectiveness >= EXTERNAL_THREAT_FEED_CONSTANTS.EFFECTIVENESS_METRICS.GOOD_EFFECTIVENESS_THRESHOLD) {
      return 'excellent';
    }
    
    if (effectiveness >= 60) {
      return 'good';
    }
    
    if (effectiveness >= EXTERNAL_THREAT_FEED_CONSTANTS.EFFECTIVENESS_METRICS.POOR_EFFECTIVENESS_THRESHOLD) {
      return 'fair';
    }
    
    return 'poor';
  }

  /**
   * Obtiene la etapa del ciclo de vida del feed
   */
  getLifecycleStage(): FeedLifecycleStage {
    const now = new Date();
    const ageMs = now.getTime() - this.value.createdAt.getTime();
    const ageDays = ageMs / (1000 * 60 * 60 * 24);
    
    // Verificar si es nuevo (período de gracia)
    const gracePeriodHours = EXTERNAL_THREAT_FEED_CONSTANTS.LIFECYCLE.NEW_FEED_GRACE_PERIOD_HOURS;
    if (ageMs < gracePeriodHours * 60 * 60 * 1000) {
      return 'new';
    }
    
    // Verificar obsolescencia basada en última actualización exitosa
    if (this.value.lastSuccessAt) {
      const daysSinceLastSuccess = (now.getTime() - this.value.lastSuccessAt.getTime()) / (1000 * 60 * 60 * 24);
      
      if (daysSinceLastSuccess > EXTERNAL_THREAT_FEED_CONSTANTS.LIFECYCLE.DEPRECATED_FEED_THRESHOLD_DAYS) {
        return 'deprecated';
      }
      
      if (daysSinceLastSuccess > EXTERNAL_THREAT_FEED_CONSTANTS.LIFECYCLE.STALE_FEED_THRESHOLD_DAYS) {
        return 'stale';
      }
    } else {
      // Si nunca ha tenido éxito y es viejo, considerarlo obsoleto
      if (ageDays > EXTERNAL_THREAT_FEED_CONSTANTS.LIFECYCLE.STALE_FEED_THRESHOLD_DAYS) {
        return 'stale';
      }
    }
    
    return 'active';
  }

  /**
   * Calcula la antigüedad del feed en días
   */
  getAgeInDays(): number {
    const now = new Date();
    const diffMs = now.getTime() - this.value.createdAt.getTime();
    return Math.floor(diffMs / (1000 * 60 * 60 * 24));
  }

  /**
   * Calcula los días desde la última actualización exitosa
   */
  getDaysSinceLastSuccess(): number | null {
    if (!this.value.lastSuccessAt) return null;
    
    const now = new Date();
    const diffMs = now.getTime() - this.value.lastSuccessAt.getTime();
    return Math.floor(diffMs / (1000 * 60 * 60 * 24));
  }

  /**
   * Verifica si necesita actualización basado en frecuencia
   */
  needsUpdate(updateFrequency: number): boolean {
    if (this.value.status === 'disabled') return false;
    if (!this.value.lastUpdateAt) return true;

    const now = new Date();
    const timeSinceLastUpdate = now.getTime() - this.value.lastUpdateAt.getTime();
    const updateIntervalMs = updateFrequency * 1000;

    return timeSinceLastUpdate >= updateIntervalMs;
  }

  /**
   * Obtiene el próximo tiempo de actualización
   */
  getNextUpdateTime(updateFrequency: number): Date | null {
    if (this.value.status === 'disabled' || !this.value.lastUpdateAt) return null;

    return new Date(this.value.lastUpdateAt.getTime() + (updateFrequency * 1000));
  }

  // =====================
  // MÉTODOS DE TRANSICIÓN DE ESTADO
  // =====================

  /**
   * Marca el inicio de una actualización
   */
  markUpdateStarted(): FeedStatusValue {
    return new FeedStatusValue(
      'pending',
      this.value.recordCount,
      this.value.createdAt,
      new Date(),
      this.value.lastSuccessAt,
      undefined // Limpiar mensaje de error
    );
  }

  /**
   * Marca una actualización como exitosa
   */
  markUpdateSuccess(newRecordCount: number): FeedStatusValue {
    const now = new Date();
    return new FeedStatusValue(
      'active',
      newRecordCount,
      this.value.createdAt,
      now,
      now,
      undefined
    );
  }

  /**
   * Marca una actualización como fallida
   */
  markUpdateFailure(errorMessage: string): FeedStatusValue {
    return new FeedStatusValue(
      'error',
      this.value.recordCount,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      errorMessage
    );
  }

  /**
   * Activa el feed
   */
  activate(): FeedStatusValue {
    if (this.value.status === 'error') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'status',
        reason: 'Cannot activate feed with error status. Resolve errors first.',
        value: this.value.status
      });
    }
    
    return new FeedStatusValue(
      'active',
      this.value.recordCount,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      this.value.errorMessage
    );
  }

  /**
   * Desactiva el feed
   */
  disable(): FeedStatusValue {
    return new FeedStatusValue(
      'disabled',
      this.value.recordCount,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      this.value.errorMessage
    );
  }

  /**
   * Limpia el error y permite reintentos
   */
  clearError(): FeedStatusValue {
    if (this.value.status !== 'error') {
      return this; // No hay error que limpiar
    }

    return new FeedStatusValue(
      'pending',
      this.value.recordCount,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      undefined
    );
  }

  /**
   * Incrementa el contador de registros
   */
  incrementRecordCount(additionalRecords: number): FeedStatusValue {
    const newRecordCount = this.value.recordCount + additionalRecords;
    
    return new FeedStatusValue(
      this.value.status,
      newRecordCount,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      this.value.errorMessage
    );
  }

  /**
   * Resetea el contador de registros
   */
  resetRecordCount(): FeedStatusValue {
    return new FeedStatusValue(
      this.value.status,
      0,
      this.value.createdAt,
      this.value.lastUpdateAt,
      this.value.lastSuccessAt,
      this.value.errorMessage
    );
  }

  // =====================
  // VALIDACIONES
  // =====================

  private static validateAndCreate(
    status: ExternalThreatFeedStatus,
    recordCount: number,
    createdAt: Date,
    lastUpdateAt?: Date,
    lastSuccessAt?: Date,
    errorMessage?: string
  ): FeedStatusProps {
    
    // Validar status
    this.validateStatus(status);
    
    // Validar record count
    this.validateRecordCount(recordCount);
    
    // Validar fechas
    this.validateDates(createdAt, lastUpdateAt, lastSuccessAt);
    
    // Validar mensaje de error
    if (errorMessage !== undefined) {
      this.validateErrorMessage(errorMessage);
    }
    
    // Validar consistencia de estado
    this.validateStatusConsistency(status, errorMessage, lastSuccessAt);

    return Object.freeze({
      status,
      recordCount,
      lastUpdateAt: lastUpdateAt ? new Date(lastUpdateAt) : undefined,
      lastSuccessAt: lastSuccessAt ? new Date(lastSuccessAt) : undefined,
      errorMessage: errorMessage?.trim(),
      createdAt: new Date(createdAt)
    });
  }

  private static validateStatus(status: ExternalThreatFeedStatus): void {
    const validStatuses: ExternalThreatFeedStatus[] = ['active', 'disabled', 'error', 'pending'];
    
    if (!validStatuses.includes(status)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'status',
        reason: `Invalid status. Must be one of: ${validStatuses.join(', ')}`,
        value: status
      });
    }
  }

  private static validateRecordCount(recordCount: number): void {
    if (typeof recordCount !== 'number' || !Number.isInteger(recordCount)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: 'Record count must be a non-negative integer',
        value: recordCount
      });
    }

    if (recordCount < EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MIN_COUNT) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: 'Record count cannot be negative',
        value: recordCount
      });
    }

    if (recordCount > EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MAX_COUNT) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: `Record count cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MAX_COUNT}`,
        value: recordCount
      });
    }
  }

  private static validateDates(createdAt: Date, lastUpdateAt?: Date, lastSuccessAt?: Date): void {
    if (!(createdAt instanceof Date) || isNaN(createdAt.getTime())) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'createdAt',
        reason: 'createdAt must be a valid Date object'
      });
    }

    const now = new Date();
    if (createdAt > now) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'createdAt',
        reason: 'createdAt cannot be in the future',
        value: createdAt
      });
    }

    if (lastUpdateAt) {
      if (!(lastUpdateAt instanceof Date) || isNaN(lastUpdateAt.getTime())) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'lastUpdateAt',
          reason: 'lastUpdateAt must be a valid Date object'
        });
      }

      if (lastUpdateAt < createdAt) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'lastUpdateAt',
          reason: 'lastUpdateAt cannot be before createdAt',
          value: { lastUpdateAt, createdAt }
        });
      }
    }

    if (lastSuccessAt) {
      if (!(lastSuccessAt instanceof Date) || isNaN(lastSuccessAt.getTime())) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'lastSuccessAt',
          reason: 'lastSuccessAt must be a valid Date object'
        });
      }

      if (lastSuccessAt < createdAt) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'lastSuccessAt',
          reason: 'lastSuccessAt cannot be before createdAt',
          value: { lastSuccessAt, createdAt }
        });
      }

      if (lastUpdateAt && lastSuccessAt > lastUpdateAt) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'lastSuccessAt',
          reason: 'lastSuccessAt cannot be after lastUpdateAt',
          value: { lastSuccessAt, lastUpdateAt }
        });
      }
    }
  }

  private static validateErrorMessage(errorMessage: string): void {
    if (errorMessage.trim().length === 0) {
      return; // Mensaje vacío es válido (se considera undefined)
    }

    if (errorMessage.length > EXTERNAL_THREAT_FEED_CONSTANTS.ERROR_HANDLING.ERROR_MESSAGE_MAX_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'errorMessage',
        reason: `Error message cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.ERROR_HANDLING.ERROR_MESSAGE_MAX_LENGTH} characters`,
        value: errorMessage.length
      });
    }
  }

  private static validateStatusConsistency(
    status: ExternalThreatFeedStatus,
    errorMessage?: string,
    lastSuccessAt?: Date
  ): void {
    if (status === 'error' && (!errorMessage || errorMessage.trim().length === 0)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'statusConsistency',
        reason: 'Error status requires a non-empty error message'
      });
    }

    if (status !== 'error' && errorMessage && errorMessage.trim().length > 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'statusConsistency',
        reason: 'Non-error status should not have an error message',
        value: { status, hasErrorMessage: true }
      });
    }

    if (status === 'active' && !lastSuccessAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'statusConsistency',
        reason: 'Active status requires lastSuccessAt to be set'
      });
    }
  }

  equals(other: FeedStatusValue): boolean {
    return JSON.stringify(this.value) === JSON.stringify(other.value);
  }

  toString(): string {
    return `FeedStatus[${this.value.status}:${this.value.recordCount}]`;
  }

  /**
   * Convierte a objeto plano para serialización
   */
  toPlainObject(): FeedStatusProps {
    return { ...this.value };
  }
}
