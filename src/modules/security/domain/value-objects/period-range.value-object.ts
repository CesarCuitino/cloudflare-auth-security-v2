/**
 * 🛡️ SECURITY MODULE - PERIOD RANGE VALUE OBJECT  
 * Value Object para representar y validar rangos de períodos de métricas
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { 
  SECURITY_METRIC_CONSTANTS
} from '../constants/security-metric.constants';
import type { SecurityMetricPeriod } from '../types';

interface PeriodRangeProps {
  readonly startDate: Date;
  readonly endDate: Date;
  readonly period: SecurityMetricPeriod;
}

export class PeriodRangeValue extends ValueObject<PeriodRangeProps> {

  constructor(startDate: Date, endDate: Date, period: SecurityMetricPeriod) {
    const props = PeriodRangeValue.validateAndCreate(startDate, endDate, period);
    super(props);
  }

  static create(startDate: Date, endDate: Date, period: SecurityMetricPeriod): PeriodRangeValue {
    return new PeriodRangeValue(startDate, endDate, period);
  }

  static createFromRange(range: { startDate: Date; endDate: Date; period: SecurityMetricPeriod }): PeriodRangeValue {
    return new PeriodRangeValue(range.startDate, range.endDate, range.period);
  }

  /**
   * Crea un rango para "ahora" basado en el período
   */
  static createCurrentPeriod(period: SecurityMetricPeriod): PeriodRangeValue {
    const now = new Date();
    const { startDate, endDate } = this.calculatePeriodRange(now, period);
    return new PeriodRangeValue(startDate, endDate, period);
  }

  /**
   * Crea un rango para N períodos atrás
   */
  static createPastPeriod(period: SecurityMetricPeriod, periodsBack: number): PeriodRangeValue {
    if (periodsBack < 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'periodsBack',
        reason: 'periodsBack must be a non-negative number',
        value: periodsBack
      });
    }

    const now = new Date();
    let targetDate: Date;

    switch (period) {
      case 'hourly':
        targetDate = new Date(now.getTime() - (periodsBack * 60 * 60 * 1000));
        break;
      case 'daily':
        targetDate = new Date(now.getTime() - (periodsBack * 24 * 60 * 60 * 1000));
        break;
      case 'weekly':
        targetDate = new Date(now.getTime() - (periodsBack * 7 * 24 * 60 * 60 * 1000));
        break;
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'period',
          reason: 'Invalid period type',
          value: period
        });
    }

    const { startDate, endDate } = this.calculatePeriodRange(targetDate, period);
    return new PeriodRangeValue(startDate, endDate, period);
  }

  // =====================
  // GETTERS
  // =====================

  getStartDate(): Date {
    return new Date(this.value.startDate);
  }

  getEndDate(): Date {
    return new Date(this.value.endDate);
  }

  getPeriod(): SecurityMetricPeriod {
    return this.value.period;
  }

  /**
   * Duración del rango en milisegundos
   */
  getDurationMs(): number {
    return this.value.endDate.getTime() - this.value.startDate.getTime();
  }

  /**
   * Duración del rango en horas
   */
  getDurationHours(): number {
    return this.getDurationMs() / (1000 * 60 * 60);
  }

  /**
   * Duración del rango en días
   */
  getDurationDays(): number {
    return this.getDurationMs() / (1000 * 60 * 60 * 24);
  }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Verifica si el rango contiene una fecha específica
   */
  contains(date: Date): boolean {
    const time = date.getTime();
    return time >= this.value.startDate.getTime() && time <= this.value.endDate.getTime();
  }

  /**
   * Verifica si este rango se superpone con otro
   */
  overlaps(other: PeriodRangeValue): boolean {
    return this.value.startDate <= other.value.endDate && 
           this.value.endDate >= other.value.startDate;
  }

  /**
   * Verifica si los datos aún están frescos para este período
   */
  isFresh(): boolean {
    const now = new Date();
    const freshnessThreshold = this.getFreshnessThreshold();
    const timeSinceEnd = now.getTime() - this.value.endDate.getTime();
    
    return timeSinceEnd <= freshnessThreshold;
  }

  /**
   * Obtiene el threshold de frescura según el período
   */
  getFreshnessThreshold(): number {
    switch (this.value.period) {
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
   * Calcula el siguiente período
   */
  getNext(): PeriodRangeValue {
    let nextStart: Date;
    let nextEnd: Date;

    switch (this.value.period) {
      case 'hourly':
        nextStart = new Date(this.value.startDate.getTime() + (60 * 60 * 1000));
        nextEnd = new Date(this.value.endDate.getTime() + (60 * 60 * 1000));
        break;
      case 'daily':
        nextStart = new Date(this.value.startDate.getTime() + (24 * 60 * 60 * 1000));
        nextEnd = new Date(this.value.endDate.getTime() + (24 * 60 * 60 * 1000));
        break;
      case 'weekly':
        nextStart = new Date(this.value.startDate.getTime() + (7 * 24 * 60 * 60 * 1000));
        nextEnd = new Date(this.value.endDate.getTime() + (7 * 24 * 60 * 60 * 1000));
        break;
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'period',
          reason: 'Cannot calculate next period for unknown period type',
          value: this.value.period
        });
    }

    return new PeriodRangeValue(nextStart, nextEnd, this.value.period);
  }

  /**
   * Calcula el período anterior
   */
  getPrevious(): PeriodRangeValue {
    let prevStart: Date;
    let prevEnd: Date;

    switch (this.value.period) {
      case 'hourly':
        prevStart = new Date(this.value.startDate.getTime() - (60 * 60 * 1000));
        prevEnd = new Date(this.value.endDate.getTime() - (60 * 60 * 1000));
        break;
      case 'daily':
        prevStart = new Date(this.value.startDate.getTime() - (24 * 60 * 60 * 1000));
        prevEnd = new Date(this.value.endDate.getTime() - (24 * 60 * 60 * 1000));
        break;
      case 'weekly':
        prevStart = new Date(this.value.startDate.getTime() - (7 * 24 * 60 * 60 * 1000));
        prevEnd = new Date(this.value.endDate.getTime() - (7 * 24 * 60 * 60 * 1000));
        break;
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'period',
          reason: 'Cannot calculate previous period for unknown period type',
          value: this.value.period
        });
    }

    return new PeriodRangeValue(prevStart, prevEnd, this.value.period);
  }

  // =====================
  // VALIDACIONES Y FACTORY HELPERS
  // =====================

  private static validateAndCreate(startDate: Date, endDate: Date, period: SecurityMetricPeriod): PeriodRangeProps {
    // Validar fechas básicas
    if (!(startDate instanceof Date) || isNaN(startDate.getTime())) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'startDate',
        reason: 'startDate must be a valid Date object'
      });
    }

    if (!(endDate instanceof Date) || isNaN(endDate.getTime())) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'endDate',
        reason: 'endDate must be a valid Date object'
      });
    }

    if (startDate >= endDate) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'dateRange',
        reason: 'startDate must be before endDate',
        value: { startDate, endDate }
      });
    }

    // Validar período
    const validPeriods: SecurityMetricPeriod[] = ['hourly', 'daily', 'weekly'];
    if (!validPeriods.includes(period)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'period',
        reason: `Invalid period. Must be one of: ${validPeriods.join(', ')}`,
        value: period
      });
    }

    // Validar límites de duración según período
    const durationHours = (endDate.getTime() - startDate.getTime()) / (1000 * 60 * 60);
    const limits = SECURITY_METRIC_CONSTANTS.PERIOD_LIMITS;

    switch (period) {
      case 'hourly':
        if (durationHours > limits.HOURLY_MAX_HOURS) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'hourlyDuration',
            reason: `Hourly period cannot exceed ${limits.HOURLY_MAX_HOURS} hours`,
            value: durationHours
          });
        }
        break;
      case 'daily':
        if (durationHours > limits.DAILY_MAX_HOURS) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'dailyDuration',
            reason: `Daily period cannot exceed ${limits.DAILY_MAX_HOURS} hours`,
            value: durationHours
          });
        }
        break;
      case 'weekly':
        if (durationHours > limits.WEEKLY_MAX_HOURS) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'weeklyDuration',
            reason: `Weekly period cannot exceed ${limits.WEEKLY_MAX_HOURS} hours`,
            value: durationHours
          });
        }
        break;
    }

    // Validar que el período no exceda el máximo general
    const durationDays = durationHours / 24;
    if (durationDays > limits.MAX_PERIOD_DAYS) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'maxDuration',
        reason: `Period cannot exceed ${limits.MAX_PERIOD_DAYS} days`,
        value: durationDays
      });
    }

    return Object.freeze({
      startDate: new Date(startDate),
      endDate: new Date(endDate),
      period
    });
  }

  /**
   * Calcula el rango de fechas apropiado para un período basado en una fecha de referencia
   */
  private static calculatePeriodRange(referenceDate: Date, period: SecurityMetricPeriod): { startDate: Date; endDate: Date } {
    const ref = new Date(referenceDate);
    
    switch (period) {
      case 'hourly':
        // Inicio de la hora actual
        const hourStart = new Date(ref.getFullYear(), ref.getMonth(), ref.getDate(), ref.getHours(), 0, 0, 0);
        const hourEnd = new Date(hourStart.getTime() + (60 * 60 * 1000) - 1);
        return { startDate: hourStart, endDate: hourEnd };
        
      case 'daily':
        // Inicio del día actual
        const dayStart = new Date(ref.getFullYear(), ref.getMonth(), ref.getDate(), 0, 0, 0, 0);
        const dayEnd = new Date(dayStart.getTime() + (24 * 60 * 60 * 1000) - 1);
        return { startDate: dayStart, endDate: dayEnd };
        
      case 'weekly':
        // Inicio de la semana (lunes = 1, domingo = 0)
        const dayOfWeek = ref.getDay();
        const mondayOffset = dayOfWeek === 0 ? -6 : -(dayOfWeek - 1); // Lunes como inicio
        const weekStart = new Date(ref.getFullYear(), ref.getMonth(), ref.getDate() + mondayOffset, 0, 0, 0, 0);
        const weekEnd = new Date(weekStart.getTime() + (7 * 24 * 60 * 60 * 1000) - 1);
        return { startDate: weekStart, endDate: weekEnd };
        
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'period',
          reason: 'Cannot calculate period range for unknown period type',
          value: period
        });
    }
  }

  equals(other: PeriodRangeValue): boolean {
    return this.value.startDate.getTime() === other.value.startDate.getTime() &&
           this.value.endDate.getTime() === other.value.endDate.getTime() &&
           this.value.period === other.value.period;
  }

  toString(): string {
    return `PeriodRange[${this.value.period}](${this.value.startDate.toISOString()} → ${this.value.endDate.toISOString()})`;
  }

  /**
   * Convierte a objeto plano para serialización
   */
  toPlainObject(): { startDate: string; endDate: string; period: SecurityMetricPeriod } {
    return {
      startDate: this.value.startDate.toISOString(),
      endDate: this.value.endDate.toISOString(),
      period: this.value.period
    };
  }
}
