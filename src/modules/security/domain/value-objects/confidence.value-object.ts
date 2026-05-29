/**
 * 🛡️ SECURITY MODULE - CONFIDENCE VALUE OBJECT
 * Value Object para representar el nivel de confianza de indicadores de amenaza
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';

export class ConfidenceValue extends ValueObject<number> {
  private static readonly MIN_CONFIDENCE = 0;
  private static readonly MAX_CONFIDENCE = 100;
  private static readonly HIGH_CONFIDENCE_THRESHOLD = 80;
  private static readonly MEDIUM_CONFIDENCE_THRESHOLD = 50;

  constructor(value: number) {
    if (!Number.isInteger(value)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, { 
        field: 'confidence',
        reason: 'Confidence must be an integer' 
      });
    }

    if (value < ConfidenceValue.MIN_CONFIDENCE || value > ConfidenceValue.MAX_CONFIDENCE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'confidence',
        reason: `Confidence must be between ${ConfidenceValue.MIN_CONFIDENCE} and ${ConfidenceValue.MAX_CONFIDENCE}`,
        value
      });
    }

    super(value);
  }

  static create(value: number): ConfidenceValue {
    return new ConfidenceValue(value);
  }

  static zero(): ConfidenceValue {
    return new ConfidenceValue(0);
  }

  static max(): ConfidenceValue {
    return new ConfidenceValue(100);
  }

  /**
   * Incrementa la confianza hasta el máximo permitido
   */
  increase(amount: number): ConfidenceValue {
    const newValue = Math.min(ConfidenceValue.MAX_CONFIDENCE, this._value + amount);
    return new ConfidenceValue(newValue);
  }

  /**
   * Disminuye la confianza hasta el mínimo permitido
   */
  decrease(amount: number): ConfidenceValue {
    const newValue = Math.max(ConfidenceValue.MIN_CONFIDENCE, this._value - amount);
    return new ConfidenceValue(newValue);
  }

  /**
   * Verifica si es alta confianza (>= 80)
   */
  isHigh(): boolean {
    return this._value >= ConfidenceValue.HIGH_CONFIDENCE_THRESHOLD;
  }

  /**
   * Verifica si es confianza media (>= 50 y < 80)
   */
  isMedium(): boolean {
    return this._value >= ConfidenceValue.MEDIUM_CONFIDENCE_THRESHOLD && 
           this._value < ConfidenceValue.HIGH_CONFIDENCE_THRESHOLD;
  }

  /**
   * Verifica si es baja confianza (< 50)
   */
  isLow(): boolean {
    return this._value < ConfidenceValue.MEDIUM_CONFIDENCE_THRESHOLD;
  }

  /**
   * Obtiene el nivel de confianza como string
   */
  getLevel(): 'low' | 'medium' | 'high' {
    if (this.isHigh()) return 'high';
    if (this.isMedium()) return 'medium';
    return 'low';
  }

  equals(other: ConfidenceValue): boolean {
    return this._value === other._value;
  }

  toString(): string {
    return `${this._value}%`;
  }
}
