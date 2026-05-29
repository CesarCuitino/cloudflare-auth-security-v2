/**
 * 🛡️ SECURITY MODULE - CORRELATION STRENGTH VALUE OBJECT
 * Value Object para representar la fortaleza de correlaciones entre eventos
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { THREAT_CORRELATION_CONSTANTS } from '../constants/threat-correlation.constants';
import type { ThreatCorrelationStrength } from '../types';

export class CorrelationStrengthValue extends ValueObject<ThreatCorrelationStrength> {

  constructor(value: ThreatCorrelationStrength) {
    CorrelationStrengthValue.validate(value);
    super(value);
  }

  static create(value: ThreatCorrelationStrength): CorrelationStrengthValue {
    return new CorrelationStrengthValue(value);
  }

  static weak(): CorrelationStrengthValue {
    return new CorrelationStrengthValue('weak');
  }

  static medium(): CorrelationStrengthValue {
    return new CorrelationStrengthValue('medium');
  }

  static strong(): CorrelationStrengthValue {
    return new CorrelationStrengthValue('strong');
  }

  static critical(): CorrelationStrengthValue {
    return new CorrelationStrengthValue('critical');
  }

  /**
   * Calcula la fortaleza basándose en el nivel de confianza
   */
  static fromConfidence(confidence: number): CorrelationStrengthValue {
    if (confidence < 0 || confidence > 100) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'confidence',
        reason: 'Confidence must be between 0 and 100',
        value: confidence
      });
    }

    if (confidence >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.CRITICAL_THRESHOLD) {
      return CorrelationStrengthValue.critical();
    }
    
    if (confidence >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.STRONG_CORRELATION_THRESHOLD) {
      return CorrelationStrengthValue.strong();
    }
    
    if (confidence >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.MEDIUM_CORRELATION_THRESHOLD) {
      return CorrelationStrengthValue.medium();
    }
    
    return CorrelationStrengthValue.weak();
  }

  /**
   * Verifica si es fortaleza débil
   */
  isWeak(): boolean {
    return this._value === 'weak';
  }

  /**
   * Verifica si es fortaleza media
   */
  isMedium(): boolean {
    return this._value === 'medium';
  }

  /**
   * Verifica si es fortaleza fuerte
   */
  isStrong(): boolean {
    return this._value === 'strong';
  }

  /**
   * Verifica si es fortaleza crítica
   */
  isCritical(): boolean {
    return this._value === 'critical';
  }

  /**
   * Verifica si requiere atención (strong o critical)
   */
  requiresAttention(): boolean {
    return this.isStrong() || this.isCritical();
  }

  /**
   * Verifica si es significativa (no weak)
   */
  isSignificant(): boolean {
    return !this.isWeak();
  }

  /**
   * Obtiene el valor numérico equivalente (para ordenamiento)
   */
  getNumericValue(): number {
    switch (this._value) {
      case 'weak': return 1;
      case 'medium': return 2;
      case 'strong': return 3;
      case 'critical': return 4;
      default: return 0;
    }
  }

  /**
   * Compara con otra fortaleza
   */
  isStrongerThan(other: CorrelationStrengthValue): boolean {
    return this.getNumericValue() > other.getNumericValue();
  }

  /**
   * Compara con otra fortaleza
   */
  isWeakerThan(other: CorrelationStrengthValue): boolean {
    return this.getNumericValue() < other.getNumericValue();
  }

  private static validate(value: ThreatCorrelationStrength): void {
    const validValues: ThreatCorrelationStrength[] = ['weak', 'medium', 'strong', 'critical'];
    
    if (!validValues.includes(value)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'correlationStrength',
        reason: `Invalid correlation strength. Must be one of: ${validValues.join(', ')}`,
        value
      });
    }
  }

  equals(other: CorrelationStrengthValue): boolean {
    return this._value === other._value;
  }

  toString(): string {
    return this._value;
  }
}
