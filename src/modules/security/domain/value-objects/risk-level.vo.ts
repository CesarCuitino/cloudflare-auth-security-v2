/**
 * 🛡️ SECURITY MODULE - RISK LEVEL VALUE OBJECT
 * Value Object para encapsular el nivel de riesgo con validaciones de dominio
 */

import type { ThreatLevel } from '../types';

export class RiskLevel {
  private static readonly RISK_WEIGHTS = {
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
  } as const;

  private static readonly SCORE_THRESHOLDS = {
    low: { min: 0, max: 25 },
    medium: { min: 26, max: 50 },
    high: { min: 51, max: 75 },
    critical: { min: 76, max: 100 },
  } as const;

  private constructor(
    private readonly _level: ThreatLevel,
    private readonly _score: number,
    private readonly _description: string
  ) {}

  static fromThreatLevel(level: ThreatLevel): RiskLevel {
    switch (level) {
      case 'low':
        return new RiskLevel(level, 20, 'Riesgo bajo - Monitoreo rutinario');
      case 'medium':
        return new RiskLevel(level, 40, 'Riesgo medio - Atención requerida');
      case 'high':
        return new RiskLevel(level, 70, 'Riesgo alto - Acción inmediata');
      case 'critical':
        return new RiskLevel(level, 90, 'Riesgo crítico - Respuesta de emergencia');
      default:
        throw new Error(`Invalid threat level: ${level}`);
    }
  }

  static fromScore(score: number): RiskLevel {
    if (score < 0 || score > 100) {
      throw new Error('Risk score must be between 0 and 100');
    }

    if (score <= 25) {
      return new RiskLevel('low', score, 'Riesgo bajo - Monitoreo rutinario');
    } else if (score <= 50) {
      return new RiskLevel('medium', score, 'Riesgo medio - Atención requerida');
    } else if (score <= 75) {
      return new RiskLevel('high', score, 'Riesgo alto - Acción inmediata');
    } else {
      return new RiskLevel('critical', score, 'Riesgo crítico - Respuesta de emergencia');
    }
  }

  static fromFactors(factors: {
    threatSeverity: number; // 0-100
    assetValue: number; // 0-100
    vulnerability: number; // 0-100
    likelihood: number; // 0-100
  }): RiskLevel {
    // Fórmula de riesgo: (Threat × Vulnerability × Asset Value × Likelihood) / 1,000,000
    const riskScore = Math.round(
      (factors.threatSeverity * factors.vulnerability * factors.assetValue * factors.likelihood) / 1000000 * 100
    );

    return RiskLevel.fromScore(Math.min(100, riskScore));
  }

  get level(): ThreatLevel {
    return this._level;
  }

  get score(): number {
    return this._score;
  }

  get description(): string {
    return this._description;
  }

  get weight(): number {
    return RiskLevel.RISK_WEIGHTS[this._level];
  }

  /**
   * Verifica si requiere escalación inmediata
   */
  requiresImmediateEscalation(): boolean {
    return this._level === 'critical' || this._score >= 80;
  }

  /**
   * Verifica si requiere notificación ejecutiva
   */
  requiresExecutiveNotification(): boolean {
    return this._level === 'critical' || (this._level === 'high' && this._score >= 70);
  }

  /**
   * Verifica si puede ser manejado automáticamente
   */
  canBeAutomaticallyHandled(): boolean {
    return this._level === 'low' || (this._level === 'medium' && this._score <= 35);
  }

  /**
   * Obtiene el tiempo máximo de respuesta en minutos
   */
  getMaxResponseTime(): number {
    switch (this._level) {
      case 'low':
        return 240; // 4 horas
      case 'medium':
        return 120; // 2 horas
      case 'high':
        return 30; // 30 minutos
      case 'critical':
        return 15; // 15 minutos
    }
  }

  /**
   * Calcula el nivel de riesgo combinado con otro
   */
  combineWith(other: RiskLevel): RiskLevel {
    const combinedScore = Math.min(100, Math.round((this._score + other._score) / 2 * 1.2));
    return RiskLevel.fromScore(combinedScore);
  }

  /**
   * Compara con otro nivel de riesgo
   */
  isHigherThan(other: RiskLevel): boolean {
    return this.weight > other.weight || 
           (this.weight === other.weight && this._score > other._score);
  }

  /**
   * Verifica igualdad
   */
  equals(other: RiskLevel): boolean {
    return this._level === other._level && this._score === other._score;
  }

  /**
   * Convierte a objeto plano
   */
  toPlainObject(): {
    level: ThreatLevel;
    score: number;
    description: string;
    weight: number;
  } {
    return {
      level: this._level,
      score: this._score,
      description: this._description,
      weight: this.weight,
    };
  }

  /**
   * Crea desde objeto plano
   */
  static fromPlainObject(data: { level: ThreatLevel; score: number }): RiskLevel {
    return new RiskLevel(
      data.level,
      data.score,
      RiskLevel.fromThreatLevel(data.level).description
    );
  }

  toString(): string {
    return `${this._level.toUpperCase()} (${this._score}/100): ${this._description}`;
  }
}
