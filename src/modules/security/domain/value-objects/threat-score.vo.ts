/**
 * 🛡️ SECURITY MODULE - THREAT SCORE VALUE OBJECT
 * Value Object para representar el score de amenaza (0-100)
 */

export class ThreatScore {
  private readonly value: number;

  constructor(value: number) {
    if (value < 0 || value > 100) {
      throw new Error('Threat score debe estar entre 0 y 100');
    }
    this.value = Math.round(value);
  }

  getValue(): number {
    return this.value;
  }

  isLow(): boolean {
    return this.value < 25;
  }

  isMedium(): boolean {
    return this.value >= 25 && this.value < 50;
  }

  isHigh(): boolean {
    return this.value >= 50 && this.value < 75;
  }

  isCritical(): boolean {
    return this.value >= 75;
  }

  getThreatLevel(): 'low' | 'medium' | 'high' | 'critical' {
    if (this.isLow()) return 'low';
    if (this.isMedium()) return 'medium';
    if (this.isHigh()) return 'high';
    return 'critical';
  }

  equals(other: ThreatScore): boolean {
    return this.value === other.value;
  }

  toString(): string {
    return `ThreatScore(${this.value})`;
  }
}
