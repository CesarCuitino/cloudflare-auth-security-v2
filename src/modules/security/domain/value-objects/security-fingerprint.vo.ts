/**
 * 🛡️ SECURITY MODULE - SECURITY FINGERPRINT VALUE OBJECT
 * Value Object para representar huellas digitales de seguridad
 */

import crypto from 'crypto';

export class SecurityFingerprint {
  private readonly value: string;

  constructor(data: string | object) {
    this.value = this.generateFingerprint(data);
  }

  getValue(): string {
    return this.value;
  }

  isSameAs(other: SecurityFingerprint): boolean {
    return this.value === other.value;
  }

  toString(): string {
    return this.value;
  }

  // Genera un hash SHA-256 de los datos
  private generateFingerprint(data: string | object): string {
    const input = typeof data === 'string' ? data : JSON.stringify(data);
    return crypto
      .createHash('sha256')
      .update(input)
      .digest('hex');
  }

  // Factory methods para diferentes tipos de fingerprints
  static fromHeaders(headers: Record<string, string>): SecurityFingerprint {
    // Ordenar headers para consistencia
    const sortedHeaders = Object.keys(headers)
      .sort()
      .reduce((result, key) => {
        result[key] = headers[key];
        return result;
      }, {} as Record<string, string>);

    return new SecurityFingerprint(sortedHeaders);
  }

  static fromPayload(payload: any): SecurityFingerprint {
    return new SecurityFingerprint(payload);
  }

  static fromRequestContext(context: {
    userAgent?: string;
    acceptLanguage?: string;
    acceptEncoding?: string;
    referer?: string;
  }): SecurityFingerprint {
    return new SecurityFingerprint(context);
  }
}
