/**
 * 🛡️ SECURITY MODULE - THREAT INDICATOR VALUE VALUE OBJECT
 * Value Object para representar y validar valores de indicadores de amenaza
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { isValidEmail } from '@/shared/domain/validation.utils';
import type { ThreatIndicatorType } from '../types';

export class ThreatIndicatorValueObject extends ValueObject<string> {
  
  constructor(
    private readonly type: ThreatIndicatorType,
    value: string
  ) {
    const normalizedValue = ThreatIndicatorValueObject.normalizeValue(type, value);
    ThreatIndicatorValueObject.validateByType(type, normalizedValue);
    super(normalizedValue);
  }

  static create(type: ThreatIndicatorType, value: string): ThreatIndicatorValueObject {
    return new ThreatIndicatorValueObject(type, value);
  }

  getType(): ThreatIndicatorType {
    return this.type;
  }

  /**
   * Normaliza el valor según el tipo de indicador
   */
  private static normalizeValue(type: ThreatIndicatorType, value: string): string {
    if (!value || typeof value !== 'string') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'indicatorValue',
        reason: 'Indicator value must be a non-empty string'
      });
    }

    const trimmed = value.trim();
    if (trimmed.length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'indicatorValue',
        reason: 'Indicator value cannot be empty after trimming'
      });
    }

    // Normalización específica por tipo
    switch (type) {
      case 'ip':
      case 'domain':
      case 'email':
      case 'hash':
        return trimmed.toLowerCase();
      case 'url':
        // URLs mantienen case sensitivity en algunas partes
        return trimmed;
      case 'user_agent':
      case 'pattern':
        // Estos tipos mantienen el formato original
        return trimmed;
      default:
        return trimmed;
    }
  }

  /**
   * Valida el valor según el tipo de indicador
   */
  private static validateByType(type: ThreatIndicatorType, value: string): void {
    switch (type) {
      case 'ip':
        if (!this.isValidIP(value)) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'ipAddress',
            reason: 'Invalid IP address format',
            value
          });
        }
        break;
      
      case 'domain':
        if (!this.isValidDomain(value)) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'domain',
            reason: 'Invalid domain format',
            value
          });
        }
        break;
      
      case 'hash':
        if (!this.isValidHash(value)) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'hash',
            reason: 'Invalid hash format (must be MD5, SHA1, SHA256, or SHA512)',
            value
          });
        }
        break;
      
      case 'email':
        if (!isValidEmail(value)) {
          throw DomainError.create(ERROR_CODES.VALIDATION_INVALID_EMAIL, { email: value });
        }
        break;
      
      case 'url':
        if (!this.isValidURL(value)) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'url',
            reason: 'Invalid URL format',
            value
          });
        }
        break;
      
      case 'user_agent':
        if (value.length < 10 || value.length > 512) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'userAgent',
            reason: 'User agent must be between 10 and 512 characters',
            value: value.length
          });
        }
        break;
      
      case 'pattern':
        if (value.length < 3 || value.length > 1000) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'pattern',
            reason: 'Pattern must be between 3 and 1000 characters',
            value: value.length
          });
        }
        break;
      
      default:
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'indicatorType',
          reason: 'Unknown indicator type',
          value: type
        });
    }
  }

  // =====================
  // VALIDADORES ESPECÍFICOS
  // =====================

  private static isValidIP(ip: string): boolean {
    // IPv4
    const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    
    // IPv6 simplificado (permite formatos comprimidos)
    const ipv6Regex = /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::1$|^::$/;
    
    return ipv4Regex.test(ip) || ipv6Regex.test(ip);
  }

  private static isValidDomain(domain: string): boolean {
    // RFC 1035 compliant domain validation
    if (domain.length > 253) return false;
    
    const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
    
    // Verificar que no empiece o termine con guión
    if (domain.startsWith('-') || domain.endsWith('-')) return false;
    
    // Verificar que no tenga puntos consecutivos
    if (domain.includes('..')) return false;
    
    return domainRegex.test(domain);
  }

  private static isValidHash(hash: string): boolean {
    // Soporta MD5 (32), SHA1 (40), SHA256 (64), SHA512 (128)
    const validLengths = [32, 40, 64, 128];
    const isValidLength = validLengths.includes(hash.length);
    const isHexOnly = /^[a-fA-F0-9]+$/.test(hash);
    
    return isValidLength && isHexOnly;
  }

  private static isValidURL(url: string): boolean {
    try {
      const urlObj = new URL(url);
      // Verificar que tenga un protocolo válido
      const validProtocols = ['http:', 'https:', 'ftp:', 'ftps:'];
      return validProtocols.includes(urlObj.protocol);
    } catch {
      return false;
    }
  }

  equals(other: ThreatIndicatorValueObject): boolean {
    return this.type === other.type && this._value === other._value;
  }

  toString(): string {
    return `${this.type}:${this._value}`;
  }
}
