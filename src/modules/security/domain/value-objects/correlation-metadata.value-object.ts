/**
 * 🛡️ SECURITY MODULE - CORRELATION METADATA VALUE OBJECT
 * Value Object para representar y validar metadata de correlaciones
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { THREAT_CORRELATION_CONSTANTS } from '../constants/threat-correlation.constants';

export class CorrelationMetadataValue extends ValueObject<Record<string, any>> {

  constructor(metadata: Record<string, any> = {}) {
    const validatedMetadata = CorrelationMetadataValue.validateAndNormalize(metadata);
    super(Object.freeze({ ...validatedMetadata }));
  }

  static create(metadata: Record<string, any> = {}): CorrelationMetadataValue {
    return new CorrelationMetadataValue(metadata);
  }

  static empty(): CorrelationMetadataValue {
    return new CorrelationMetadataValue({});
  }

  /**
   * Añade o actualiza una entrada de metadata manteniendo inmutabilidad
   */
  set(key: string, value: any): CorrelationMetadataValue {
    CorrelationMetadataValue.validateKey(key);
    CorrelationMetadataValue.validateValue(value);

    const newMetadata = { ...this._value, [key.trim()]: value };
    return new CorrelationMetadataValue(newMetadata);
  }

  /**
   * Remueve una entrada manteniendo inmutabilidad
   */
  remove(key: string): CorrelationMetadataValue {
    if (!key || !this.has(key)) {
      return this; // No hay cambios
    }

    const newMetadata = { ...this._value };
    delete newMetadata[key.trim()];
    return new CorrelationMetadataValue(newMetadata);
  }

  /**
   * Verifica si contiene una clave específica
   */
  has(key: string): boolean {
    return Boolean(key && key.trim() in this._value);
  }

  /**
   * Obtiene un valor específico
   */
  get(key: string): any {
    return this._value[key?.trim()];
  }

  /**
   * Obtiene todas las claves
   */
  getKeys(): string[] {
    return Object.keys(this._value);
  }

  /**
   * Obtiene el número de entradas
   */
  size(): number {
    return Object.keys(this._value).length;
  }

  /**
   * Verifica si está vacío
   */
  isEmpty(): boolean {
    return this.size() === 0;
  }

  /**
   * Filtra entradas por un patrón de clave
   */
  filterByKeyPattern(pattern: RegExp): Record<string, any> {
    const filtered: Record<string, any> = {};
    
    for (const [key, value] of Object.entries(this._value)) {
      if (pattern.test(key)) {
        filtered[key] = value;
      }
    }
    
    return filtered;
  }

  /**
   * Busca entradas que contengan un valor específico
   */
  findByValue(searchValue: any): string[] {
    const matchingKeys: string[] = [];
    
    for (const [key, value] of Object.entries(this._value)) {
      if (value === searchValue) {
        matchingKeys.push(key);
      }
    }
    
    return matchingKeys;
  }

  /**
   * Combina con otro metadata (el otro tiene prioridad en conflictos)
   */
  merge(other: CorrelationMetadataValue): CorrelationMetadataValue {
    const merged = { ...this._value, ...other._value };
    return new CorrelationMetadataValue(merged);
  }

  private static validateAndNormalize(metadata: Record<string, any>): Record<string, any> {
    if (!metadata || typeof metadata !== 'object') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadata',
        reason: 'Metadata must be an object'
      });
    }

    if (Array.isArray(metadata)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadata',
        reason: 'Metadata cannot be an array'
      });
    }

    const entries = Object.entries(metadata);
    
    if (entries.length > THREAT_CORRELATION_CONSTANTS.METADATA.MAX_ENTRIES) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadata',
        reason: `Too many metadata entries. Maximum ${THREAT_CORRELATION_CONSTANTS.METADATA.MAX_ENTRIES} allowed`,
        value: entries.length
      });
    }

    const normalized: Record<string, any> = {};

    for (const [key, value] of entries) {
      CorrelationMetadataValue.validateKey(key);
      CorrelationMetadataValue.validateValue(value);
      
      const normalizedKey = key.trim();
      if (normalizedKey.length > 0) {
        normalized[normalizedKey] = value;
      }
    }

    return normalized;
  }

  private static validateKey(key: string): void {
    if (!key || typeof key !== 'string') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataKey',
        reason: 'Metadata key must be a non-empty string'
      });
    }

    const trimmedKey = key.trim();
    if (trimmedKey.length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataKey',
        reason: 'Metadata key cannot be empty after trimming'
      });
    }

    if (trimmedKey.length > THREAT_CORRELATION_CONSTANTS.METADATA.MAX_KEY_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataKey',
        reason: `Metadata key too long. Maximum ${THREAT_CORRELATION_CONSTANTS.METADATA.MAX_KEY_LENGTH} characters allowed`,
        value: trimmedKey.length
      });
    }

    // Validar caracteres permitidos (alfanuméricos, guiones, guiones bajos)
    if (!/^[a-zA-Z0-9_-]+$/.test(trimmedKey)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataKey',
        reason: 'Metadata key can only contain letters, numbers, hyphens, and underscores',
        value: trimmedKey
      });
    }
  }

  private static validateValue(value: any): void {
    // Evitar valores peligrosos
    if (typeof value === 'function') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataValue',
        reason: 'Metadata value cannot be a function'
      });
    }

    // Validar tamaño si es string
    if (typeof value === 'string' && value.length > THREAT_CORRELATION_CONSTANTS.METADATA.MAX_VALUE_SIZE) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'metadataValue',
        reason: `Metadata string value too large. Maximum ${THREAT_CORRELATION_CONSTANTS.METADATA.MAX_VALUE_SIZE} characters allowed`,
        value: value.length
      });
    }

    // Validar objetos anidados (no demasiado profundos)
    if (typeof value === 'object' && value !== null) {
      try {
        const serialized = JSON.stringify(value);
        if (serialized.length > THREAT_CORRELATION_CONSTANTS.METADATA.MAX_VALUE_SIZE) {
          throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
            field: 'metadataValue',
            reason: `Metadata object value too large when serialized. Maximum ${THREAT_CORRELATION_CONSTANTS.METADATA.MAX_VALUE_SIZE} characters allowed`,
            value: serialized.length
          });
        }
      } catch (error) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'metadataValue',
          reason: 'Metadata value must be JSON serializable'
        });
      }
    }
  }

  equals(other: CorrelationMetadataValue): boolean {
    return JSON.stringify(this._value) === JSON.stringify(other._value);
  }

  toString(): string {
    return JSON.stringify(this._value);
  }

  /**
   * Convierte a objeto plano para serialización
   */
  toPlainObject(): Record<string, any> {
    return { ...this._value };
  }
}
