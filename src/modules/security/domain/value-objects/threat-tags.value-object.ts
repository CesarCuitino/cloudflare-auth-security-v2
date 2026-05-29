/**
 * 🛡️ SECURITY MODULE - THREAT TAGS VALUE OBJECT
 * Value Object para representar y validar tags de indicadores de amenaza
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';

export class ThreatTagsValue extends ValueObject<readonly string[]> {
  private static readonly MAX_TAGS = 20;
  private static readonly MAX_TAG_LENGTH = 50;
  private static readonly MIN_TAG_LENGTH = 2;

  constructor(tags: string[]) {
    const validatedTags = ThreatTagsValue.validateAndNormalizeTags(tags);
    super(Object.freeze([...validatedTags]));
  }

  static create(tags: string[] = []): ThreatTagsValue {
    return new ThreatTagsValue(tags);
  }

  static empty(): ThreatTagsValue {
    return new ThreatTagsValue([]);
  }

  /**
   * Añade nuevos tags manteniendo immutabilidad
   */
  addTags(newTags: string[]): ThreatTagsValue {
    const currentTags = [...this._value];
    const normalizedNewTags = newTags
      .map(tag => tag.toLowerCase().trim())
      .filter(tag => tag.length >= ThreatTagsValue.MIN_TAG_LENGTH);
    
    const uniqueTags = [...new Set([...currentTags, ...normalizedNewTags])];
    return new ThreatTagsValue(uniqueTags);
  }

  /**
   * Remueve tags manteniendo immutabilidad
   */
  removeTags(tagsToRemove: string[]): ThreatTagsValue {
    const normalizedToRemove = tagsToRemove.map(tag => tag.toLowerCase().trim());
    const filteredTags = this._value.filter(tag => !normalizedToRemove.includes(tag));
    return new ThreatTagsValue([...filteredTags]);
  }

  /**
   * Verifica si contiene un tag específico
   */
  contains(tag: string): boolean {
    const normalizedTag = tag.toLowerCase().trim();
    return this._value.includes(normalizedTag);
  }

  /**
   * Verifica si contiene alguno de los tags proporcionados
   */
  containsAny(tags: string[]): boolean {
    const normalizedTags = tags.map(tag => tag.toLowerCase().trim());
    return this._value.some(tag => normalizedTags.includes(tag));
  }

  /**
   * Verifica si contiene todos los tags proporcionados
   */
  containsAll(tags: string[]): boolean {
    const normalizedTags = tags.map(tag => tag.toLowerCase().trim());
    return normalizedTags.every(tag => this._value.includes(tag));
  }

  /**
   * Obtiene el número de tags
   */
  count(): number {
    return this._value.length;
  }

  /**
   * Verifica si está vacío
   */
  isEmpty(): boolean {
    return this._value.length === 0;
  }

  /**
   * Filtra tags que coincidan con un patrón
   */
  filterByPattern(pattern: RegExp): string[] {
    return this._value.filter(tag => pattern.test(tag));
  }

  /**
   * Obtiene tags que comiencen con un prefijo específico
   */
  getByPrefix(prefix: string): string[] {
    const normalizedPrefix = prefix.toLowerCase().trim();
    return this._value.filter(tag => tag.startsWith(normalizedPrefix));
  }

  private static validateAndNormalizeTags(tags: string[]): string[] {
    if (!Array.isArray(tags)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'tags',
        reason: 'Tags must be an array'
      });
    }

    if (tags.length > ThreatTagsValue.MAX_TAGS) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'tags',
        reason: `Maximum ${ThreatTagsValue.MAX_TAGS} tags allowed`,
        value: tags.length
      });
    }

    const normalizedTags: string[] = [];
    const seenTags = new Set<string>();

    for (const tag of tags) {
      if (typeof tag !== 'string') {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'tag',
          reason: 'Each tag must be a string',
          value: typeof tag
        });
      }

      const normalizedTag = tag.toLowerCase().trim();

      if (normalizedTag.length < ThreatTagsValue.MIN_TAG_LENGTH) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'tag',
          reason: `Tag must be at least ${ThreatTagsValue.MIN_TAG_LENGTH} characters`,
          value: normalizedTag
        });
      }

      if (normalizedTag.length > ThreatTagsValue.MAX_TAG_LENGTH) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'tag',
          reason: `Tag cannot exceed ${ThreatTagsValue.MAX_TAG_LENGTH} characters`,
          value: normalizedTag.length
        });
      }

      // Validar caracteres permitidos (alfanuméricos, guiones y guiones bajos)
      if (!/^[a-z0-9_-]+$/.test(normalizedTag)) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'tag',
          reason: 'Tag can only contain lowercase letters, numbers, hyphens, and underscores',
          value: normalizedTag
        });
      }

      // Evitar duplicados
      if (!seenTags.has(normalizedTag)) {
        seenTags.add(normalizedTag);
        normalizedTags.push(normalizedTag);
      }
    }

    return normalizedTags;
  }

  equals(other: ThreatTagsValue): boolean {
    if (this._value.length !== other._value.length) return false;
    
    // Comparar arrays ordenados para evitar problemas de orden
    const sortedThis = [...this._value].sort();
    const sortedOther = [...other._value].sort();
    
    return sortedThis.every((tag, index) => tag === sortedOther[index]);
  }

  toString(): string {
    return this._value.join(', ');
  }

  toArray(): string[] {
    return [...this._value];
  }
}
