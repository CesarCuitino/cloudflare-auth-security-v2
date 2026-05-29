/**
 * 🛡️ SECURITY MODULE - THREAT INDICATOR ENTITY (DOMAIN LAYER)
 * Entidad de dominio para Indicadores de Amenaza (IOCs - Indicators of Compromise)
 * 
 * RESPONSABILIDADES DEL DOMINIO:
 * ✅ Representar indicadores de amenaza con sus reglas de negocio
 * ✅ Validar la integridad de los IOCs según políticas del dominio
 * ✅ Implementar lógica de negocio para evaluación de confianza
 * ✅ Gestionar ciclo de vida de indicadores (activo/expirado)
 * ✅ Aplicar reglas de clasificación de amenazas
 * ✅ Usar Value Objects para validación y encapsulación
 * ✅ Aplicar principios de inmutabilidad donde corresponde
 * ✅ Usar DomainError para manejo de errores
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IdValue } from '@/shared/domain/shared.value-objects';
import type { ThreatLevel, ThreatIndicatorType, ThreatIndicatorSource, ExternalThreatFeedType } from '../types';
import { 
  ConfidenceValue,
  ThreatIndicatorValueObject,
  ThreatTagsValue
} from '../value-objects';
import { 
  THREAT_INDICATOR_CONSTANTS,
  DEFAULT_THREAT_INDICATOR_CONFIG
} from '../constants/threat-indicator.constants';


export interface ThreatIndicatorSnapshot {
  readonly id: string;
  readonly type: ThreatIndicatorType;
  readonly value: string;
  readonly confidence: number; // 0-100
  readonly source: ThreatIndicatorSource;
  readonly threatLevel: ThreatLevel;
  readonly description?: string;
  readonly tags: string[]; // Tags para categorización
  readonly firstSeenAt: Date;
  readonly lastSeenAt: Date;
  readonly expiresAt?: Date;
  readonly isActive: boolean;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface CreateThreatIndicatorData {
  readonly type: ThreatIndicatorType;
  readonly value: string;
  readonly confidence: number;
  readonly source: ThreatIndicatorSource;
  readonly threatLevel: ThreatLevel;
  readonly description?: string;
  readonly tags?: string[];
  readonly expiresAt?: Date;
}

export interface UpdateThreatIndicatorData {
  readonly confidence?: number;
  readonly threatLevel?: ThreatLevel;
  readonly description?: string;
  readonly tags?: string[];
  readonly expiresAt?: Date;
  readonly isActive?: boolean;
}

export interface ExternalThreatIndicatorData {
  readonly value: string;
  readonly confidence?: number;
  readonly threatLevel?: ThreatLevel;
  readonly description?: string;
  readonly tags?: string[];
  readonly expiresAt?: Date;
}

export interface ExternalThreatFeedSnapshot {
  readonly id: string;
  readonly feedName: string;
  readonly feedType: ExternalThreatFeedType;
  readonly updateFrequency: number;
}

/**
 * Entidad de dominio ThreatIndicator
 * Representa un indicador de amenaza con sus reglas de negocio específicas
 * 
 * APLICACIÓN DE PRINCIPIOS:
 * ✅ Value Objects para validación y encapsulación
 * ✅ Inmutabilidad donde corresponde
 * ✅ DomainError para manejo robusto de errores
 * ✅ Constantes de dominio para magic numbers
 * ✅ Separación clara entre creación y reconstitución
 */
export class ThreatIndicatorEntity {
  
  constructor(
    private readonly _id: IdValue,
    private readonly _indicatorValue: ThreatIndicatorValueObject,
    private _confidence: ConfidenceValue,
    private readonly _source: ThreatIndicatorSource,
    private _threatLevel: ThreatLevel,
    private _description: string | undefined,
    private _tags: ThreatTagsValue,
    private readonly _firstSeenAt: Date,
    private _lastSeenAt: Date,
    private _expiresAt: Date | undefined,
    private _isActive: boolean,
    private readonly _createdAt: Date,
    private _updatedAt: Date
  ) {
    // Validaciones adicionales que no están en los Value Objects
    this.validateBusinessRules();
  }

  /**
   * Factory method para crear un nuevo ThreatIndicator
   */
  static create(data: CreateThreatIndicatorData): ThreatIndicatorEntity {
    const now = new Date();
    
    // Crear Value Objects con validación automática
    const id = IdValue.generate();
    const indicatorValue = ThreatIndicatorValueObject.create(data.type, data.value);
    const confidence = ConfidenceValue.create(data.confidence);
    const tags = ThreatTagsValue.create(data.tags || []);

    // Validar expiración si se proporciona
    let expiresAt = data.expiresAt;
    if (expiresAt && expiresAt <= now) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'expiresAt',
        reason: 'Expiration date must be in the future'
      });
    }

    return new ThreatIndicatorEntity(
      id,
      indicatorValue,
      confidence,
      data.source,
      data.threatLevel,
      data.description?.trim() || undefined,
      tags,
      now, // firstSeenAt
      now, // lastSeenAt
      expiresAt,
      DEFAULT_THREAT_INDICATOR_CONFIG.IS_ACTIVE,
      now, // createdAt
      now  // updatedAt
    );
  }

  /**
   * Factory method para crear desde snapshot (reconstitución)
   */
  static fromSnapshot(snapshot: ThreatIndicatorSnapshot): ThreatIndicatorEntity {
    // Validar que el snapshot tenga los datos mínimos requeridos
    if (!snapshot.id || !snapshot.type || !snapshot.value) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'snapshot',
        reason: 'Invalid snapshot: missing required fields'
      });
    }

    // Recrear Value Objects desde datos persistidos
    const id = new IdValue(snapshot.id);
    const indicatorValue = ThreatIndicatorValueObject.create(snapshot.type, snapshot.value);
    const confidence = ConfidenceValue.create(snapshot.confidence);
    const tags = ThreatTagsValue.create(snapshot.tags);

    return new ThreatIndicatorEntity(
      id,
      indicatorValue,
      confidence,
      snapshot.source,
      snapshot.threatLevel,
      snapshot.description,
      tags,
      snapshot.firstSeenAt,
      snapshot.lastSeenAt,
      snapshot.expiresAt,
      snapshot.isActive,
      snapshot.createdAt,
      snapshot.updatedAt
    );
  }

  /**
   * Factory method para crear desde datos de feed externo
   * Encapsula la lógica de negocio para procesar datos externos
   */
  static createFromExternalFeed(
    externalData: ExternalThreatIndicatorData,
    feedSnapshot: ExternalThreatFeedSnapshot
  ): ThreatIndicatorEntity {
    const now = new Date();

    // Mapear tipo de feed a tipo de indicador
    const indicatorType = ThreatIndicatorEntity.mapFeedTypeToIndicatorType(feedSnapshot.feedType);

    // Crear Value Objects con validación
    const id = IdValue.generate();
    const indicatorValue = ThreatIndicatorValueObject.create(indicatorType, externalData.value);
    const confidence = ConfidenceValue.create(externalData.confidence || 75);
    
    // Construir tags específicos para datos externos
    const tags = ThreatTagsValue.create([
      'external',
      feedSnapshot.feedName.toLowerCase().replace(/\s+/g, '_'),
      ...(externalData.tags || [])
    ]);

    // Calcular expiración basada en el feed
    const expiresAt = ThreatIndicatorEntity.calculateExpirationFromFeed(feedSnapshot, externalData);

    return new ThreatIndicatorEntity(
      id,
      indicatorValue,
      confidence,
      'external_feed',
      externalData.threatLevel || 'medium',
      externalData.description || `Indicator from ${feedSnapshot.feedName}`,
      tags,
      now, // firstSeenAt
      now, // lastSeenAt
      expiresAt,
      true, // isActive
      now, // createdAt
      now  // updatedAt
    );
  }

  // =====================
  // GETTERS (READ-ONLY ACCESS)
  // =====================

  get id(): string { return this._id.value; }
  get type(): ThreatIndicatorType { return this._indicatorValue.getType(); }
  get value(): string { return this._indicatorValue.value; }
  get confidence(): number { return this._confidence.value; }
  get confidenceValue(): ConfidenceValue { return this._confidence; }
  get source(): ThreatIndicatorSource { return this._source; }
  get threatLevel(): ThreatLevel { return this._threatLevel; }
  get description(): string | undefined { return this._description; }
  get tags(): readonly string[] { return this._tags.value; }
  get tagsValue(): ThreatTagsValue { return this._tags; }
  get firstSeenAt(): Date { return new Date(this._firstSeenAt); }
  get lastSeenAt(): Date { return new Date(this._lastSeenAt); }
  get expiresAt(): Date | undefined { return this._expiresAt ? new Date(this._expiresAt) : undefined; }
  get isActive(): boolean { return this._isActive; }
  get createdAt(): Date { return new Date(this._createdAt); }
  get updatedAt(): Date { return new Date(this._updatedAt); }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Actualiza el indicador con nuevos datos
   */
  update(data: UpdateThreatIndicatorData): void {
    if (data.confidence !== undefined) {
      this._confidence = ConfidenceValue.create(data.confidence);
    }

    if (data.threatLevel !== undefined) {
      this._threatLevel = data.threatLevel;
    }

    if (data.description !== undefined) {
      this._description = data.description.trim() || undefined;
    }

    if (data.tags !== undefined) {
      this._tags = ThreatTagsValue.create(data.tags);
    }

    if (data.expiresAt !== undefined) {
      if (data.expiresAt <= new Date()) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'expiresAt',
          reason: 'Expiration date must be in the future'
        });
      }
      this._expiresAt = data.expiresAt;
    }

    if (data.isActive !== undefined) {
      this._isActive = data.isActive;
    }

    this._updatedAt = new Date();
  }

  /**
   * Mergea este indicador con datos de un feed externo
   * Aplica lógica de negocio para combinar información de múltiples fuentes
   */
  mergeWithExternalData(externalIndicator: ThreatIndicatorEntity): void {
    // Usar el nivel de confianza más alto
    const higherConfidence = Math.max(this._confidence.value, externalIndicator.confidence);
    this._confidence = ConfidenceValue.create(higherConfidence);

    // Usar el nivel de amenaza más alto
    this._threatLevel = ThreatIndicatorEntity.getHigherThreatLevel(this._threatLevel, externalIndicator.threatLevel);

    // Combinar tags (sin duplicados)
    const combinedTags = [...new Set([...this._tags.value, ...externalIndicator.tags])];
    this._tags = ThreatTagsValue.create(combinedTags);

    // Actualizar última observación
    this._lastSeenAt = new Date();
    this._updatedAt = new Date();
  }

  /**
   * Registra una nueva observación del indicador
   */
  recordSighting(): void {
    this._lastSeenAt = new Date();
    this._updatedAt = new Date();
  }

  /**
   * Incrementa la confianza basándose en nueva evidencia
   */
  increaseConfidence(amount: number = THREAT_INDICATOR_CONSTANTS.CONFIDENCE.CONFIDENCE_BOOST_AMOUNT): void {
    this._confidence = this._confidence.increase(amount);
    this._updatedAt = new Date();
  }

  /**
   * Disminuye la confianza por falsos positivos
   */
  decreaseConfidence(amount: number = THREAT_INDICATOR_CONSTANTS.CONFIDENCE.CONFIDENCE_PENALTY_AMOUNT): void {
    this._confidence = this._confidence.decrease(amount);
    this._updatedAt = new Date();
  }

  /**
   * Desactiva el indicador
   */
  deactivate(): void {
    this._isActive = false;
    this._updatedAt = new Date();
  }

  /**
   * Reactiva el indicador
   */
  reactivate(): void {
    this._isActive = true;
    this._updatedAt = new Date();
  }

  /**
   * Añade tags al indicador usando el Value Object
   */
  addTags(newTags: string[]): void {
    this._tags = this._tags.addTags(newTags);
    this._updatedAt = new Date();
  }

  /**
   * Remueve tags del indicador usando el Value Object
   */
  removeTags(tagsToRemove: string[]): void {
    this._tags = this._tags.removeTags(tagsToRemove);
    this._updatedAt = new Date();
  }

  // =====================
  // REGLAS DE NEGOCIO
  // =====================

  /**
   * Verifica si el indicador ha expirado
   */
  isExpired(): boolean {
    if (!this._expiresAt) return false;
    return new Date() > this._expiresAt;
  }

  /**
   * Verifica si el indicador es efectivo (activo y no expirado)
   */
  isEffective(): boolean {
    return this._isActive && !this.isExpired();
  }

  /**
   * Verifica si el indicador tiene alta confianza
   */
  isHighConfidence(): boolean {
    return this._confidence.isHigh();
  }

  /**
   * Verifica si el indicador es crítico
   */
  isCritical(): boolean {
    return this._threatLevel === 'critical' && this.isHighConfidence();
  }

  /**
   * Calcula la edad del indicador en días
   */
  getAgeInDays(): number {
    const now = new Date();
    const diffMs = now.getTime() - this._firstSeenAt.getTime();
    return Math.floor(diffMs / (1000 * 60 * 60 * 24));
  }

  /**
   * Calcula los días desde la última observación
   */
  getDaysSinceLastSeen(): number {
    const now = new Date();
    const diffMs = now.getTime() - this._lastSeenAt.getTime();
    return Math.floor(diffMs / (1000 * 60 * 60 * 24));
  }

  /**
   * Verifica si el indicador necesita verificación (viejo o sin actividad)
   */
  needsVerification(): boolean {
    return this.getDaysSinceLastSeen() > THREAT_INDICATOR_CONSTANTS.LIFECYCLE.MAX_DAYS_SINCE_LAST_SEEN || 
           this.getAgeInDays() > THREAT_INDICATOR_CONSTANTS.LIFECYCLE.MAX_AGE_IN_DAYS;
  }

  /**
   * Verifica si el indicador contiene tags específicos
   */
  hasTag(tag: string): boolean {
    return this._tags.contains(tag);
  }

  /**
   * Verifica si el indicador contiene alguno de los tags especificados
   */
  hasAnyTag(tags: string[]): boolean {
    return this._tags.containsAny(tags);
  }

  /**
   * Obtiene el nivel de confianza como string
   */
  getConfidenceLevel(): 'low' | 'medium' | 'high' {
    return this._confidence.getLevel();
  }

  // =====================
  // VALIDACIONES DE DOMINIO
  // =====================

  /**
   * Valida reglas de negocio específicas de la entidad
   */
  private validateBusinessRules(): void {
    // Las validaciones principales están en los Value Objects
    // Aquí solo validaciones de reglas de negocio complejas
    
    if (this._expiresAt && this._expiresAt <= this._createdAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'expiresAt',
        reason: 'Expiration date must be after creation date'
      });
    }

    if (this._lastSeenAt < this._firstSeenAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'lastSeenAt',
        reason: 'Last seen date cannot be before first seen date'
      });
    }

    if (this._updatedAt < this._createdAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updatedAt',
        reason: 'Updated date cannot be before creation date'
      });
    }
  }

  // =====================
  // MÉTODOS ESTÁTICOS DE UTILIDAD
  // =====================

  /**
   * Mapea tipo de feed externo a tipo de indicador
   */
  static mapFeedTypeToIndicatorType(feedType: ExternalThreatFeedType): ThreatIndicatorType {
    const mapping: Record<ExternalThreatFeedType, ThreatIndicatorType> = {
      'ip_reputation': 'ip',
      'malware_hash': 'hash',
      'domain_blacklist': 'domain',
      'url_blacklist': 'url',
      'email_blacklist': 'email'
    };
    
    return mapping[feedType] || 'pattern';
  }

  /**
   * Calcula la fecha de expiración para un indicador basado en el feed
   */
  static calculateExpirationFromFeed(
    feedSnapshot: ExternalThreatFeedSnapshot, 
    externalData: ExternalThreatIndicatorData
  ): Date | undefined {
    // Si el dato externo tiene expiración, usarla
    if (externalData.expiresAt) {
      return new Date(externalData.expiresAt);
    }

    // Si no, calcular basado en la frecuencia del feed
    const expirationDays = Math.max(7, Math.ceil(feedSnapshot.updateFrequency / (24 * 60 * 60))); // Mínimo 7 días
    const expiration = new Date();
    expiration.setDate(expiration.getDate() + expirationDays);
    
    return expiration;
  }

  /**
   * Obtiene el nivel de amenaza más alto entre dos niveles
   */
  static getHigherThreatLevel(level1: ThreatLevel, level2: ThreatLevel): ThreatLevel {
    const weights = { low: 1, medium: 2, high: 3, critical: 4 };
    return weights[level1] > weights[level2] ? level1 : level2;
  }

  // =====================
  // SERIALIZACIÓN
  // =====================

  toSnapshot(): ThreatIndicatorSnapshot {
    return {
      id: this._id.value,
      type: this._indicatorValue.getType(),
      value: this._indicatorValue.value,
      confidence: this._confidence.value,
      source: this._source,
      threatLevel: this._threatLevel,
      description: this._description,
      tags: this._tags.toArray(),
      firstSeenAt: new Date(this._firstSeenAt),
      lastSeenAt: new Date(this._lastSeenAt),
      expiresAt: this._expiresAt ? new Date(this._expiresAt) : undefined,
      isActive: this._isActive,
      createdAt: new Date(this._createdAt),
      updatedAt: new Date(this._updatedAt),
    };
  }

  equals(other: ThreatIndicatorEntity): boolean {
    return this._id.equals(other._id);
  }

  toString(): string {
    return `ThreatIndicator[${this._indicatorValue.getType()}:${this._indicatorValue.value}]`;
  }
}
