/**
 * 🛡️ SECURITY MODULE - EXTERNAL THREAT FEED ENTITY (DOMAIN LAYER)
 * Entidad de dominio para feeds externos de threat intelligence
 * 
 * RESPONSABILIDADES DEL DOMINIO:
 * ✅ Gestionar configuración de feeds externos de IOCs
 * ✅ Controlar ciclo de vida de actualizaciones de feeds
 * ✅ Validar configuración según reglas de negocio
 * ✅ Implementar lógica de retry y manejo de errores
 * ✅ Gestionar estado de sincronización con fuentes externas
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { EXTERNAL_THREAT_FEED_CONSTANTS } from '../constants/external-threat-feed.constants';
import { FeedConfigurationValue } from '../value-objects/feed-configuration.value-object';
import { FeedStatusValue } from '../value-objects/feed-status.value-object';
import type { ExternalThreatFeedType, ExternalThreatFeedStatus, FeedEffectivenessLevel, FeedLifecycleStage, ThreatIndicatorType } from '../types';

export interface ExternalThreatFeedSnapshot {
  readonly id: string;
  readonly feedName: string;
  readonly feedType: ExternalThreatFeedType;
  readonly feedUrl?: string;
  readonly apiKey?: string; // Encriptada
  readonly updateFrequency: number; // Segundos entre actualizaciones
  readonly lastUpdateAt?: Date;
  readonly lastSuccessAt?: Date;
  readonly status: ExternalThreatFeedStatus;
  readonly errorMessage?: string;
  readonly recordCount: number;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface CreateExternalThreatFeedData {
  readonly feedName: string;
  readonly feedType: ExternalThreatFeedType;
  readonly feedUrl?: string;
  readonly apiKey?: string;
  readonly updateFrequency?: number;
}

export interface UpdateExternalThreatFeedData {
  readonly feedName?: string;
  readonly feedUrl?: string;
  readonly apiKey?: string;
  readonly updateFrequency?: number;
  readonly status?: ExternalThreatFeedStatus;
  readonly errorMessage?: string;
}

/**
 * Entidad de dominio ExternalThreatFeed
 * Representa un feed externo de threat intelligence con sus reglas de negocio
 */
export class ExternalThreatFeedEntity {
  
  constructor(
    private readonly _id: IdValue,
    private _configuration: FeedConfigurationValue,
    private _status: FeedStatusValue,
    private _updatedAt: Date
  ) {
    this.validateInvariants();
  }

  /**
   * Factory method para crear un nuevo ExternalThreatFeed
   */
  static create(data: CreateExternalThreatFeedData): ExternalThreatFeedEntity {
    const now = new Date();
    const id = IdValue.generate();

    // Crear Value Objects con validación integrada
    const configuration = FeedConfigurationValue.create(
      data.feedName,
      data.feedType,
      data.updateFrequency || EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.DEFAULT_FREQUENCY_SECONDS,
      data.feedUrl,
      data.apiKey
    );

    const status = FeedStatusValue.createInitial();

    return new ExternalThreatFeedEntity(
      id,
      configuration,
      status,
      now
    );
  }

  /**
   * Factory method para crear desde snapshot
   */
  static fromSnapshot(snapshot: ExternalThreatFeedSnapshot): ExternalThreatFeedEntity {
    const id = new IdValue(snapshot.id);
    
    const configuration = FeedConfigurationValue.create(
      snapshot.feedName,
      snapshot.feedType,
      snapshot.updateFrequency,
      snapshot.feedUrl,
      snapshot.apiKey
    );

    const status = FeedStatusValue.create(
      snapshot.status,
      snapshot.recordCount,
      snapshot.createdAt,
      snapshot.lastUpdateAt,
      snapshot.lastSuccessAt,
      snapshot.errorMessage
    );

    return new ExternalThreatFeedEntity(
      id,
      configuration,
      status,
      snapshot.updatedAt
    );
  }

  /**
   * Factory method para crear feed activo con datos
   */
  static createActive(
    feedName: string,
    feedType: ExternalThreatFeedType,
    recordCount: number,
    feedUrl?: string,
    apiKey?: string
  ): ExternalThreatFeedEntity {
    const configuration = FeedConfigurationValue.create(feedName, feedType, undefined, feedUrl, apiKey);
    const status = FeedStatusValue.createActive(recordCount, new Date());
    
    return new ExternalThreatFeedEntity(
      IdValue.generate(),
      configuration,
      status,
      new Date()
    );
  }

  // =====================
  // GETTERS (READ-ONLY ACCESS)
  // =====================

  get id(): string { 
    return this._id.value; 
  }
  
  get feedName(): string { 
    return this._configuration.getFeedName(); 
  }
  
  get feedType(): ExternalThreatFeedType { 
    return this._configuration.getFeedType(); 
  }
  
  get feedUrl(): string | undefined { 
    return this._configuration.getFeedUrl(); 
  }
  
  get apiKey(): string | undefined { 
    return this._configuration.getApiKey(); 
  }
  
  get updateFrequency(): number { 
    return this._configuration.getUpdateFrequency(); 
  }
  
  get lastUpdateAt(): Date | undefined { 
    return this._status.getLastUpdateAt(); 
  }
  
  get lastSuccessAt(): Date | undefined { 
    return this._status.getLastSuccessAt(); 
  }
  
  get status(): ExternalThreatFeedStatus { 
    return this._status.getStatus(); 
  }
  
  get errorMessage(): string | undefined { 
    return this._status.getErrorMessage(); 
  }
  
  get recordCount(): number { 
    return this._status.getRecordCount(); 
  }
  
  get createdAt(): Date { 
    return this._status.getCreatedAt(); 
  }
  
  get updatedAt(): Date { 
    return new Date(this._updatedAt); 
  }

  get configuration(): FeedConfigurationValue {
    return this._configuration;
  }

  get feedStatus(): FeedStatusValue {
    return this._status;
  }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Actualiza la configuración del feed
   */
  update(data: UpdateExternalThreatFeedData): void {
    let newConfiguration = this._configuration;

    if (data.feedName !== undefined) {
      newConfiguration = newConfiguration.withNewName(data.feedName);
    }

    if (data.feedUrl !== undefined) {
      newConfiguration = newConfiguration.withNewUrl(data.feedUrl);
    }

    if (data.apiKey !== undefined) {
      newConfiguration = newConfiguration.withNewApiKey(data.apiKey);
    }

    if (data.updateFrequency !== undefined) {
      newConfiguration = newConfiguration.withNewFrequency(data.updateFrequency);
    }

    // Actualizar configuración
    this._configuration = newConfiguration;

    // Actualizar estado si se especifica
    if (data.status !== undefined) {
      this._status = FeedStatusValue.create(
        data.status,
        this._status.getRecordCount(),
        this._status.getCreatedAt(),
        this._status.getLastUpdateAt(),
        this._status.getLastSuccessAt(),
        data.errorMessage
      );
    }

    this._updatedAt = new Date();
    this.validateInvariants();
  }

  /**
   * Marca el inicio de una actualización
   */
  startUpdate(): void {
    this._status = this._status.markUpdateStarted();
    this._updatedAt = new Date();
  }

  /**
   * Marca una actualización como exitosa
   */
  markUpdateSuccess(recordCount: number): void {
    ExternalThreatFeedEntity.validateRecordCount(recordCount);
    
    this._status = this._status.markUpdateSuccess(recordCount);
    this._updatedAt = new Date();
  }

  /**
   * Marca una actualización como fallida
   */
  markUpdateFailure(errorMessage: string): void {
    if (!errorMessage || errorMessage.trim().length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'errorMessage',
        reason: 'Error message cannot be empty',
        value: errorMessage
      });
    }

    this._status = this._status.markUpdateFailure(errorMessage);
    this._updatedAt = new Date();
  }

  /**
   * Activa el feed
   */
  activate(): void {
    this._status = this._status.activate();
    this._updatedAt = new Date();
  }

  /**
   * Desactiva el feed
   */
  disable(): void {
    this._status = this._status.disable();
    this._updatedAt = new Date();
  }

  /**
   * Limpia el error y permite reintentos
   */
  clearError(): void {
    const newStatus = this._status.clearError();
    if (!this._status.equals(newStatus)) {
      this._status = newStatus;
      this._updatedAt = new Date();
    }
  }

  /**
   * Incrementa el contador de registros
   */
  incrementRecordCount(additionalRecords: number): void {
    if (additionalRecords < 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'additionalRecords',
        reason: 'Additional records cannot be negative',
        value: additionalRecords
      });
    }

    this._status = this._status.incrementRecordCount(additionalRecords);
    this._updatedAt = new Date();
  }

  /**
   * Resetea el contador de registros
   */
  resetRecordCount(): void {
    this._status = this._status.resetRecordCount();
    this._updatedAt = new Date();
  }

  // =====================
  // REGLAS DE NEGOCIO (delegadas a Value Objects)
  // =====================

  /**
   * Verifica si el feed necesita actualización
   */
  needsUpdate(): boolean {
    return this._status.needsUpdate(this._configuration.getUpdateFrequency());
  }

  /**
   * Verifica si el feed está operativo
   */
  isOperational(): boolean {
    return this._status.isOperational();
  }

  /**
   * Verifica si el feed tiene errores persistentes
   */
  hasRepeatedErrors(): boolean {
    return this._status.hasRepeatedErrors(this._configuration.getUpdateFrequency());
  }

  /**
   * Calcula la efectividad del feed (ratio de éxito)
   */
  calculateEffectiveness(): number {
    return this._status.calculateEffectiveness();
  }

  /**
   * Obtiene el nivel de efectividad
   */
  getEffectivenessLevel(): FeedEffectivenessLevel {
    return this._status.getEffectivenessLevel();
  }

  /**
   * Obtiene la etapa del ciclo de vida del feed
   */
  getLifecycleStage(): FeedLifecycleStage {
    return this._status.getLifecycleStage();
  }

  /**
   * Verifica si el feed requiere configuración adicional
   */
  requiresConfiguration(): boolean {
    return !this._configuration.isComplete();
  }

  /**
   * Verifica si el feed soporta streaming
   */
  supportsStreaming(): boolean {
    return this._configuration.supportsStreaming();
  }

  /**
   * Verifica si el feed tiene alta frecuencia de actualización
   */
  isHighFrequency(): boolean {
    return this._configuration.isHighFrequency();
  }

  /**
   * Obtiene el próximo tiempo de actualización
   */
  getNextUpdateTime(): Date | null {
    return this._status.getNextUpdateTime(this._configuration.getUpdateFrequency());
  }

  /**
   * Calcula la antigüedad del feed en días
   */
  getAgeInDays(): number {
    return this._status.getAgeInDays();
  }

  /**
   * Obtiene los días desde la última actualización exitosa
   */
  getDaysSinceLastSuccess(): number | null {
    return this._status.getDaysSinceLastSuccess();
  }

  /**
   * Obtiene el conteo esperado de registros para este tipo de feed
   */
  getExpectedRecordCount(): number {
    return this._configuration.getDefaultRecordCount();
  }

  /**
   * Verifica si el conteo actual está por debajo del esperado
   */
  isBelowExpectedRecordCount(): boolean {
    const expected = this.getExpectedRecordCount();
    const actual = this.recordCount;
    return actual < (expected * 0.1); // Menos del 10% del esperado
  }

  /**
   * Obtiene el tipo de indicador correspondiente a este feed
   */
  getIndicatorType(): ThreatIndicatorType {
    const mapping: Record<ExternalThreatFeedType, ThreatIndicatorType> = {
      'ip_reputation': 'ip',
      'malware_hash': 'hash',
      'domain_blacklist': 'domain',
      'url_blacklist': 'url',
      'email_blacklist': 'email'
    };
    
    return mapping[this._configuration.getFeedType()] || 'pattern';
  }

  /**
   * Calcula la fecha de expiración para indicadores de este feed
   */
  calculateIndicatorExpiration(externalData?: { expiresAt?: Date }): Date | undefined {
    // Si el dato externo tiene expiración específica, usarla
    if (externalData?.expiresAt) {
      return new Date(externalData.expiresAt);
    }

    // Calcular basado en la frecuencia de actualización del feed
    const updateFrequency = this._configuration.getUpdateFrequency();
    const expirationDays = Math.max(7, Math.ceil(updateFrequency / (24 * 60 * 60))); // Mínimo 7 días
    
    const expiration = new Date();
    expiration.setDate(expiration.getDate() + expirationDays);
    
    return expiration;
  }

  // =====================
  // VALIDACIONES DE DOMINIO
  // =====================

  private validateInvariants(): void {
    if (!this._id || !this._configuration || !this._status || !this._updatedAt) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'externalThreatFeedEntity',
        reason: 'All entity fields must be properly initialized'
      });
    }

    // Validar que el tipo de feed coincida entre configuración y valor interno
    if (this._configuration.getFeedType() !== this.feedType) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedTypeConsistency',
        reason: 'Configuration feed type must match entity feed type'
      });
    }

    // Validar fecha de actualización
    if (this._updatedAt > new Date()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updatedAt',
        reason: 'Update date cannot be in the future',
        value: this._updatedAt
      });
    }

    // Validar que updatedAt no sea anterior a createdAt
    if (this._updatedAt < this._status.getCreatedAt()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updatedAt',
        reason: 'Update date cannot be before creation date',
        value: { updatedAt: this._updatedAt, createdAt: this._status.getCreatedAt() }
      });
    }
  }

  private static validateRecordCount(recordCount: number): void {
    if (typeof recordCount !== 'number' || !Number.isInteger(recordCount)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: 'Record count must be a non-negative integer',
        value: recordCount
      });
    }

    if (recordCount < EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MIN_COUNT) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: 'Record count cannot be negative',
        value: recordCount
      });
    }

    if (recordCount > EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MAX_COUNT) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'recordCount',
        reason: `Record count cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.RECORD_COUNT_LIMITS.MAX_COUNT}`,
        value: recordCount
      });
    }
  }

  // =====================
  // SERIALIZACIÓN
  // =====================

  toSnapshot(): ExternalThreatFeedSnapshot {
    return {
      id: this._id.value,
      feedName: this._configuration.getFeedName(),
      feedType: this._configuration.getFeedType(),
      feedUrl: this._configuration.getFeedUrl(),
      apiKey: this._configuration.getApiKey(),
      updateFrequency: this._configuration.getUpdateFrequency(),
      lastUpdateAt: this._status.getLastUpdateAt(),
      lastSuccessAt: this._status.getLastSuccessAt(),
      status: this._status.getStatus(),
      errorMessage: this._status.getErrorMessage(),
      recordCount: this._status.getRecordCount(),
      createdAt: this._status.getCreatedAt(),
      updatedAt: new Date(this._updatedAt),
    };
  }

  equals(other: ExternalThreatFeedEntity): boolean {
    return this._id.equals(other._id);
  }

  toString(): string {
    return `ExternalThreatFeed[${this._configuration.getFeedType()}:${this._configuration.getFeedName()}:${this._status.getStatus()}]`;
  }
}
