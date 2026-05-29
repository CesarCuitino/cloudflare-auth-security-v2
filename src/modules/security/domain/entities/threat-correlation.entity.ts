/**
 * 🛡️ SECURITY MODULE - THREAT CORRELATION ENTITY (DOMAIN LAYER)
 * Entidad de dominio para correlaciones entre eventos de seguridad
 * 
 * RESPONSABILIDADES DEL DOMINIO:
 * ✅ Representar correlaciones entre eventos de seguridad
 * ✅ Implementar lógica de validación de correlaciones
 * ✅ Gestionar niveles de confianza y fortaleza de correlaciones
 * ✅ Validar métodos de análisis aplicados
 * ✅ Controlar proceso de validación manual/automática
 * ✅ Usar Value Objects para validación y encapsulación
 * ✅ Aplicar principios de inmutabilidad donde corresponde
 * ✅ Usar DomainError para manejo de errores
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { 
  ConfidenceValue,
  CorrelationStrengthValue,
  CorrelationMetadataValue
} from '../value-objects';
import { 
  THREAT_CORRELATION_CONSTANTS,
  DEFAULT_THREAT_CORRELATION_CONFIG,
} from '../constants/threat-correlation.constants';
import type { 
  ThreatCorrelationType, 
  ThreatCorrelationStrength, 
  ThreatCorrelationPriority 
} from '../types';

export interface ThreatCorrelationSnapshot {
  readonly id: string;
  readonly correlationType: ThreatCorrelationType;
  readonly sourceEventId: string;
  readonly targetEventId: string;
  readonly attackPatternId?: string;
  readonly confidence: number; // 0-100
  readonly strength: ThreatCorrelationStrength;
  readonly metadata?: Record<string, any>;
  readonly analysisMethod?: string;
  readonly isValidated: boolean;
  readonly validatedBy?: string;
  readonly createdAt: Date;
}

export interface CreateThreatCorrelationData {
  readonly correlationType: ThreatCorrelationType;
  readonly sourceEventId: string;
  readonly targetEventId: string;
  readonly attackPatternId?: string;
  readonly confidence: number;
  readonly strength?: ThreatCorrelationStrength;
  readonly metadata?: Record<string, any>;
  readonly analysisMethod?: string;
}

export interface UpdateThreatCorrelationData {
  readonly confidence?: number;
  readonly strength?: ThreatCorrelationStrength;
  readonly metadata?: Record<string, any>;
  readonly analysisMethod?: string;
  readonly isValidated?: boolean;
  readonly validatedBy?: string;
}

/**
 * Entidad de dominio ThreatCorrelation
 * Representa una correlación entre eventos de seguridad con sus reglas de negocio
 * 
 * APLICACIÓN DE PRINCIPIOS:
 * ✅ Value Objects para validación y encapsulación
 * ✅ Inmutabilidad donde corresponde
 * ✅ DomainError para manejo robusto de errores
 * ✅ Constantes de dominio para magic numbers
 * ✅ Separación clara entre creación y reconstitución
 */
export class ThreatCorrelationEntity {
  
  constructor(
    private readonly _id: IdValue,
    private readonly _correlationType: ThreatCorrelationType,
    private readonly _sourceEventId: IdValue,
    private readonly _targetEventId: IdValue,
    private readonly _attackPatternId: IdValue | undefined,
    private _confidence: ConfidenceValue,
    private _strength: CorrelationStrengthValue,
    private _metadata: CorrelationMetadataValue,
    private _analysisMethod: string | undefined,
    private _isValidated: boolean,
    private _validatedBy: IdValue | undefined,
    private readonly _createdAt: Date
  ) {
    // Validaciones adicionales que no están en los Value Objects
    this.validateBusinessRules();
  }

  /**
   * Factory method para crear una nueva ThreatCorrelation
   */
  static create(data: CreateThreatCorrelationData): ThreatCorrelationEntity {
    const now = new Date();
    
    // Crear Value Objects con validación automática
    const id = IdValue.generate();
    const sourceEventId = new IdValue(data.sourceEventId);
    const targetEventId = new IdValue(data.targetEventId);
    const attackPatternId = data.attackPatternId ? new IdValue(data.attackPatternId) : undefined;
    const confidence = ConfidenceValue.create(data.confidence);
    const metadata = CorrelationMetadataValue.create(data.metadata || {});

    // Calcular strength automáticamente si no se proporciona
    const strength = data.strength 
      ? CorrelationStrengthValue.create(data.strength)
      : CorrelationStrengthValue.fromConfidence(data.confidence);

    // Validar método de análisis si se proporciona
    let analysisMethod = data.analysisMethod?.trim();
    if (analysisMethod) {
      ThreatCorrelationEntity.validateAnalysisMethod(analysisMethod);
    } else {
      analysisMethod = undefined;
    }

    return new ThreatCorrelationEntity(
      id,
      data.correlationType,
      sourceEventId,
      targetEventId,
      attackPatternId,
      confidence,
      strength,
      metadata,
      analysisMethod,
      DEFAULT_THREAT_CORRELATION_CONFIG.IS_VALIDATED,
      undefined, // validatedBy
      now // createdAt
    );
  }

  /**
   * Factory method para crear desde snapshot (reconstitución)
   */
  static fromSnapshot(snapshot: ThreatCorrelationSnapshot): ThreatCorrelationEntity {
    // Validar que el snapshot tenga los datos mínimos requeridos
    if (!snapshot.id || !snapshot.sourceEventId || !snapshot.targetEventId) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'snapshot',
        reason: 'Invalid snapshot: missing required fields'
      });
    }

    // Recrear Value Objects desde datos persistidos
    const id = new IdValue(snapshot.id);
    const sourceEventId = new IdValue(snapshot.sourceEventId);
    const targetEventId = new IdValue(snapshot.targetEventId);
    const attackPatternId = snapshot.attackPatternId ? new IdValue(snapshot.attackPatternId) : undefined;
    const confidence = ConfidenceValue.create(snapshot.confidence);
    const strength = CorrelationStrengthValue.create(snapshot.strength);
    const metadata = CorrelationMetadataValue.create(snapshot.metadata || {});
    const validatedBy = snapshot.validatedBy ? new IdValue(snapshot.validatedBy) : undefined;

    return new ThreatCorrelationEntity(
      id,
      snapshot.correlationType,
      sourceEventId,
      targetEventId,
      attackPatternId,
      confidence,
      strength,
      metadata,
      snapshot.analysisMethod,
      snapshot.isValidated,
      validatedBy,
      snapshot.createdAt
    );
  }

  // =====================
  // GETTERS (READ-ONLY ACCESS)
  // =====================

  get id(): string { return this._id.value; }
  get correlationType(): ThreatCorrelationType { return this._correlationType; }
  get sourceEventId(): string { return this._sourceEventId.value; }
  get targetEventId(): string { return this._targetEventId.value; }
  get attackPatternId(): string | undefined { return this._attackPatternId?.value; }
  get confidence(): number { return this._confidence.value; }
  get confidenceValue(): ConfidenceValue { return this._confidence; }
  get strength(): ThreatCorrelationStrength { return this._strength.value; }
  get strengthValue(): CorrelationStrengthValue { return this._strength; }
  get metadata(): Record<string, any> | undefined { 
    return this._metadata.isEmpty() ? undefined : this._metadata.toPlainObject(); 
  }
  get metadataValue(): CorrelationMetadataValue { return this._metadata; }
  get analysisMethod(): string | undefined { return this._analysisMethod; }
  get isValidated(): boolean { return this._isValidated; }
  get validatedBy(): string | undefined { return this._validatedBy?.value; }
  get createdAt(): Date { return new Date(this._createdAt); }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Actualiza la correlación con nuevos datos
   */
  update(data: UpdateThreatCorrelationData): void {
    if (data.confidence !== undefined) {
      this._confidence = ConfidenceValue.create(data.confidence);

      // Recalcular strength si cambió la confianza y no se proporciona una nueva
      if (data.strength === undefined) {
        this._strength = CorrelationStrengthValue.fromConfidence(data.confidence);
      }
    }

    if (data.strength !== undefined) {
      this._strength = CorrelationStrengthValue.create(data.strength);
    }

    if (data.metadata !== undefined) {
      this._metadata = CorrelationMetadataValue.create(data.metadata || {});
    }

    if (data.analysisMethod !== undefined) {
      if (data.analysisMethod.trim().length > 0) {
        ThreatCorrelationEntity.validateAnalysisMethod(data.analysisMethod);
        this._analysisMethod = data.analysisMethod.trim();
      } else {
        this._analysisMethod = undefined;
      }
    }

    if (data.isValidated !== undefined) {
      this._isValidated = data.isValidated;
    }

    if (data.validatedBy !== undefined) {
      this._validatedBy = new IdValue(data.validatedBy);
    }
  }

  /**
   * Valida la correlación manualmente
   */
  validate(validatorId: string): void {
    if (!validatorId || validatorId.trim().length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'validatorId',
        reason: 'Validator ID cannot be empty'
      });
    }

    this._isValidated = true;
    this._validatedBy = new IdValue(validatorId.trim());
  }

  /**
   * Invalida la correlación (marca como falso positivo)
   */
  invalidate(validatorId: string): void {
    if (!validatorId || validatorId.trim().length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'validatorId',
        reason: 'Validator ID cannot be empty'
      });
    }

    this._isValidated = false;
    this._validatedBy = new IdValue(validatorId.trim());
    
    // Reducir confianza automáticamente para falsos positivos
    this._confidence = this._confidence.decrease(THREAT_CORRELATION_CONSTANTS.ADJUSTMENTS.FALSE_POSITIVE_PENALTY);
    this._strength = CorrelationStrengthValue.fromConfidence(this._confidence.value);
  }

  /**
   * Incrementa la confianza basándose en nueva evidencia
   */
  increaseConfidence(
    amount: number = THREAT_CORRELATION_CONSTANTS.ADJUSTMENTS.EVIDENCE_BOOST, 
    reason?: string
  ): void {
    this._confidence = this._confidence.increase(amount);
    this._strength = CorrelationStrengthValue.fromConfidence(this._confidence.value);

    // Agregar razón al metadata si se proporciona
    if (reason) {
      this.addMetadata('confidence_increase_reason', reason);
    }
  }

  /**
   * Disminuye la confianza por evidencia contradictoria
   */
  decreaseConfidence(
    amount: number = THREAT_CORRELATION_CONSTANTS.ADJUSTMENTS.CONTRADICTION_PENALTY, 
    reason?: string
  ): void {
    this._confidence = this._confidence.decrease(amount);
    this._strength = CorrelationStrengthValue.fromConfidence(this._confidence.value);

    // Agregar razón al metadata si se proporciona
    if (reason) {
      this.addMetadata('confidence_decrease_reason', reason);
    }
  }

  /**
   * Añade o actualiza metadata usando el Value Object
   */
  addMetadata(key: string, value: any): void {
    this._metadata = this._metadata.set(key, value);
  }

  /**
   * Remueve metadata usando el Value Object
   */
  removeMetadata(key: string): void {
    this._metadata = this._metadata.remove(key);
  }

  /**
   * Establece el método de análisis utilizado
   */
  setAnalysisMethod(method: string): void {
    ThreatCorrelationEntity.validateAnalysisMethod(method);
    this._analysisMethod = method.trim();
  }

  // =====================
  // REGLAS DE NEGOCIO
  // =====================

  /**
   * Verifica si la correlación es significativa (alta confianza)
   */
  isSignificant(): boolean {
    return this._confidence.value >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.SIGNIFICANT_THRESHOLD && 
           !this._strength.isWeak();
  }

  /**
   * Verifica si la correlación es crítica (requiere atención inmediata)
   */
  isCritical(): boolean {
    return this._strength.isCritical() || 
           (this._confidence.value >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.CRITICAL_THRESHOLD && this._isValidated);
  }

  /**
   * Verifica si la correlación necesita validación manual
   */
  needsValidation(): boolean {
    return !this._isValidated && this.isSignificant();
  }

  /**
   * Verifica si la correlación es temporal (eventos cercanos en tiempo)
   */
  isTemporal(): boolean {
    return this._correlationType === 'temporal';
  }

  /**
   * Verifica si la correlación es espacial (misma IP, red, etc.)
   */
  isSpatial(): boolean {
    return this._correlationType === 'spatial';
  }

  /**
   * Verifica si la correlación es de comportamiento
   */
  isBehavioral(): boolean {
    return this._correlationType === 'behavioral';
  }

  /**
   * Verifica si está basada en patrones de ataque
   */
  isPatternBased(): boolean {
    return this._correlationType === 'pattern_based';
  }

  /**
   * Verifica si está basada en indicadores de amenaza
   */
  isIndicatorBased(): boolean {
    return this._correlationType === 'indicator_based';
  }

  /**
   * Verifica si tiene un patrón de ataque asociado
   */
  hasAttackPattern(): boolean {
    return this._attackPatternId !== undefined;
  }

  /**
   * Calcula la edad de la correlación en horas
   */
  getAgeInHours(): number {
    const now = new Date();
    const diffMs = now.getTime() - this._createdAt.getTime();
    return Math.floor(diffMs / (1000 * 60 * 60));
  }

  /**
   * Verifica si la correlación es reciente
   */
  isRecent(): boolean {
    return this.getAgeInHours() < THREAT_CORRELATION_CONSTANTS.TIME_LIMITS.RECENT_HOURS;
  }

  /**
   * Verifica si la correlación está obsoleta
   */
  isStale(): boolean {
    return this.getAgeInHours() > THREAT_CORRELATION_CONSTANTS.TIME_LIMITS.STALE_HOURS;
  }

  /**
   * Obtiene el nivel de prioridad basado en strength y validación
   */
  getPriorityLevel(): ThreatCorrelationPriority {
    if (this._strength.isCritical() || 
        (this._confidence.value >= THREAT_CORRELATION_CONSTANTS.VALIDATION.HIGH_PRIORITY_THRESHOLD && this._isValidated)) {
      return 'critical';
    }
    
    if (this._strength.isStrong() || 
        (this._confidence.value >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.HIGH_THRESHOLD && this._isValidated)) {
      return 'high';
    }
    
    if (this._strength.isMedium() || 
        this._confidence.value >= THREAT_CORRELATION_CONSTANTS.CONFIDENCE.MEDIUM_THRESHOLD) {
      return 'medium';
    }
    
    return 'low';
  }

  /**
   * Verifica si tiene metadata específica
   */
  hasMetadata(key: string): boolean {
    return this._metadata.has(key);
  }

  /**
   * Obtiene valor de metadata específico
   */
  getMetadata(key: string): any {
    return this._metadata.get(key);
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
    // Validar que source y target no sean iguales
    if (this._sourceEventId.equals(this._targetEventId)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'eventIds',
        reason: 'Source and target event IDs cannot be the same'
      });
    }

    // Validar coherencia temporal (las correlaciones no pueden ser del futuro)
    if (this._createdAt > new Date()) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'createdAt',
        reason: 'Creation date cannot be in the future'
      });
    }
  }

  private static validateAnalysisMethod(method: string): void {
    if (!method || typeof method !== 'string') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'analysisMethod',
        reason: 'Analysis method must be a non-empty string'
      });
    }

    const trimmed = method.trim();
    if (trimmed.length < THREAT_CORRELATION_CONSTANTS.ANALYSIS_METHOD.MIN_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'analysisMethod',
        reason: `Analysis method must be at least ${THREAT_CORRELATION_CONSTANTS.ANALYSIS_METHOD.MIN_LENGTH} characters`,
        value: trimmed.length
      });
    }

    if (trimmed.length > THREAT_CORRELATION_CONSTANTS.ANALYSIS_METHOD.MAX_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'analysisMethod',
        reason: `Analysis method cannot exceed ${THREAT_CORRELATION_CONSTANTS.ANALYSIS_METHOD.MAX_LENGTH} characters`,
        value: trimmed.length
      });
    }
  }

  // =====================
  // SERIALIZACIÓN
  // =====================

  toSnapshot(): ThreatCorrelationSnapshot {
    return {
      id: this._id.value,
      correlationType: this._correlationType,
      sourceEventId: this._sourceEventId.value,
      targetEventId: this._targetEventId.value,
      attackPatternId: this._attackPatternId?.value,
      confidence: this._confidence.value,
      strength: this._strength.value,
      metadata: this._metadata.isEmpty() ? undefined : this._metadata.toPlainObject(),
      analysisMethod: this._analysisMethod,
      isValidated: this._isValidated,
      validatedBy: this._validatedBy?.value,
      createdAt: new Date(this._createdAt),
    };
  }

  equals(other: ThreatCorrelationEntity): boolean {
    return this._id.equals(other._id);
  }

  toString(): string {
    return `ThreatCorrelation[${this._correlationType}:${this._sourceEventId.value}->${this._targetEventId.value}]`;
  }
}
