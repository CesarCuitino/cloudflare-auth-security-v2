/**
 * 🛡️ SECURITY MODULE - FEED CONFIGURATION VALUE OBJECT
 * Value Object para la configuración de feeds externos de threat intelligence
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { 
  EXTERNAL_THREAT_FEED_CONSTANTS 
} from '../constants/external-threat-feed.constants';
import type { ExternalThreatFeedType } from '../types/external-threat-feed.types';

interface FeedConfigurationProps {
  readonly feedName: string;
  readonly feedType: ExternalThreatFeedType;
  readonly feedUrl?: string;
  readonly apiKey?: string;
  readonly updateFrequency: number;
}

export class FeedConfigurationValue extends ValueObject<FeedConfigurationProps> {

  constructor(
    feedName: string,
    feedType: ExternalThreatFeedType,
    updateFrequency: number,
    feedUrl?: string,
    apiKey?: string
  ) {
    const props = FeedConfigurationValue.validateAndCreate(
      feedName, 
      feedType, 
      updateFrequency, 
      feedUrl, 
      apiKey
    );
    super(props);
  }

  static create(
    feedName: string,
    feedType: ExternalThreatFeedType,
    updateFrequency: number = EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.DEFAULT_FREQUENCY_SECONDS,
    feedUrl?: string,
    apiKey?: string
  ): FeedConfigurationValue {
    return new FeedConfigurationValue(feedName, feedType, updateFrequency, feedUrl, apiKey);
  }

  // =====================
  // GETTERS
  // =====================

  getFeedName(): string {
    return this.value.feedName;
  }

  getFeedType(): ExternalThreatFeedType {
    return this.value.feedType;
  }

  getFeedUrl(): string | undefined {
    return this.value.feedUrl;
  }

  getApiKey(): string | undefined {
    return this.value.apiKey;
  }

  getUpdateFrequency(): number {
    return this.value.updateFrequency;
  }

  getUpdateFrequencyInMinutes(): number {
    return Math.floor(this.value.updateFrequency / 60);
  }

  getUpdateFrequencyInHours(): number {
    return Math.floor(this.value.updateFrequency / 3600);
  }

  // =====================
  // MÉTODOS DE NEGOCIO
  // =====================

  /**
   * Verifica si el feed requiere URL
   */
  requiresUrl(): boolean {
    return EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.REQUIRES_URL.includes(this.value.feedType);
  }

  /**
   * Verifica si el feed requiere API key
   */
  requiresApiKey(): boolean {
    return EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.REQUIRES_API_KEY.includes(this.value.feedType);
  }

  /**
   * Verifica si el feed soporta streaming
   */
  supportsStreaming(): boolean {
    return EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.SUPPORTS_STREAMING.includes(this.value.feedType);
  }

  /**
   * Verifica si la configuración está completa
   */
  isComplete(): boolean {
    if (this.requiresUrl() && !this.value.feedUrl) {
      return false;
    }
    
    if (this.requiresApiKey() && !this.value.apiKey) {
      return false;
    }
    
    return true;
  }

  /**
   * Obtiene el conteo esperado de registros por defecto para este tipo de feed
   */
  getDefaultRecordCount(): number {
    const defaultCounts = EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.DEFAULT_RECORD_COUNTS;
    return defaultCounts[this.value.feedType] || 1000;
  }

  /**
   * Verifica si la frecuencia es frecuente (menos de 1 hora)
   */
  isHighFrequency(): boolean {
    return this.value.updateFrequency < EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.HOURLY_FREQUENCY;
  }

  /**
   * Verifica si la frecuencia es baja (más de 1 día)
   */
  isLowFrequency(): boolean {
    return this.value.updateFrequency > EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.DAILY_FREQUENCY;
  }

  /**
   * Crea una nueva configuración con nombre actualizado
   */
  withNewName(newName: string): FeedConfigurationValue {
    return new FeedConfigurationValue(
      newName,
      this.value.feedType,
      this.value.updateFrequency,
      this.value.feedUrl,
      this.value.apiKey
    );
  }

  /**
   * Crea una nueva configuración con URL actualizada
   */
  withNewUrl(newUrl: string | undefined): FeedConfigurationValue {
    return new FeedConfigurationValue(
      this.value.feedName,
      this.value.feedType,
      this.value.updateFrequency,
      newUrl,
      this.value.apiKey
    );
  }

  /**
   * Crea una nueva configuración con API key actualizada
   */
  withNewApiKey(newApiKey: string | undefined): FeedConfigurationValue {
    return new FeedConfigurationValue(
      this.value.feedName,
      this.value.feedType,
      this.value.updateFrequency,
      this.value.feedUrl,
      newApiKey
    );
  }

  /**
   * Crea una nueva configuración con frecuencia actualizada
   */
  withNewFrequency(newFrequency: number): FeedConfigurationValue {
    return new FeedConfigurationValue(
      this.value.feedName,
      this.value.feedType,
      newFrequency,
      this.value.feedUrl,
      this.value.apiKey
    );
  }

  // =====================
  // VALIDACIONES
  // =====================

  private static validateAndCreate(
    feedName: string,
    feedType: ExternalThreatFeedType,
    updateFrequency: number,
    feedUrl?: string,
    apiKey?: string
  ): FeedConfigurationProps {
    
    // Validar nombre del feed
    this.validateFeedName(feedName);
    
    // Validar tipo de feed
    this.validateFeedType(feedType);
    
    // Validar frecuencia de actualización
    this.validateUpdateFrequency(updateFrequency);
    
    // Validar URL si se proporciona
    if (feedUrl !== undefined) {
      this.validateFeedUrl(feedUrl);
    }
    
    // Validar API key si se proporciona
    if (apiKey !== undefined) {
      this.validateApiKey(apiKey);
    }
    
    // Validar configuración completa
    this.validateFeedConfiguration(feedType, feedUrl, apiKey);

    return Object.freeze({
      feedName: feedName.trim(),
      feedType,
      feedUrl: feedUrl?.trim(),
      apiKey: apiKey?.trim(),
      updateFrequency
    });
  }

  private static validateFeedName(feedName: string): void {
    if (!feedName || typeof feedName !== 'string') {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedName',
        reason: 'Feed name must be a non-empty string'
      });
    }

    const trimmedName = feedName.trim();
    
    if (trimmedName.length < EXTERNAL_THREAT_FEED_CONSTANTS.NAME_VALIDATION.MIN_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedName',
        reason: 'Feed name cannot be empty after trimming'
      });
    }

    if (trimmedName.length > EXTERNAL_THREAT_FEED_CONSTANTS.NAME_VALIDATION.MAX_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedName',
        reason: `Feed name cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.NAME_VALIDATION.MAX_LENGTH} characters`,
        value: trimmedName.length
      });
    }

    if (!EXTERNAL_THREAT_FEED_CONSTANTS.NAME_VALIDATION.ALLOWED_PATTERN.test(trimmedName)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedName',
        reason: 'Feed name contains invalid characters. Only letters, numbers, spaces, hyphens, underscores, and dots are allowed',
        value: trimmedName
      });
    }
  }

  private static validateFeedType(feedType: ExternalThreatFeedType): void {
    const validTypes: ExternalThreatFeedType[] = [
      'ip_reputation', 
      'malware_hash', 
      'domain_blacklist', 
      'url_blacklist', 
      'email_blacklist'
    ];
    
    if (!validTypes.includes(feedType)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedType',
        reason: `Invalid feed type. Must be one of: ${validTypes.join(', ')}`,
        value: feedType
      });
    }
  }

  private static validateUpdateFrequency(frequency: number): void {
    if (typeof frequency !== 'number' || !Number.isInteger(frequency)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updateFrequency',
        reason: 'Update frequency must be a positive integer',
        value: frequency
      });
    }

    if (frequency < EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.MIN_FREQUENCY_SECONDS) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updateFrequency',
        reason: `Update frequency cannot be less than ${EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.MIN_FREQUENCY_SECONDS} seconds (5 minutes)`,
        value: frequency
      });
    }

    if (frequency > EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.MAX_FREQUENCY_SECONDS) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'updateFrequency',
        reason: `Update frequency cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.UPDATE_FREQUENCY_LIMITS.MAX_FREQUENCY_SECONDS} seconds (1 week)`,
        value: frequency
      });
    }
  }

  private static validateFeedUrl(feedUrl: string): void {
    if (feedUrl.trim().length === 0) {
      return; // URL vacía es válida (se considera undefined)
    }

    if (feedUrl.length > EXTERNAL_THREAT_FEED_CONSTANTS.URL_VALIDATION.MAX_URL_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedUrl',
        reason: `Feed URL cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.URL_VALIDATION.MAX_URL_LENGTH} characters`,
        value: feedUrl.length
      });
    }

    try {
      const urlObj = new URL(feedUrl);
      const allowedProtocols = EXTERNAL_THREAT_FEED_CONSTANTS.URL_VALIDATION.ALLOWED_PROTOCOLS;
      if (!allowedProtocols.includes(urlObj.protocol)) {
        throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
          field: 'feedUrl',
          reason: `Invalid protocol. Must be one of: ${allowedProtocols.join(', ')}`,
          value: urlObj.protocol
        });
      }
    } catch (error) {
      if (error instanceof DomainError) throw error;
      
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedUrl',
        reason: 'Invalid URL format',
        value: feedUrl
      });
    }
  }

  private static validateApiKey(apiKey: string): void {
    if (apiKey.trim().length === 0) {
      return; // API key vacía es válida (se considera undefined)
    }

    const trimmedKey = apiKey.trim();
    
    if (trimmedKey.length < EXTERNAL_THREAT_FEED_CONSTANTS.API_KEY_VALIDATION.MIN_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'apiKey',
        reason: `API key must be at least ${EXTERNAL_THREAT_FEED_CONSTANTS.API_KEY_VALIDATION.MIN_LENGTH} characters long`,
        value: trimmedKey.length
      });
    }

    if (trimmedKey.length > EXTERNAL_THREAT_FEED_CONSTANTS.API_KEY_VALIDATION.MAX_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'apiKey',
        reason: `API key cannot exceed ${EXTERNAL_THREAT_FEED_CONSTANTS.API_KEY_VALIDATION.MAX_LENGTH} characters`,
        value: trimmedKey.length
      });
    }
  }

  private static validateFeedConfiguration(
    feedType: ExternalThreatFeedType,
    feedUrl?: string,
    apiKey?: string
  ): void {
    const requiresUrl = EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.REQUIRES_URL.includes(feedType);
    const requiresApiKey = EXTERNAL_THREAT_FEED_CONSTANTS.FEED_TYPE_CONFIG.REQUIRES_API_KEY.includes(feedType);
    
    const hasUrl = feedUrl && feedUrl.trim().length > 0;
    const hasApiKey = apiKey && apiKey.trim().length > 0;
    
    if (requiresUrl && !hasUrl && !hasApiKey) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedConfiguration',
        reason: `Feed type '${feedType}' requires either a feed URL or API key`,
        value: { feedType, hasUrl, hasApiKey }
      });
    }
    
    if (requiresApiKey && !hasApiKey && !hasUrl) {
      throw DomainError.create(ERROR_CODES.VALIDATION_ERROR, {
        field: 'feedConfiguration',
        reason: `Feed type '${feedType}' typically requires an API key`,
        value: { feedType, hasUrl, hasApiKey }
      });
    }
  }

  equals(other: FeedConfigurationValue): boolean {
    return JSON.stringify(this.value) === JSON.stringify(other.value);
  }

  toString(): string {
    return `FeedConfig[${this.value.feedType}:${this.value.feedName}]`;
  }

  /**
   * Convierte a objeto plano para serialización
   */
  toPlainObject(): FeedConfigurationProps {
    return { ...this.value };
  }
}
