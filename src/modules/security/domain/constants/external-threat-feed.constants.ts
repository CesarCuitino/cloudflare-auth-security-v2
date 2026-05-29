import type { ExternalThreatFeedType } from '../types';

/**
 * 🛡️ SECURITY MODULE - EXTERNAL THREAT FEED CONSTANTS
 * Constantes para la gestión de feeds externos de threat intelligence
 */

// =====================
// LÍMITES DE CONFIGURACIÓN
// =====================
export const EXTERNAL_THREAT_FEED_CONSTANTS = {
  // Límites de frecuencia de actualización
  UPDATE_FREQUENCY_LIMITS: {
    MIN_FREQUENCY_SECONDS: 300,      // 5 minutos mínimo
    MAX_FREQUENCY_SECONDS: 604800,   // 1 semana máximo
    DEFAULT_FREQUENCY_SECONDS: 3600, // 1 hora por defecto
    HOURLY_FREQUENCY: 3600,          // 1 hora
    DAILY_FREQUENCY: 86400,          // 24 horas
    WEEKLY_FREQUENCY: 604800,        // 7 días
  },

  // Límites de nombres y textos
  NAME_VALIDATION: {
    MIN_LENGTH: 1,
    MAX_LENGTH: 100,
    ALLOWED_PATTERN: /^[a-zA-Z0-9\s\-_\.]+$/,
  },

  // Límites de API keys y URLs
  API_KEY_VALIDATION: {
    MIN_LENGTH: 10,
    MAX_LENGTH: 500,
  },

  // Límites de contadores
  RECORD_COUNT_LIMITS: {
    MIN_COUNT: 0,
    MAX_COUNT: 10000000, // 10M records max
  },

  // Tiempos de timeout y retry
  ERROR_HANDLING: {
    MAX_RETRY_INTERVALS: 3,           // Máximo 3 intervalos de falla antes de considerarlo persistente
    SUCCESS_STALENESS_MULTIPLIER: 3,  // Tiempo sin éxito = 3x frecuencia de actualización
    ERROR_MESSAGE_MAX_LENGTH: 1000,   // Máximo 1000 chars para mensajes de error
  },

  // Efectividad y métricas
  EFFECTIVENESS_METRICS: {
    MIN_EFFECTIVENESS_PERCENT: 0,
    MAX_EFFECTIVENESS_PERCENT: 100,
    POOR_EFFECTIVENESS_THRESHOLD: 30,   // Menos de 30% se considera pobre
    GOOD_EFFECTIVENESS_THRESHOLD: 80,   // Más de 80% se considera bueno
  },

  // Tiempos de vida y aging
  LIFECYCLE: {
    NEW_FEED_GRACE_PERIOD_HOURS: 24,    // 24 horas de gracia para feeds nuevos
    STALE_FEED_THRESHOLD_DAYS: 30,      // Feeds sin actualización por 30 días se consideran obsoletos
    DEPRECATED_FEED_THRESHOLD_DAYS: 90, // Feeds sin actualización por 90 días se consideran deprecados
  },

  // Configuración por tipo de feed
  FEED_TYPE_CONFIG: {
    REQUIRES_URL: ['ip_reputation', 'malware_hash', 'domain_blacklist', 'url_blacklist', 'email_blacklist'] as ExternalThreatFeedType[],
    REQUIRES_API_KEY: ['ip_reputation', 'malware_hash'] as ExternalThreatFeedType[],
    SUPPORTS_STREAMING: ['ip_reputation', 'domain_blacklist'] as ExternalThreatFeedType[],
    DEFAULT_RECORD_COUNTS: {
      ip_reputation: 100000,
      malware_hash: 50000,
      domain_blacklist: 25000,
      url_blacklist: 15000,
      email_blacklist: 10000,
    } as Record<ExternalThreatFeedType, number>,
  },

  // Validación de URLs
  URL_VALIDATION: {
    ALLOWED_PROTOCOLS: ['http:', 'https:'] as string[],
    MAX_URL_LENGTH: 2048,
  },

} as const;