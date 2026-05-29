/**
 * 🛡️ SECURITY MODULE - THREAT CORRELATION CONSTANTS
 * Constantes específicas para correlaciones de amenazas
 */

export const THREAT_CORRELATION_CONSTANTS = {
  // Umbrales de confianza
  CONFIDENCE: {
    MIN: 0,
    MAX: 100,
    SIGNIFICANT_THRESHOLD: 70,
    CRITICAL_THRESHOLD: 90,
    HIGH_THRESHOLD: 80,
    MEDIUM_THRESHOLD: 60,
    STRONG_CORRELATION_THRESHOLD: 75,
    MEDIUM_CORRELATION_THRESHOLD: 50,
  },

  // Penalizaciones y bonificaciones
  ADJUSTMENTS: {
    FALSE_POSITIVE_PENALTY: 20,
    VALIDATION_BOOST: 5,
    EVIDENCE_BOOST: 10,
    CONTRADICTION_PENALTY: 15,
  },

  // Límites temporales
  TIME_LIMITS: {
    RECENT_HOURS: 24,
    STALE_HOURS: 72,
    MAX_AGE_DAYS: 30,
  },

  // Validación
  VALIDATION: {
    REQUIRES_VALIDATION_THRESHOLD: 70,
    AUTO_VALIDATION_THRESHOLD: 95,
    HIGH_PRIORITY_THRESHOLD: 95,
  },

  // Metadata
  METADATA: {
    MAX_KEY_LENGTH: 100,
    MAX_VALUE_SIZE: 1000,
    MAX_ENTRIES: 50,
  },

  // Análisis
  ANALYSIS_METHOD: {
    MAX_LENGTH: 200,
    MIN_LENGTH: 3,
  },
} as const;

/**
 * Configuración por defecto para nuevas correlaciones
 */
export const DEFAULT_THREAT_CORRELATION_CONFIG = {
  IS_VALIDATED: false,
  INITIAL_STRENGTH: 'medium',
} as const;
