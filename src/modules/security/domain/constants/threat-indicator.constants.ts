/**
 * 🛡️ SECURITY MODULE - THREAT INDICATOR CONSTANTS
 * Constantes específicas para indicadores de amenaza
 */

export const THREAT_INDICATOR_CONSTANTS = {
  // Límites de confianza
  CONFIDENCE: {
    MIN: 0,
    MAX: 100,
    HIGH_THRESHOLD: 80,
    MEDIUM_THRESHOLD: 50,
    DEFAULT_INITIAL: 50,
    CONFIDENCE_BOOST_AMOUNT: 10,
    CONFIDENCE_PENALTY_AMOUNT: 15,
  },

  // Límites de tags
  TAGS: {
    MAX_COUNT: 20,
    MAX_LENGTH: 50,
    MIN_LENGTH: 2,
  },

  // Límites de valores por tipo
  VALUE_LIMITS: {
    USER_AGENT: {
      MIN_LENGTH: 10,
      MAX_LENGTH: 512,
    },
    PATTERN: {
      MIN_LENGTH: 3,
      MAX_LENGTH: 1000,
    },
    DOMAIN: {
      MAX_LENGTH: 253,
    },
    EMAIL: {
      MAX_LENGTH: 254,
    },
  },

  // Configuración de ciclo de vida
  LIFECYCLE: {
    MAX_DAYS_SINCE_LAST_SEEN: 30,
    MAX_AGE_IN_DAYS: 90,
    DEFAULT_EXPIRY_DAYS: 365,
  },

  // Reglas de clasificación
  CLASSIFICATION: {
    CRITICAL_MIN_CONFIDENCE: 80,
    HIGH_RISK_MIN_CONFIDENCE: 70,
    MEDIUM_RISK_MIN_CONFIDENCE: 50,
  },

  // Tipos de indicadores soportados
  SUPPORTED_HASH_LENGTHS: [32, 40, 64, 128], // MD5, SHA1, SHA256, SHA512
  
  // Protocolos válidos para URLs
  VALID_URL_PROTOCOLS: ['http:', 'https:', 'ftp:', 'ftps:'],

  // Patrones de validación
  PATTERNS: {
    TAG_ALLOWED_CHARS: /^[a-z0-9_-]+$/,
    HEX_ONLY: /^[a-fA-F0-9]+$/,
  },
} as const;

/**
 * Configuración por defecto para nuevos indicadores
 */
export const DEFAULT_THREAT_INDICATOR_CONFIG = {
  IS_ACTIVE: true,
  INITIAL_CONFIDENCE: THREAT_INDICATOR_CONSTANTS.CONFIDENCE.DEFAULT_INITIAL,
  TAGS: [] as string[],
} as const;
