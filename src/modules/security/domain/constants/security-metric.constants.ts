import { THREAT_LEVELS } from '../constants/security.constants';

/**
 * 🛡️ SECURITY MODULE - SECURITY METRIC CONSTANTS
 * Constantes específicas para métricas de seguridad
 */

export const SECURITY_METRIC_CONSTANTS = {
  // Límites de duración de períodos
  PERIOD_LIMITS: {
    MAX_PERIOD_DAYS: 32,
    HOURLY_MAX_HOURS: 1.1, // Tolerancia para cambios de horario
    DAILY_MAX_HOURS: 25,   // Tolerancia para cambios de horario  
    WEEKLY_MAX_HOURS: 168.1, // 7 días + tolerancia
  },

  // Tiempos de frescura por tipo de período
  FRESHNESS_TIME: {
    HOURLY_MS: 2 * 60 * 60 * 1000,  // 2 horas
    DAILY_MS: 6 * 60 * 60 * 1000,   // 6 horas
    WEEKLY_MS: 24 * 60 * 60 * 1000, // 24 horas
    DEFAULT_MS: 60 * 60 * 1000,     // 1 hora por defecto
  },

  // Límites para recálculo
  RECALCULATION: {
    CURRENT_PERIOD_AGE_THRESHOLD_HOURS: 1,
    HIGH_PRIORITY_THRESHOLD_HOURS: 2,
    STALE_THRESHOLD_HOURS: 12,
  },

  // Validación de valores métricos
  VALUE_VALIDATION: {
    MAX_ENDPOINTS_COUNT: 1000,
    MAX_THREAT_LEVELS: 10,
    MIN_COUNT_VALUE: 0,
    MAX_COUNT_VALUE: Number.MAX_SAFE_INTEGER,
  },

  // Tipos válidos para validación
  VALID_THREAT_LEVELS: THREAT_LEVELS,
  
  // Conversiones de tiempo
  TIME_CONVERSION: {
    MS_TO_HOURS: 1000 * 60 * 60,
    MS_TO_DAYS: 1000 * 60 * 60 * 24,
    HOURS_TO_MS: 60 * 60 * 1000,
  },
} as const;

/**
 * Configuración por defecto para nuevas métricas
 */
export const DEFAULT_SECURITY_METRIC_CONFIG = {
  DEFAULT_ENDPOINTS_LIMIT: 10,
  DEFAULT_PRIORITY: 'medium', // low, medium, high
} as const;
