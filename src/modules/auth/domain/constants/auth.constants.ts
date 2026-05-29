/**
 * 🔐 AUTH CONSTANTS & ENUMS
 * Constantes y enumeraciones del dominio de autenticación
 * Centralizadas para facilitar mantenimiento y testing
 */

// ========================================================================================
// 🎯 AUTH ACTIONS - Acciones de autenticación
// ========================================================================================

export const AUTH_ACTION = {
  LOGIN: 'login',
  LOGOUT: 'logout',
  REGISTER: 'register',
  PASSWORD_RESET: 'password_reset',
  REQUEST_PASSWORD_RESET: 'request_password_reset',
  PASSWORD_CHANGED: 'password_changed',
  MFA_CHALLENGE: 'mfa_challenge', // Desafío MFA presentado
  EMAIL_VERIFICATION: 'email_verification',
  FAILED_LOGIN: 'failed_login',
  ACCOUNT_LOCKED: 'account_locked', // Cuenta bloqueada por intentos fallidos
  ACCOUNT_UNLOCKED: 'account_unlocked', // Cuenta desbloqueada
  TOKEN_REFRESH: 'token_refresh',
  SESSION_EXPIRED: 'session_expired',
} as const;

export const AUTH_ACTION_VALUES = Object.values(AUTH_ACTION);

// ========================================================================================
// 🎯 TOKEN TYPES - Tipos de tokens
// ========================================================================================

export const TOKEN_TYPE = {
  EMAIL_VERIFICATION: 'email_verification',
  PASSWORD_RESET: 'password_reset',
  REFRESH: 'refresh',
  ACCESS: 'access',
  API_KEY: 'api_key',
} as const;

export const TOKEN_TYPE_VALUES = Object.values(TOKEN_TYPE);

// ========================================================================================
// 🎯 AUTH STATUS - Estados de autenticación
// ========================================================================================

export const AUTH_STATUS = {
  PENDING: 'pending',
  AUTHENTICATED: 'authenticated',
  FAILED: 'failed',
  EXPIRED: 'expired',
  REVOKED: 'revoked',
  LOCKED: 'locked',
} as const;

export const AUTH_STATUS_VALUES = Object.values(AUTH_STATUS);

// ========================================================================================
// 🎯 SESSION STATUS - Estados de sesión
// ========================================================================================

export const SESSION_STATUS = {
  ACTIVE: 'active',
  EXPIRED: 'expired',
  TERMINATED: 'terminated',
  SUSPENDED: 'suspended',
} as const;

export const SESSION_STATUS_VALUES = Object.values(SESSION_STATUS);

// ========================================================================================
// 🎯 SECURITY LEVELS - Niveles de seguridad
// ========================================================================================

export const SECURITY_LEVEL = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
} as const;

export const SECURITY_LEVEL_VALUES = Object.values(SECURITY_LEVEL);

// ========================================================================================
// 🎯 BUSINESS CONSTANTS - Constantes de negocio
// ========================================================================================

export const AUTH_LIMITS = {
  // Token expiration times (in milliseconds)
  ACCESS_TOKEN_EXPIRY: 15 * 60 * 1000, // 15 minutes
  REFRESH_TOKEN_EXPIRY: 7 * 24 * 60 * 60 * 1000, // 7 days
  EMAIL_VERIFICATION_EXPIRY: 24 * 60 * 60 * 1000, // 24 hours
  PASSWORD_RESET_EXPIRY: 1 * 60 * 60 * 1000, // 1 hour

  // Rate limiting
  MAX_LOGIN_ATTEMPTS: 5,
  LOGIN_LOCKOUT_DURATION: 15 * 60 * 1000, // 15 minutes
  MAX_PASSWORD_RESET_ATTEMPTS: 3,
  PASSWORD_RESET_COOLDOWN: 5 * 60 * 1000, // 5 minutes

  // Session limits
  MAX_CONCURRENT_SESSIONS: 5,
  SESSION_INACTIVITY_TIMEOUT: 30 * 60 * 1000, // 30 minutes

  // Security
  MIN_PASSWORD_LENGTH: 8,
  MAX_PASSWORD_LENGTH: 128,
  MIN_TOKEN_LENGTH: 32,
  MAX_DEVICE_INFO_LENGTH: 500,
} as const;

// ========================================================================================
// 🎯 VALIDATION PATTERNS - Patrones de validación reutilizables
// ========================================================================================

export const AUTH_PATTERNS = {
  // Token patterns
  ALPHANUMERIC_TOKEN: /^[a-zA-Z0-9]+$/,
  BASE64_TOKEN: /^[A-Za-z0-9+/]+=*$/,
  HEX_TOKEN: /^[a-fA-F0-9]+$/,

  // Password patterns
  STRONG_PASSWORD: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/,
  MEDIUM_PASSWORD: /^(?=.*[a-zA-Z])(?=.*\d)[A-Za-z\d@$!%*?&]{6,}$/,

  // Email patterns (más estricto que el estándar)
  BUSINESS_EMAIL: /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/,

  // Device patterns
  USER_AGENT_MOBILE: /Mobile|Android|iPhone|iPad/i,
  USER_AGENT_BOT: /bot|crawler|spider|scraper/i,
} as const;

// ========================================================================================
// 🎯 DEFAULT VALUES - Valores por defecto
// ========================================================================================

export const AUTH_DEFAULTS = {
  SESSION_DURATION: AUTH_LIMITS.ACCESS_TOKEN_EXPIRY,
  TOKEN_TYPE: TOKEN_TYPE.ACCESS,
  SECURITY_LEVEL: SECURITY_LEVEL.MEDIUM,
  MAX_ATTEMPTS: AUTH_LIMITS.MAX_LOGIN_ATTEMPTS,
  DEVICE_INFO: 'Unknown Device',
} as const;
