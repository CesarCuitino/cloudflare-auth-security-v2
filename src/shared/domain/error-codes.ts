import type { ContentfulStatusCode } from 'hono/utils/http-status';
import { BAD_REQUEST } from './http-status-codes';

// ========================================================================================
// 🎯 ERROR CODES - Códigos http status
// ========================================================================================

export const HTTP_STATUS_CODES: Record<string, ContentfulStatusCode> = {
  ACCEPTED: 202,
  BAD_GATEWAY: 502,
  BAD_REQUEST: 400,
  CONFLICT: 409,
  CONTINUE: 100,
  CREATED: 201,
  EXPECTATION_FAILED: 417,
  FAILED_DEPENDENCY: 424,
  FORBIDDEN: 403,
  GATEWAY_TIMEOUT: 504,
  GONE: 410,
  HTTP_VERSION_NOT_SUPPORTED: 505,
  IM_A_TEAPOT: 418,
  INSUFFICIENT_STORAGE: 507,
  INTERNAL_SERVER_ERROR: 500,
  LENGTH_REQUIRED: 411,
  LOCKED: 423,
  METHOD_NOT_ALLOWED: 405,
  MOVED_PERMANENTLY: 301,
  MOVED_TEMPORARILY: 302,
  MULTI_STATUS: 207,
  MULTIPLE_CHOICES: 300,
  NETWORK_AUTHENTICATION_REQUIRED: 511,
  NON_AUTHORITATIVE_INFORMATION: 203,
  NOT_ACCEPTABLE: 406,
  NOT_FOUND: 404,
  NOT_IMPLEMENTED: 501,
  OK: 200,
  PARTIAL_CONTENT: 206,
  PAYMENT_REQUIRED: 402,
  PERMANENT_REDIRECT: 308,
  PRECONDITION_FAILED: 412,
  PRECONDITION_REQUIRED: 428,
  PROCESSING: 102,
  EARLY_HINTS: 103,
  UPGRADE_REQUIRED: 426,
  PROXY_AUTHENTICATION_REQUIRED: 407,
  REQUEST_HEADER_FIELDS_TOO_LARGE: 431,
  REQUEST_TIMEOUT: 408,
  REQUEST_TOO_LONG: 413,
  REQUEST_URI_TOO_LONG: 414,
  REQUESTED_RANGE_NOT_SATISFIABLE: 416,
  SEE_OTHER: 303,
  SERVICE_UNAVAILABLE: 503,
  TEMPORARY_REDIRECT: 307,
  TOO_MANY_REQUESTS: 429,
  UNAUTHORIZED: 401,
  UNAVAILABLE_FOR_LEGAL_REASONS: 451,
  UNPROCESSABLE_ENTITY: 422,
  UNSUPPORTED_MEDIA_TYPE: 415,
  MISDIRECTED_REQUEST: 421,
} as const;

// ========================================================================================
// 🎯 ERROR CODES - Códigos de error específicos de Auth
// ========================================================================================

export const AUTH_ERROR_CODES = {
  AUTH_CONTROLLER_NOT_FOUND: {
    code: 'AUTH_CONTROLLER_NOT_FOUND',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Authentication controller not found.',
  },
  // Token errors
  TOKEN_INVALID: {
    code: 'TOKEN_INVALID',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Invalid token.',
  },
  TOKEN_EXPIRED: {
    code: 'TOKEN_EXPIRED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Token expired.',
  },
  TOKEN_REVOKED: {
    code: 'TOKEN_REVOKED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Token revoked.',
  },
  TOKEN_MISSING: {
    code: 'TOKEN_MISSING',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Token missing.',
  },

  // Password errors
  PASSWORD_INVALID: {
    code: 'PASSWORD_INVALID',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid password.',
  },
  PASSWORD_WEAK: {
    code: 'PASSWORD_WEAK',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Weak password.',
  },
  PASSWORD_REUSED: {
    code: 'PASSWORD_REUSED',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Password has been reused.',
  },

  // Login errors
  INVALID_CREDENTIALS: {
    code: 'INVALID_CREDENTIALS',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Invalid credentials.',
  },
  ACCOUNT_LOCKED: {
    code: 'ACCOUNT_LOCKED',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Account locked.',
  },
  ACCOUNT_SUSPENDED: {
    code: 'ACCOUNT_SUSPENDED',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Account suspended.',
  },
  ACCOUNT_INACTIVE: {
    code: 'ACCOUNT_INACTIVE',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Account inactive.',
  },
  EMAIL_NOT_VERIFIED: {
    code: 'EMAIL_NOT_VERIFIED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Email not verified.',
  },

  // Registration errors
  EMAIL_ALREADY_EXISTS: {
    code: 'EMAIL_ALREADY_EXISTS',
    status: HTTP_STATUS_CODES.CONFLICT,
    message: 'Email already exists.',
  },
  EMAIL_ALREADY_VERIFIED: {
    code: 'EMAIL_ALREADY_VERIFIED',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Email already verified.',
  },
  REGISTRATION_DISABLED: {
    code: 'REGISTRATION_DISABLED',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Registration is disabled.',
  },
  REGISTRATION_FAILED: {
    code: 'REGISTRATION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Registration failed.',
  },

  // Session errors
  SESSION_EXPIRED: {
    code: 'SESSION_EXPIRED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Session expired.',
  },
  SESSION_INVALID: {
    code: 'SESSION_INVALID',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Session invalid.',
  },
  CONCURRENT_LOGIN_LIMIT: {
    code: 'CONCURRENT_LOGIN_LIMIT',
    status: HTTP_STATUS_CODES.TOO_MANY_REQUESTS,
    message: 'Concurrent login limit reached.',
  },

  // Rate limiting
  TOO_MANY_ATTEMPTS: {
    code: 'TOO_MANY_ATTEMPTS',
    status: HTTP_STATUS_CODES.TOO_MANY_REQUESTS,
    message: 'Too many attempts.',
  },
  TEMPORARILY_BLOCKED: {
    code: 'TEMPORARILY_BLOCKED',
    status: HTTP_STATUS_CODES.TOO_MANY_REQUESTS,
    message: 'Temporarily blocked.',
  },

  // Device errors
  DEVICE_INFO_INVALID: {
    code: 'DEVICE_INFO_INVALID',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Device information invalid.',
  },
  SUSPICIOUS_DEVICE: {
    code: 'SUSPICIOUS_DEVICE',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Suspicious device detected.',
  },

  AUTH_LOGIN_FAILED: {
    code: 'AUTH_LOGIN_FAILED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Login failed.',
  },
  AUTH_LOGOUT_FAILED: {
    code: 'AUTH_LOGOUT_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Logout failed.',
  },
  AUTH_REGISTRATION_FAILED: {
    code: 'AUTH_REGISTRATION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Registration failed.',
  },
  IP_BLOCKED: {
    code: 'IP_BLOCKED',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'IP address blocked.',
  },
  INSUFFICIENT_PERMISSIONS: {
    code: 'INSUFFICIENT_PERMISSIONS',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Insufficient permissions.',
  },
  SECURITY_PROVIDER_ERROR: {
    code: 'SECURITY_PROVIDER_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Security provider error.',
  },
  EMAIL_PROVIDER_ERROR: {
    code: 'EMAIL_PROVIDER_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Email provider error.',
  },
} as const;
export const AUTH_ERROR_CODE_KEYS = Object.values(AUTH_ERROR_CODES).map((e) => e.code) as [
  string,
  ...string[],
];
//export type AuthErrorCode = typeof AUTH_ERROR_CODES[keyof typeof AUTH_ERROR_CODES];

// ========================================================================================
// 🎯 ERROR CODES - Códigos de error específicos de User
// ========================================================================================

export const USER_ERROR_CODES = {
  USER_NOT_FOUND: {
    code: 'USER_NOT_FOUND',
    status: HTTP_STATUS_CODES.NOT_FOUND,
    message: 'User not found.',
  },
  USER_EMAIL_EXISTS: {
    code: 'USER_EMAIL_EXISTS',
    status: HTTP_STATUS_CODES.CONFLICT,
    message: 'Email already exists.',
  },
  USER_INACTIVE: {
    code: 'USER_INACTIVE',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'User account is inactive.',
  },
  USER_INVALID_STATUS: {
    code: 'USER_INVALID_STATUS',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid user status.',
  },
  USER_INVALID_ROLE: {
    code: 'USER_INVALID_ROLE',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid user role.',
  },
  USER_INVALID_NAME: {
    code: 'USER_INVALID_NAME',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid user name.',
  },
  USER_ACCOUNT_LOCKED: {
    code: 'USER_ACCOUNT_LOCKED',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'User account locked.',
  },
  USER_OPERATION_FORBIDDEN: {
    code: 'USER_OPERATION_FORBIDDEN',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'User operation forbidden.',
  },
  USER_CREATION_FAILED: {
    code: 'USER_CREATION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User creation failed.',
  },
  USER_READ_FAILED: {
    code: 'USER_READ_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User read failed.',
  },
  USER_UPDATE_FAILED: {
    code: 'USER_UPDATE_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User update failed.',
  },
  USER_DELETE_FAILED: {
    code: 'USER_DELETE_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User delete failed.',
  },
  USER_PASSWORD_RESET_FAILED: {
    code: 'USER_PASSWORD_RESET_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User password reset failed.',
  },
  USER_UNEXPECTED_ERROR: {
    code: 'USER_UNEXPECTED_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Unexpected user error.',
  },
  USER_EMAIL_NO_CHANGE: {
    code: 'USER_EMAIL_NO_CHANGE',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'User email has not changed.',
  },
  USER_PASSWORD_CHANGE_FAILED: {
    code: 'USER_PASSWORD_CHANGE_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User password change failed.',
  },
  USER_VERIFY_EMAIL_FAILED: {
    code: 'USER_VERIFY_EMAIL_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'User verify email failed.',
  },
} as const;
export const USER_ERROR_CODE_KEYS = Object.values(USER_ERROR_CODES).map((e) => e.code) as [
  string,
  ...string[],
];
//export type UserErrorCode = typeof USER_ERROR_CODES[keyof typeof USER_ERROR_CODES];

export const COMMON_ERROR_CODES = {
  INVALID_REQUEST: {
    code: 'INVALID_REQUEST',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid request.',
  },
  INTERNAL_ERROR: {
    code: 'INTERNAL_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Internal server error.',
  },
  UNKNOWN_ERROR: {
    code: 'UNKNOWN_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Unknown error occurred.',
  },
  VALIDATION_ERROR: {
    code: 'VALIDATION_ERROR',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Validation error.',
  },
  VALIDATION_INVALID_EMAIL: {
    code: 'VALIDATION_INVALID_EMAIL',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Invalid email format.',
  },
  VALIDATION_EMPTY_PASSWORD: {
    code: 'VALIDATION_EMPTY_PASSWORD',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Password cannot be empty.',
  },
  VALIDATION_PASSWORD_MIN_LENGTH: {
    code: 'VALIDATION_PASSWORD_MIN_LENGTH',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Password does not meet minimum length.',
  },
  VALIDATION_PASSWORD_HASH_INVALID: {
    code: 'VALIDATION_PASSWORD_HASH_INVALID',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Invalid password hash.',
  },
  VALIDATION_PASSWORD_REQUIRED: {
    code: 'VALIDATION_PASSWORD_REQUIRED',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Password is required.',
  },
  VALIDATION_INVALID_ID: {
    code: 'VALIDATION_INVALID_ID',
    status: HTTP_STATUS_CODES.UNPROCESSABLE_ENTITY,
    message: 'Invalid ID format.',
  },
  NOT_FOUND: {
    code: 'NOT_FOUND',
    status: HTTP_STATUS_CODES.NOT_FOUND,
    message: 'Resource not found.',
  },
  UNAUTHORIZED: {
    code: 'UNAUTHORIZED',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Unauthorized access.',
  },
  NOT_IMPLEMENTED: {
    code: 'NOT_IMPLEMENTED',
    status: HTTP_STATUS_CODES.NOT_IMPLEMENTED,
    message: 'Not implemented.',
  },
  BAD_REQUEST: {
    code: 'BAD_REQUEST',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Bad request.',
  },
  HTTP_EXCEPTION: {
    code: 'HTTP_EXCEPTION',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'HTTP exception.',
  },
  DOMAIN_ERROR: {
    code: 'DOMAIN_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Domain error.',
  },
  INVALID_CONFIGURATION: {
    code: 'INVALID_CONFIGURATION',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid configuration.',
  },
  RATE_LIMIT_EXCEEDED: {
    code: 'RATE_LIMIT_EXCEEDED',
    status: HTTP_STATUS_CODES.TOO_MANY_REQUESTS,
    message: 'Rate limit exceeded.',
  },
  SECURITY_VIOLATION: {
    code: 'SECURITY_VIOLATION',
    status: HTTP_STATUS_CODES.FORBIDDEN,
    message: 'Request bloqueado por contenido malicioso',
  },
  SERVICE_NOT_FOUND: {
    code: 'SERVICE_NOT_FOUND',
    status: HTTP_STATUS_CODES.NOT_FOUND,
    message: 'Service not found.',
  },
  BLOCKED_BY_CSRF_PROTECTION: {
    code: 'BLOCKED_BY_CSRF_PROTECTION',
    status: HTTP_STATUS_CODES.UNAUTHORIZED,
    message: 'Request blocked by CSRF protection',
  },
} as const;

// ========================================================================================
// 🎯 ERROR CODES - Códigos de error específicos de Security
// ========================================================================================

export const SECURITY_ERROR_CODES = {
  THREAT_DETECTION_FAILED: {
    code: 'THREAT_DETECTION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Threat detection failed.',
  },
  INVALID_REQUEST_DATA: {
    code: 'INVALID_REQUEST_DATA',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid request data for security analysis.',
  },
  THREAT_INTELLIGENCE_ERROR: {
    code: 'THREAT_INTELLIGENCE_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Threat intelligence service error.',
  },
  SECURITY_EVENT_CREATION_FAILED: {
    code: 'SECURITY_EVENT_CREATION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Failed to create security event.',
  },
  DOMAIN_EVENT_DISPATCH_FAILED: {
    code: 'DOMAIN_EVENT_DISPATCH_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Failed to dispatch domain events.',
  },
  INVALID_IP_ADDRESS: {
    code: 'INVALID_IP_ADDRESS',
    status: HTTP_STATUS_CODES.BAD_REQUEST,
    message: 'Invalid IP address format.',
  },
  SECURITY_SERVICE_UNAVAILABLE: {
    code: 'SECURITY_SERVICE_UNAVAILABLE',
    status: HTTP_STATUS_CODES.SERVICE_UNAVAILABLE,
    message: 'Security service temporarily unavailable.',
  },
  CORRELATION_ID_GENERATION_FAILED: {
    code: 'CORRELATION_ID_GENERATION_FAILED',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Failed to generate correlation ID.',
  },
  SECURITY_UNEXPECTED_ERROR: {
    code: 'SECURITY_UNEXPECTED_ERROR',
    status: HTTP_STATUS_CODES.INTERNAL_SERVER_ERROR,
    message: 'Unexpected security error.',
  },
} as const;
export const COMMON_ERROR_CODE_KEYS = Object.values(COMMON_ERROR_CODES).map((e) => e.code) as [
  string,
  ...string[],
];

export const ERROR_CODES = {
  ...AUTH_ERROR_CODES,
  ...USER_ERROR_CODES,
  ...COMMON_ERROR_CODES,
  ...SECURITY_ERROR_CODES,
} as const;

// El as [string, ...string[]] es para que el maldito zod con su validacion de enum no webee.
//export const ERROR_CODE_VALUES = Object.values(ERROR_CODES) as [string, ...string[]];
export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];
