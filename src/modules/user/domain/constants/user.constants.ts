/**
 * 🔐 USER CONSTANTS
 * Constantes relacionadas con el módulo de usuarios
 */

// Tags para OpenAPI
export const USER_TAGS = {
  USER: 'User',
  PROFILE: 'Profile',
  ADMIN: 'Admin',
} as const;

// Límites y configuraciones
export const USER_LIMITS = {
  MIN_PASSWORD_LENGTH: 8,
  MAX_NAME_LENGTH: 255,
  DEFAULT_PAGE_SIZE: 10,
  MAX_PAGE_SIZE: 100,
} as const;

// Estados del usuario
export enum USER_STATUS {
  ACTIVE = 'active',
  INACTIVE = 'inactive',
  SUSPENDED = 'suspended',
  PENDING = 'pending',
  PENDING_VERIFICATION = 'pending_verification',
  LOCKED = 'locked',
}

//export type UserStatus = typeof USER_STATUS[keyof typeof USER_STATUS];

// Se usa const para que sean readonly
export const USER_STATUS_VALUES = [
  USER_STATUS.ACTIVE,
  USER_STATUS.INACTIVE,
  USER_STATUS.SUSPENDED,
  USER_STATUS.PENDING,
  USER_STATUS.PENDING_VERIFICATION,
  USER_STATUS.LOCKED,
] as const;

// Roles del sistema
export enum USER_ROLE {
  ADMIN = 'admin',
  SUBSCRIBED = 'subscribed',
  TRIAL = 'trial',
  GUEST = 'guest',
}

// Lista de valores válidos para validación y uso en schemas/base de datos
export const USER_ROLE_VALUES = [
  USER_ROLE.ADMIN,
  USER_ROLE.SUBSCRIBED,
  USER_ROLE.TRIAL,
  USER_ROLE.GUEST,
] as const;

// Tipos derivados de los enums
//export type UserStatus = `${USER_STATUS}`;
//export type UserRole = `${USER_ROLE}`;
