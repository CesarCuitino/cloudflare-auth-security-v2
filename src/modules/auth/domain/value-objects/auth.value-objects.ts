/**
 * 🔐 AUTH VALUE OBJECTS
 * Objetos de valor del dominio de autenticación
 * Separados para facilitar testing unitario y reutilización
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { USER_ROLE_VALUES } from '@/shared/domain/shared.constants-types';
import { ERROR_CODES } from '@/shared/domain/error-codes';

// ========================================================================================
// 🎯 CONFIGURACIÓN DE VALIDACIÓN
// ========================================================================================

export const AUTH_VALIDATION_CONFIG = {
  TOKEN: {
    MIN_LENGTH: 32,
    PATTERN: /^[a-zA-Z0-9]{32,}$/,
  },
  PASSWORD: {
    MIN_LENGTH: 8,
    MAX_LENGTH: 128,
    PATTERN: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/,
  },
  DEVICE_INFO: {
    MIN_LENGTH: 1,
    MAX_LENGTH: 500,
  },
} as const;

// ========================================================================================
// 🎯 VALUE OBJECTS
// ========================================================================================

/**
 * Token
 */
export class TokenValue extends ValueObject<string> {
  constructor(value: string, config = AUTH_VALIDATION_CONFIG.TOKEN) {
    super(value);
    if (!this.isValidToken(value, config)) {
      throw DomainError.create(ERROR_CODES.TOKEN_INVALID, {
        provided: value.length,
        required: config.MIN_LENGTH,
      });
    }
  }

  private isValidToken(value: string, config: typeof AUTH_VALIDATION_CONFIG.TOKEN): boolean {
    return value.length >= config.MIN_LENGTH && config.PATTERN.test(value);
  }

  /**
   * Genera un token seguro y válido usando Web Crypto API (Cloudflare Workers/browser compatible).
   */
  static generate(): TokenValue {
    // 32 bytes aleatorios
    const array = new Uint8Array(32);
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      // Llenar el array con bytes aleatorios seguros
      crypto.getRandomValues(array);
    } else {
      // Lanzar error de dominio para trazabilidad
      throw DomainError.create(ERROR_CODES.INVALID_REQUEST, {
        context: 'auth.value-objects.ts',
        reason: 'Web Crypto API no disponible',
      });
    }
    // Convertir los bytes aleatorios a un string binario
    // Cada byte generado se transforma en un carácter, formando un string binario
    let binary = '';
    for (let i = 0; i < array.length; i++) {
      binary += String.fromCharCode(array[i]);
    }
    // Codificar el string binario a base64 (btoa en browser, Buffer en Node.js)
    // Esto convierte los bytes aleatorios en una cadena base64 estándar
    const base64 =
      typeof btoa === 'function' ? btoa(binary) : Buffer.from(array).toString('base64');
    // Convertir base64 a base64url (seguro para URLs y sin padding)
    // Finalmente, este string es el valor seguro del token
    const base64url = base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return new TokenValue(base64url);
  }
}

/**
 * Contraseña con validación robusta
 */
export class PasswordValue extends ValueObject<string> {
  constructor(value: string, config = AUTH_VALIDATION_CONFIG.PASSWORD) {
    super(value);
    if (!this.isValidPassword(value, config)) {
      throw DomainError.create(ERROR_CODES.PASSWORD_INVALID, {
        minLength: config.MIN_LENGTH,
        maxLength: config.MAX_LENGTH,
        requirements: [
          'al menos una minúscula',
          'al menos una mayúscula',
          'al menos un número',
          'al menos un carácter especial (@$!%*?&)',
        ],
      });
    }
  }

  private isValidPassword(value: string, config: typeof AUTH_VALIDATION_CONFIG.PASSWORD): boolean {
    return (
      value.length >= config.MIN_LENGTH &&
      value.length <= config.MAX_LENGTH &&
      config.PATTERN.test(value)
    );
  }

  /**
   * Factory method para testing con validación relajada
   */
  static createForTesting(value: string): PasswordValue {
    return new PasswordValue(value, {
      MIN_LENGTH: 1 as any,
      MAX_LENGTH: 1000 as any,
      PATTERN: /^.+$/,
    });
  }

  /**
   * Genera una contraseña válida para testing
   */
  static generateValid(): PasswordValue {
    return new PasswordValue('TestPass123!');
  }

  /**
   * Valida la fortaleza de la contraseña
   */
  getStrength(): 'weak' | 'medium' | 'strong' | 'very_strong' {
    const value = this.value;
    let score = 0;

    // Longitud
    if (value.length >= 12) score += 2;
    else if (value.length >= 8) score += 1;

    // Caracteres especiales
    if (/[@$!%*?&]/.test(value)) score += 1;
    if (/[#^+=<>~`|{}[\]\\:";'.,\/]/.test(value)) score += 1;

    // Números y letras
    if (/\d/.test(value)) score += 1;
    if (/[a-z]/.test(value)) score += 1;
    if (/[A-Z]/.test(value)) score += 1;

    if (score >= 6) return 'very_strong';
    if (score >= 4) return 'strong';
    if (score >= 2) return 'medium';
    return 'weak';
  }
}

/**
 * Información del dispositivo
 */
/*
export class DeviceInfoValue extends ValueObject<string> {
  constructor(value: string, config = AUTH_VALIDATION_CONFIG.DEVICE_INFO) {
    super(value);
    if (!this.isValidDeviceInfo(value, config)) {
      throw DomainError.create('auth.device_info.invalid', {
        minLength: config.MIN_LENGTH,
        maxLength: config.MAX_LENGTH,
        provided: value.trim().length,
      });
    }
  }

  private isValidDeviceInfo(
    value: string,
    config: typeof AUTH_VALIDATION_CONFIG.DEVICE_INFO,
  ): boolean {
    const trimmed = value.trim();
    return trimmed.length >= config.MIN_LENGTH && trimmed.length <= config.MAX_LENGTH;
  }

  static createForTesting(value: string): DeviceInfoValue {
    return new DeviceInfoValue(value, {
      MIN_LENGTH: 1 as any,
      MAX_LENGTH: 1000 as any,
    });
  }

  static fromUserAgent(userAgent: string): DeviceInfoValue {
    const sanitized = userAgent.trim().substring(0, 500);
    return new DeviceInfoValue(sanitized || 'Unknown Device');
  }

  getDeviceType(): 'mobile' | 'tablet' | 'desktop' | 'bot' | 'unknown' {
    const value = this.value.toLowerCase();

    if (/mobile|android|iphone/.test(value)) return 'mobile';
    if (/tablet|ipad/.test(value)) return 'tablet';
    if (/bot|crawler|spider/.test(value)) return 'bot';
    if (/windows|mac|linux/.test(value)) return 'desktop';

    return 'unknown';
  }
}
*/
export class RoleValue extends ValueObject<string> {
  constructor(value: string | null | undefined) {
    if (value === null || value === undefined) {
      throw DomainError.create(ERROR_CODES.TOKEN_INVALID);
    }
    super(value);
    if (!this.isValidRole(value)) {
      throw DomainError.create(ERROR_CODES.TOKEN_INVALID, { role: value });
    }
  }

  get value(): string {
    return this._value;
  }

  private isValidRole(value: string): boolean {
    const validRoles = USER_ROLE_VALUES;
    return validRoles.includes(value as (typeof USER_ROLE_VALUES)[number]);
  }
}
