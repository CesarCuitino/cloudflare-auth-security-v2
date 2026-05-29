import { TokenValue } from '../value-objects/auth.value-objects';
import type { TokenType } from '../types/auth.types';
import _ from 'lodash';
import { AUTH_LIMITS } from '../constants/auth.constants';
import { IdValue } from '@/shared/domain/shared.value-objects';

/**
 * Opciones para crear un token genérico
 */
export interface TokenProps {
  userId: IdValue;
  deviceInfo: string;
  userAgent: string;
  ipAddress: string;
  type: TokenType;
  /** Permite inyectar un valor de token externo (ej: JWT). Si no se provee, se genera automáticamente */
  tokenValue?: string;
}

export interface TokenSnapshot {
  id: IdValue;
  userId: IdValue;
  token: TokenValue;
  type: TokenType;
  expiresAt: Date;
  deviceInfo: string;
  userAgent: string;
  ipAddress: string;
  createdAt: Date;
  revokedAt?: Date;
  lastUsedAt?: Date;
  revoked: boolean;
}
/**
 * Clase genérica para manejar diferentes tipos de tokens
 */
export class TokenEntity<T extends TokenType> {
  // Propiedades privadas
  private readonly _type: T;
  private readonly _id: IdValue;
  private readonly _userId: IdValue;
  private readonly _token: TokenValue;
  private readonly _expiresAt: Date;
  private readonly _deviceInfo: string;
  private readonly _userAgent: string;
  private readonly _ipAddress: string;
  private readonly _createdAt: Date;
  private readonly _revokedAt?: Date;
  private readonly _lastUsedAt?: Date;
  private readonly _revoked: boolean;

  private readonly _initialSnapshot: TokenSnapshot;

  private constructor(props: TokenSnapshot) {
    this._type = props.type as T;
    this._id = props.id instanceof IdValue ? props.id : new IdValue(props.id);
    this._userId = props.userId instanceof IdValue ? props.userId : new IdValue(props.userId);
    this._token = props.token;
    this._expiresAt = props.expiresAt;
    this._deviceInfo = props.deviceInfo && props.deviceInfo.trim() ? props.deviceInfo : 'unknown';
    this._userAgent = props.userAgent && props.userAgent.trim() ? props.userAgent : 'unknown';
    this._ipAddress = props.ipAddress && props.ipAddress.trim() ? props.ipAddress : 'unknown';
    this._createdAt = props.createdAt;
    this._revokedAt = props.revokedAt;
    this._lastUsedAt = props.lastUsedAt;
    this._revoked = props.revoked;

    this._initialSnapshot = this.toSnapshot();
  }

  // Getters públicos
  get id(): IdValue {
    return this._id;
  }
  get userId(): IdValue {
    return this._userId;
  }
  get token() {
    return this._token;
  }
  get expiresAt() {
    return this._expiresAt;
  }
  get deviceInfo() {
    return this._deviceInfo;
  }
  get userAgent() {
    return this._userAgent;
  }
  get ipAddress() {
    return this._ipAddress;
  }
  get createdAt() {
    return this._createdAt;
  }
  get revokedAt() {
    return this._revokedAt;
  }
  get lastUsedAt() {
    return this._lastUsedAt;
  }
  get revoked() {
    return this._revoked;
  }
  get type() {
    return this._type;
  }

  // Métodos de negocio
  isExpired(): boolean {
    return new Date() > this._expiresAt;
  }

  isValid(): boolean {
    // Validación específica por tipo de token
    if (this._revoked) return false;
    if (this.isExpired()) return false;

    switch (this._type) {
      case 'access':
        // Puedes agregar lógica adicional para access tokens aquí
        return true;
      case 'refresh':
        // Ejemplo: podrías requerir que no haya sido usado después de cierto tiempo
        return true;
      case 'email_verification':
        // Ejemplo: podrías requerir que no haya sido usado previamente
        return true;
      case 'password_reset':
        // Ejemplo: podrías requerir que no haya sido usado previamente
        return true;
      case 'api_key':
        // Ejemplo: podrías validar longitud, formato, etc.
        return this._token.value.length >= 64;
      default:
        return true;
    }
  }

  revoke(): TokenEntity<T> {
    return new TokenEntity<T>({
      ...this.toSnapshot(),
      revoked: true,
      revokedAt: new Date(),
    });
  }

  updateLastUsed(): TokenEntity<T> {
    return new TokenEntity<T>({
      ...this.toSnapshot(),
      lastUsedAt: new Date(),
    });
  }

  private static getExpirationForType(type: TokenType): number {
    switch (type) {
      case 'access':
        return AUTH_LIMITS.ACCESS_TOKEN_EXPIRY;
      case 'refresh':
        return AUTH_LIMITS.REFRESH_TOKEN_EXPIRY;
      case 'email_verification':
        return AUTH_LIMITS.EMAIL_VERIFICATION_EXPIRY;
      case 'password_reset':
        return AUTH_LIMITS.PASSWORD_RESET_EXPIRY;
      case 'api_key':
        return 365 * 24 * 60 * 60 * 1000; // 1 año
      default:
        return AUTH_LIMITS.ACCESS_TOKEN_EXPIRY;
    }
  }

  private static validateTokenForType(type: TokenType, token: TokenValue) {
    if (type === 'api_key' && token.value.length < 64) {
      throw new Error('API Key demasiado corta');
    }
    // Puedes agregar más validaciones por tipo aquí
  }

  toSnapshot(): TokenSnapshot {
    return {
      id: this._id,
      userId: this._userId,
      token: this._token,
      type: this._type,
      expiresAt: this._expiresAt,
      deviceInfo: this._deviceInfo,
      userAgent: this._userAgent,
      ipAddress: this._ipAddress,
      createdAt: this._createdAt,
      revokedAt: this._revokedAt,
      lastUsedAt: this._lastUsedAt,
      revoked: this._revoked,
    };
  }

  static fromSnapshot<T extends TokenType>(snapshot: TokenSnapshot): TokenEntity<T> {
    return new TokenEntity<T>(snapshot);
  }

  /**
   * Crea un token nuevo con los datos mínimos, generando el resto automáticamente.
   * Puedes personalizar la generación de token y expiración según tu lógica de seguridad.
   */
  static create<T extends TokenType>(props: TokenProps): TokenEntity<T> {
    const now = new Date();
    // Si se provee un tokenValue externo (ej: JWT), úsalo; si no, genera uno aleatorio
    const token: TokenValue = props.tokenValue
      ? new TokenValue(props.tokenValue)
      : TokenValue.generate();
    this.validateTokenForType(props.type, token);
    const expiresAt = new Date(now.getTime() + this.getExpirationForType(props.type));

    // Validación: userId requerido para todos los tipos
    if (!props.userId) {
      throw new Error(`userId es obligatorio para tokens de tipo ${props.type}`);
    }

    return new TokenEntity<T>({
      id: new IdValue(),
      userId: props.userId,
      token,
      type: props.type,
      expiresAt,
      deviceInfo: props.deviceInfo,
      userAgent: props.userAgent,
      ipAddress: props.ipAddress,
      createdAt: now,
      revoked: false,
    });
  }

  hasChanges(): boolean {
    return !_.isEqual(this.toSnapshot(), this._initialSnapshot);
  }
}
