import { AUTH_ACTION } from '../constants/auth.constants';
import type { AuthAction } from '../types/auth.types';
import { IdValue } from '@/shared/domain/shared.value-objects';

export interface SessionProps {
  userId?: string;
  ipAddress: string;
  userAgent: string;
  deviceInfo?: string;
  action: AuthAction;
  success: boolean;
  failureReason?: string;
  metadata?: Record<string, any>;
  mfaVerified?: boolean;
}

export interface SessionSnapshot {
  id: string;
  userId: string;
  ipAddress: string;
  userAgent: string;
  deviceInfo: string;
  action: AuthAction;
  success: boolean;
  failureReason?: string;
  metadata?: Record<string, any>;
  mfaVerified: boolean;
  createdAt?: Date;
}

export class SessionEntity {
  readonly id: IdValue;
  readonly userId?: string;
  readonly ipAddress: string;
  readonly userAgent: string;
  readonly action: AuthAction;
  readonly success: boolean;
  readonly failureReason?: string;
  readonly metadata?: Record<string, any>;
  readonly mfaVerified: boolean;
  readonly deviceInfo: string;
  readonly createdAt: Date;

  private constructor(props: SessionSnapshot) {
    this.id = props.id ? new IdValue(props.id) : new IdValue();
    this.userId = props.userId;
    this.ipAddress = props.ipAddress;
    this.userAgent = props.userAgent;
    this.deviceInfo = props.deviceInfo;
    this.action = props.action;
    this.success = props.success;
    this.failureReason = props.failureReason;
    this.metadata = props.metadata;
    this.mfaVerified = props.mfaVerified;
    this.createdAt = props.createdAt || new Date();
  }

  /**
   * Verifica si el userId está definido
   */
  public hasUserId(): boolean {
    return typeof this.userId !== 'undefined';
  }

  /**
   * Crea una sesión
   */
  public static create(props: SessionProps): SessionEntity {
    return new SessionEntity({
      ...props,
      id: crypto.randomUUID(),
      userId: props.userId || 'unknown',
      success: props.success,
      createdAt: new Date(),
      mfaVerified: props.mfaVerified || false,
      userAgent: props.userAgent || 'unknown',
      deviceInfo: props.deviceInfo || 'unknown',
    });
  }

  toSnapshot(): SessionSnapshot {
    return {
      id: this.id.value,
      userId: this.userId || 'unknown',
      ipAddress: this.ipAddress,
      userAgent: this.userAgent,
      deviceInfo: this.deviceInfo,
      action: this.action,
      success: this.success,
      failureReason: this.failureReason,
      metadata: this.metadata,
      mfaVerified: this.mfaVerified,
      createdAt: this.createdAt,
    };
  }

  static fromSnapshot(snapshot: SessionSnapshot): SessionEntity {
    return new SessionEntity({
      id: snapshot.id,
      userId: snapshot.userId,
      ipAddress: snapshot.ipAddress,
      userAgent: snapshot.userAgent,
      deviceInfo: snapshot.deviceInfo,
      action: snapshot.action,
      success: snapshot.success,
      failureReason: snapshot.failureReason,
      metadata: snapshot.metadata,
      mfaVerified: snapshot.mfaVerified,
      createdAt: snapshot.createdAt,
    });
  }

  /**
   * Verifica si es una acción de login
   */
  public isLoginAction(): boolean {
    return this.action === AUTH_ACTION.LOGIN;
  }

  /**
   * Verifica si es una acción de registro
   */
  public isRegisterAction(): boolean {
    return this.action === AUTH_ACTION.REGISTER;
  }

  /**
   * Verifica si es una acción fallida
   */
  public isFailure(): boolean {
    return !this.success;
  }

  /**
   * Obtiene el nivel de riesgo de la sesión
   */
  public getRiskLevel(): 'low' | 'medium' | 'high' | 'critical' {
    if (!this.success) {
      if (this.action === AUTH_ACTION.FAILED_LOGIN) return 'medium';
      if (this.action === AUTH_ACTION.ACCOUNT_LOCKED) return 'high';
      return 'low';
    }
    if (this.metadata?.suspiciousActivity) return 'critical';
    if (this.metadata?.newDevice) return 'medium';
    if (this.metadata?.newLocation) return 'medium';
    return 'low';
  }
}
