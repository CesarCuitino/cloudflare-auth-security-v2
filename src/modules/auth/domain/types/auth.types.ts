import {
  AUTH_ACTION,
  TOKEN_TYPE,
  AUTH_STATUS,
  SESSION_STATUS,
  SECURITY_LEVEL,
} from '@/modules/auth/domain/constants/auth.constants';

export type AuthAction = (typeof AUTH_ACTION)[keyof typeof AUTH_ACTION];
export type TokenType = (typeof TOKEN_TYPE)[keyof typeof TOKEN_TYPE];
export type AuthStatus = (typeof AUTH_STATUS)[keyof typeof AUTH_STATUS];
export type SessionStatus = (typeof SESSION_STATUS)[keyof typeof SESSION_STATUS];
export type SecurityLevel = (typeof SECURITY_LEVEL)[keyof typeof SECURITY_LEVEL];
//export type AuthErrorCode = typeof AUTH_ERROR_CODE[keyof typeof AUTH_ERROR_CODE];
//export type OpenApiErrorCode = typeof OPENAPI_ERROR_CODE[keyof typeof OPENAPI_ERROR_CODE];

export type AuthSession = {
  id?: string;
  userId?: string;
  ipAddress: string;
  userAgent?: string;
  action: string;
  success: boolean;
  failureReason?: string;
  createdAt?: Date;
  mfaVerified?: SessionStatus;
};
