/**
 * 📥 AUTH REQUEST DTOs
 * Data Transfer Objects para las solicitudes de autenticación
 * Centralizados en la capa de aplicación para mejor organización
 */

export interface AuthTokensResponse {
  readonly accessToken: string;
  readonly refreshToken: string;
}

export interface HealthCheckResponseDto {
  readonly status: 'ok' | 'degraded' | 'down';
  readonly message: string;
  readonly timestamp: Date;
  readonly version?: string;
  readonly services?: {
    readonly database: 'ok' | 'down';
    readonly email: 'ok' | 'down';
    readonly auth: 'ok' | 'down';
  };
}

export interface RequestContextDto {
  readonly ipAddress: string;
  readonly userAgent: string;
  readonly deviceInfo: string;
}

export interface AuthErrorResponseDto {
  success: false;
  error: {
    readonly code: string;
    readonly message: string;
    readonly details?: Record<string, any>;
    readonly timestamp: Date;
  };
  readonly requestId?: string;
}

export interface UserProfileResponseDto {
  readonly id: string;
  readonly name: string;
  readonly email: string;
  readonly status: string;
  readonly role: string;
  readonly emailVerifiedAt?: Date | null;
  readonly createdAt: Date;
}

export interface SessionInfoDto {
  id: string;
  ipAddress: string;
  deviceInfo?: string;
  createdAt: Date;
  expiresAt: Date;
}

// ========================================================================================
// 🎯 AUTHENTICATION DTOs
// ========================================================================================

export interface RegisterRequestDto extends RequestContextDto {
  readonly email: string;
  readonly password: string;
}
export interface RegisterResponseDto {
  userId?: string;
  verificationRequired: boolean;
}

export interface LoginRequestDto extends RequestContextDto {
  readonly email: string;
  readonly password: string;
  readonly rememberMe: boolean;
}
export interface LoginResponseDto {
  tokens: AuthTokensResponse;
}

export interface VerifyEmailRequestDto extends RequestContextDto {
  readonly token: string;
}
export interface VerifyEmailResponseDto {
  readonly emailVerified: boolean;
  readonly verifiedAt: Date;
  readonly userId: string;
}

export interface LogoutRequestDto extends RequestContextDto {
  readonly refreshToken: string;
}

// ========================================================================================
// 🎯 PASSWORD MANAGEMENT REQUEST DTOs
// ========================================================================================

export interface ResetPasswordInitiateRequestDto extends RequestContextDto {
  readonly email: string;
}
export interface ResetPasswordInitiateResponseDto {}

export interface ResetPasswordConfirmRequestDto extends RequestContextDto {
  readonly token: string;
  readonly newPassword: string;
}
export interface ResetPasswordConfirmResponseDto {}

export interface ChangePasswordRequestDto extends RequestContextDto {
  readonly currentPassword: string;
  readonly newPassword: string;
}
export interface ChangePasswordResponseDto {
  tokensRevoked: boolean;
}

// ========================================================================================
// 🎯 UTILITY TYPES FOR TESTING
// ========================================================================================
/*
export const AuthRequestDtosTestUtils = {

  createValidRequests() {
    return {
      register: {
        name: 'John Doe',
        email: 'john@example.com',
        password: 'TestPassword123!',
        ipAddress: '127.0.0.1',
        userAgent: 'Test Agent',
        role: 'guest' as USER_ROLE,
      } as RegisterRequestDto,

      login: {
        email: 'john@example.com',
        password: 'TestPassword123!',
        ipAddress: '127.0.0.1',
        userAgent: 'Test Agent',
        rememberMe: false,
      } as LoginRequestDto,

      verifyEmail: {
        token: 'test-verification-token-123456789012345678901234',
      } as VerifyEmailRequestDto,

      refreshToken: {
        refreshToken: 'test-refresh-token-123456789012345678901234',
      } as RefreshTokenRequestDto,

      logout: {
        refreshToken: 'test-refresh-token-123456789012345678901234',
        ipAddress: '127.0.0.1',
        userAgent: 'Test Agent',
      } as LogoutRequestDto,

      requestPasswordReset: {
        email: 'john@example.com',
        ipAddress: '127.0.0.1',
        userAgent: 'Test Agent',
      } as PasswordResetRequestDto,

      resetPassword: {
        token: 'test-reset-token-123456789012345678901234',
        newPassword: 'NewPassword123!',
        ipAddress: '127.0.0.1',
        userAgent: 'Test Agent',
      } as ResetPasswordRequestDto,
    };
  },

  createInvalidRequests() {
    return {
      register: {
        name: '',
        email: 'invalid-email',
        password: '123',
        ipAddress: '',
      } as RegisterRequestDto,

      login: {
        email: 'invalid-email',
        password: '',
        ipAddress: '',
      } as LoginRequestDto,
    };
  },
};*/
