// ========================================================================================
// 🎯 CONFIGURATION
// ========================================================================================

export interface AuthConfig {
  tokenExpiry: {
    access: number;
    refresh: number;
    emailVerification: number;
    passwordReset: number;
  };
  security: {
    maxLoginAttempts: number;
    lockoutDuration: number;
    passwordMinLength: number;
    requireEmailVerification: boolean;
    enableTwoFactor: boolean;
  };
  session: {
    maxConcurrentSessions: number;
    inactivityTimeout: number;
    extendOnActivity: boolean;
  };
}

export * from './profile.entities';
export * from './token.entities';
export * from './session.entities';
