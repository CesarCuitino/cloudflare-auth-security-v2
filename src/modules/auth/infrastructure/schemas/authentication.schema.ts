/**
 * Authentication Schemas
 *
 * Schemas for login, logout, and token refresh
 */

import { z } from '@hono/zod-openapi';
import { authApiResponseSchema, userProfileSchema, authTokenResponseSchema } from './common.schema';

// ===== REQUEST SCHEMAS =====

export const loginRequestSchema = z
  .object({
    email: z
      .string({ message: 'auth.email.required' })
      .email({ message: 'auth.email.invalid' })
      .openapi({
        description: 'User email address',
        example: 'user@example.com',
      }),
    password: z
      .string({ message: 'auth.password.required' })
      .min(1, { message: 'auth.password.required' })
      .openapi({
        description: 'User password',
        example: 'SecurePassword123!',
      }),
  })
  .openapi('LoginRequest');

export const refreshTokenRequestSchema = z
  .object({
    refreshToken: z
      .string({ message: 'auth.refresh_token.required' })
      .min(1, { message: 'auth.refresh_token.required' })
      .openapi({
        description: 'Refresh token to generate new access token',
        example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
      }),
  })
  .openapi('RefreshTokenRequest');

export const logoutRequestSchema = z
  .object({
    refreshToken: z.string().optional().openapi({
      description: 'Refresh token to invalidate (optional)',
      example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
    }),
  })
  .openapi('LogoutRequest');

// ===== RESPONSE SCHEMAS =====

export const loginResponseSchema = authApiResponseSchema(
  z.object({
    user: userProfileSchema,
    tokens: authTokenResponseSchema,
  }),
).openapi('LoginResponse');

export const refreshTokenResponseSchema =
  authApiResponseSchema(authTokenResponseSchema).openapi('RefreshTokenResponse');

export const logoutResponseSchema = authApiResponseSchema(
  z.object({
    message: z.string().openapi({
      description: 'Logout success message',
      example: 'Logged out successfully',
    }),
  }),
).openapi('LogoutResponse');

// ===== TYPE EXPORTS =====

export type LoginRequest = z.infer<typeof loginRequestSchema>;
export type RefreshTokenRequest = z.infer<typeof refreshTokenRequestSchema>;
export type LogoutRequest = z.infer<typeof logoutRequestSchema>;
export type LoginResponse = z.infer<typeof loginResponseSchema>;
export type RefreshTokenResponse = z.infer<typeof refreshTokenResponseSchema>;
export type LogoutResponse = z.infer<typeof logoutResponseSchema>;
