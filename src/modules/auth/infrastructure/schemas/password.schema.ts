/**
 * Password Reset Schemas
 *
 * Schemas for password reset requests and confirmations
 */

import { z } from '@hono/zod-openapi';
import { authApiResponseSchema } from './common.schema';

// ===== REQUEST SCHEMAS =====

export const passwordResetRequestSchema = z
  .object({
    email: z
      .string({ message: 'auth.email.required' })
      .email({ message: 'auth.email.invalid' })
      .openapi({
        description: 'Email address to send password reset link',
        example: 'user@example.com',
      }),
  })
  .openapi('PasswordResetRequest');

export const resetPasswordRequestSchema = z
  .object({
    token: z
      .string({ message: 'auth.token.required' })
      .min(1, { message: 'auth.token.required' })
      .openapi({
        description: 'Password reset token received via email',
        example: 'abc123def456ghi789',
      }),
    newPassword: z
      .string({ message: 'auth.password.required' })
      .min(8, { message: 'auth.new_password.min_length' })
      .openapi({
        description: 'New password (minimum 8 characters)',
        example: 'NewSecurePassword123!',
      }),
  })
  .openapi('ResetPasswordRequest');

// ===== RESPONSE SCHEMAS =====

export const passwordResetResponseSchema = authApiResponseSchema(
  z.object({
    message: z.string().openapi({
      description: 'Password reset request confirmation',
      example: 'If the email exists, a password reset link has been sent',
    }),
  }),
).openapi('PasswordResetResponse');

export const resetPasswordResponseSchema = authApiResponseSchema(
  z.object({
    message: z.string().openapi({
      description: 'Password reset success message',
      example: 'Password reset successfully',
    }),
  }),
).openapi('ResetPasswordResponse');

// ===== TYPE EXPORTS =====

export type PasswordResetRequest = z.infer<typeof passwordResetRequestSchema>;
export type ResetPasswordRequest = z.infer<typeof resetPasswordRequestSchema>;
export type PasswordResetResponse = z.infer<typeof passwordResetResponseSchema>;
export type ResetPasswordResponse = z.infer<typeof resetPasswordResponseSchema>;
