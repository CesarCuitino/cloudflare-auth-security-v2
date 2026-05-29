/**
 * Registration Schemas
 *
 * Schemas for user registration and email verification
 */

import { z } from '@hono/zod-openapi';
import { userProfileSchema } from './common.schema';
import { apiResponseSchema } from '@/shared/api-response';

// ===== REQUEST SCHEMAS =====

export const registerRequestSchema = z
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
      .min(8, { message: 'auth.password.min_length' })
      .openapi({
        description: 'User password (minimum 8 characters)',
        example: 'SecurePassword123!',
      }),
  })
  .openapi('RegisterRequest');

export const verifyEmailRequestSchema = z
  .object({
    token: z
      .string({ message: 'auth.token.required' })
      .min(1, { message: 'auth.token.required' })
      .openapi({
        description: 'Email verification token received via email',
        example: 'abc123def456ghi789',
      }),
  })
  .openapi('VerifyEmailRequest');

// ===== RESPONSE SCHEMAS =====
// Solo el schema de datos específico

const registerDataSchema = z.object({
  user: userProfileSchema,
  message: z.string().openapi({
    description: 'Success message with next steps',
    example: 'Account created successfully. Please check your email to verify your account.',
  }),
});
export const registerResponseSchema =
  apiResponseSchema(registerDataSchema).openapi('RegisterResponse');

const verifyEmailDataSchema = z.object({
  user: userProfileSchema,
  message: z.string().openapi({
    description: 'Email verification success message',
    example: 'Email verified successfully',
  }),
});
export const verifyEmailResponseSchema =
  apiResponseSchema(verifyEmailDataSchema).openapi('VerifyEmailResponse');

// ===== TYPE EXPORTS =====

export type RegisterRequest = z.infer<typeof registerRequestSchema>;
export type RegisterResponse = z.infer<typeof registerResponseSchema>;
export type VerifyEmailRequest = z.infer<typeof verifyEmailRequestSchema>;
export type VerifyEmailResponse = z.infer<typeof verifyEmailResponseSchema>;
