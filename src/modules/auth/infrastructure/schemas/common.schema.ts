/**
 * Common Auth Schemas
 *
 * Shared schemas used across multiple auth endpoints
 */

import { USER_STATUS, USER_STATUS_VALUES } from '@/modules/user/domain/constants/user.constants';
import { createRoute, z } from '@hono/zod-openapi';
import { ErrorCode, ERROR_CODES } from '@/shared/domain/error-codes';

// ===== COMMON RESPONSE SCHEMAS =====

export const authTokenResponseSchema = z
  .object({
    accessToken: z.string().openapi({
      description: 'JWT access token for API authentication',
      example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
    }),
    refreshToken: z.string().openapi({
      description: 'JWT refresh token for obtaining new access tokens',
      example: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
    }),
    expiresIn: z.number().openapi({
      description: 'Access token expiration time in seconds',
      example: 3600,
    }),
    tokenType: z.string().default('Bearer').openapi({
      description: 'Type of token (always Bearer)',
      example: 'Bearer',
    }),
  })
  .openapi('AuthTokenResponse');

export const userProfileSchema = z
  .object({
    id: z.string().uuid().openapi({
      description: 'Unique user identifier (UUID)',
      example: '550e8400-e29b-41d4-a716-446655440000',
    }),
    name: z.string().openapi({
      description: 'User full name',
      example: 'John Doe',
    }),
    email: z.string().email().openapi({
      description: 'User email address',
      example: 'user@example.com',
    }),
    status: z.enum(USER_STATUS_VALUES).openapi({
      description: 'Current account status',
      example: USER_STATUS.ACTIVE,
    }),
    emailVerifiedAt: z.string().datetime().nullable().openapi({
      description: 'Email verification timestamp (ISO 8601)',
      example: '2024-01-15T10:30:00.000Z',
    }),
  })
  .openapi('UserProfile');

/**
 * Standard API Response wrapper for auth endpoints
 */
export const authApiResponseSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z
    .object({
      success: z.boolean().openapi({
        description: 'Indicates if the request was successful',
        example: true,
      }),
      message: z.string().optional().openapi({
        description: 'Human-readable message describing the result',
        example: 'Operation completed successfully',
      }),
      data: dataSchema.optional().openapi({
        description: 'Response data (present on success)',
      }),
      error: z
        .object({
          code: z.string().openapi({
            description: 'Error code for programmatic handling',
            example: 'INVALID_CREDENTIALS',
          }),
          message: z.string().openapi({
            description: 'Human-readable error message',
            example: 'Invalid email or password',
          }),
          details: z.any().optional().openapi({
            description: 'Additional error details',
          }),
        })
        .optional()
        .openapi({
          description: 'Error information (present on failure)',
        }),
    })
    .openapi('AuthApiResponse');

// ===== ERROR RESPONSE SCHEMAS =====

export const authErrorResponseSchema = z
  .object({
    success: z.literal(false).openapi({
      description: 'Always false for error responses',
      example: false,
    }),
    error: z.object({
      code: z.enum(Object.keys(ERROR_CODES) as [string, ...string[]]).openapi({
        description: 'Specific error code for programmatic handling',
        example: ERROR_CODES.INVALID_CREDENTIALS.code,
      }),
      message: z.string().openapi({
        description: 'Human-readable error message',
        example: 'Invalid email or password',
      }),
    }),
  })
  .openapi('AuthErrorResponse');

// ===== OPENAPI TAG DEFINITIONS =====

export const AUTH_TAGS = {
  AUTHENTICATION: 'Authentication',
  EMAIL_VERIFICATION: 'Email Verification',
  PASSWORD_RESET: 'Password Reset',
  TOKEN_MANAGEMENT: 'Token Management',
} as const;

// ===== TYPE EXPORTS =====

export type AuthTokenResponse = z.infer<typeof authTokenResponseSchema>;
export type UserProfile = z.infer<typeof userProfileSchema>;
export type AuthErrorResponse = z.infer<typeof authErrorResponseSchema>;
