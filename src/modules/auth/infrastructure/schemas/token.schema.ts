/**
 * Token Validation Schemas
 *
 * Schemas for token validation endpoints
 */

import { z } from '@hono/zod-openapi';
import { authApiResponseSchema, userProfileSchema } from './common.schema';

// ===== RESPONSE SCHEMAS =====

export const validateTokenResponseSchema = authApiResponseSchema(
  z.object({
    user: userProfileSchema,
    tokenInfo: z.object({
      isValid: z.boolean().openapi({
        description: 'Whether the token is valid',
        example: true,
      }),
      expiresAt: z.string().datetime().openapi({
        description: 'Token expiration timestamp (ISO 8601)',
        example: '2024-01-15T14:30:00.000Z',
      }),
    }),
  }),
).openapi('ValidateTokenResponse');

// ===== TYPE EXPORTS =====

export type ValidateTokenResponse = z.infer<typeof validateTokenResponseSchema>;
