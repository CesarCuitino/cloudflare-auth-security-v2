/**
 * 🔐 USER SCHEMAS
 * Esquemas Zod para validación de rutas de usuario
 */

import { z } from '@hono/zod-openapi';
import { uuid } from 'zod/v4';
import {
  USER_LIMITS,
  USER_STATUS_VALUES,
  USER_ROLE_VALUES,
  USER_ROLE,
  USER_STATUS,
} from '@/modules/user/domain/constants/user.constants';
import { isValidEmail, isValidUuid } from '@/shared/domain/validation.utils';

const createId = () => uuid().toString();

// Esquema base para errores
const errorResponseSchema = z
  .object({
    success: z.boolean().openapi({
      example: false,
    }),
    error: z.object({
      code: z.string().openapi({
        example: 'USER_NOT_FOUND',
      }),
      message: z.string().openapi({
        example: 'User not found',
      }),
    }),
  })
  .openapi('ErrorResponse');

// Esquema para crear usuario
export const createUserRequestSchema = z
  .object({
    email: z
      .string()
      .refine(isValidEmail, {
        message: 'Invalid email format',
      })
      .openapi({
        example: 'john.doe@example.com',
        description: 'User email address',
      }),
    password: z
      .string()
      .min(USER_LIMITS.MIN_PASSWORD_LENGTH)
      .openapi({
        example: 'SecurePassword123!',
        description: `Password (minimum ${USER_LIMITS.MIN_PASSWORD_LENGTH} characters)`,
      }),
  })
  .openapi('CreateUserRequest');

export const userCreatedResponseSchema = z
  .object({
    success: z.boolean().openapi({
      example: true,
    }),
    data: z.object({
      id: z.string().openapi({
        example: createId(),
        description: 'Unique user identifier',
      }),
      message: z.string().openapi({
        example: 'User created successfully',
        description: 'Success message',
      }),
    }),
  })
  .openapi('UserCreatedResponse');

// Esquema para actualizar usuario
export const updateUserRequestSchema = z
  .object({
    email: z.string().email().optional().openapi({
      example: 'john.updated@example.com',
      description: 'User email address',
    }),
    passwordHash: z
      .string()
      .min(USER_LIMITS.MIN_PASSWORD_LENGTH)
      .optional()
      .openapi({
        example: 'NewSecurePassword123!',
        description: `Password (minimum ${USER_LIMITS.MIN_PASSWORD_LENGTH} characters)`,
      }),
    status: z.enum(USER_STATUS_VALUES).optional().openapi({
      example: USER_STATUS.ACTIVE,
      description: 'User status',
    }),
    role: z.enum(USER_ROLE_VALUES).optional().openapi({
      example: USER_ROLE.SUBSCRIBED,
      description: 'User role',
    }),
  })
  .openapi('UpdateUserRequest');

export const userUpdatedResponseSchema = z
  .object({
    success: z.boolean().openapi({
      example: true,
    }),
    data: z.object({
      id: z.string().openapi({
        example: createId(),
        description: 'Unique user identifier',
      }),
      message: z.string().openapi({
        example: 'User updated successfully',
        description: 'Success message',
      }),
    }),
  })
  .openapi('UserUpdatedResponse');

// Esquema para cambiar contraseña
export const changePasswordRequestSchema = z
  .object({
    currentPassword: z.string().openapi({
      example: 'CurrentPassword123!',
      description: 'Current user password',
    }),
    newPassword: z
      .string()
      .min(USER_LIMITS.MIN_PASSWORD_LENGTH)
      .openapi({
        example: 'NewSecurePassword123!',
        description: `New password (minimum ${USER_LIMITS.MIN_PASSWORD_LENGTH} characters)`,
      }),
  })
  .openapi('ChangePasswordRequest');

export const passwordChangedResponseSchema = z
  .object({
    success: z.boolean().openapi({
      example: true,
    }),
    data: z.object({
      message: z.string().openapi({
        example: 'Password changed successfully',
        description: 'Success message',
      }),
    }),
  })
  .openapi('PasswordChangedResponse');

// Esquema para respuesta de usuario
export const userResponseSchema = z
  .object({
    user: z.object({
      id: z.string().openapi({
        example: createId(),
        description: 'Unique user identifier',
      }),
      email: z.string().email().openapi({
        example: 'john.doe@example.com',
        description: 'User email address',
      }),
      status: z.enum(USER_STATUS_VALUES).openapi({
        example: USER_STATUS.ACTIVE,
        description: 'User status',
      }),
      role: z.enum(USER_ROLE_VALUES).openapi({
        example: USER_ROLE.SUBSCRIBED,
        description: 'User role',
      }),
      emailVerified: z.boolean().openapi({
        example: true,
        description: 'Whether the user has verified their email',
      }),
      createdAt: z.string().openapi({
        example: new Date().toISOString(),
        description: 'User creation timestamp',
      }),
      updatedAt: z.string().nullable().openapi({
        example: new Date().toISOString(),
        description: 'Last update timestamp',
      }),
    }),
  })
  .openapi('UserResponse');

// Esquema para respuesta de eliminación de usuario
export const userDeletedResponseSchema = z
  .object({
    success: z.boolean().openapi({
      example: true,
    }),
    data: z.object({
      id: z.string().openapi({
        example: createId(),
        description: 'Unique user identifier',
      }),
      message: z.string().openapi({
        example: 'User deleted successfully',
        description: 'Success message',
      }),
    }),
  })
  .openapi('UserDeletedResponse');

/**
 * Parameter schemas
 */
export const userParamsSchema = z
  .object({
    id: z
      .string()
      .refine(isValidUuid, {
        message: 'Invalid UUID format',
      })
      .openapi({
        description: 'User ID (UUID)',
        example: '550e8400-e29b-41d4-a716-446655440000',
      }),
  })
  .openapi('UserParams');

export const usersQuerySchema = z
  .object({
    page: z
      .string()
      .optional()
      .default('1')
      .transform((val) => parseInt(val, 10))
      .pipe(z.number().min(1))
      .openapi({
        description: 'Page number for pagination',
        example: '1',
        default: '1',
      }),
    pageSize: z
      .string()
      .optional()
      .default('10')
      .transform((val) => parseInt(val, 10))
      .pipe(z.number().min(1).max(100))
      .openapi({
        description: 'Number of items per page (max 100)',
        example: '10',
        default: '10',
      }),
    status: z.enum(USER_STATUS_VALUES).optional().openapi({
      description: 'Filter by account status',
      example: USER_STATUS.ACTIVE,
    }),
    onlyActive: z
      .string()
      .optional()
      .default('false')
      .transform((val) => val === 'true')
      .openapi({
        description: 'Filter to show only active users',
        example: 'true',
        default: 'false',
      }),
  })
  .openapi('UsersQuery');

/**
 * Standard API Response wrapper
 * This matches your existing API response structure
 */
export const apiResponseSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z
    .object({
      success: z.boolean().openapi({
        description: 'Indicates if the request was successful',
        example: true,
      }),
      message: z.string().openapi({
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
            example: 'USER_NOT_FOUND',
          }),
          details: z.any().optional().openapi({
            description: 'Additional error details',
          }),
        })
        .optional()
        .openapi({
          description: 'Error information (present on failure)',
        }),
      meta: z
        .object({
          requestId: z.string().openapi({
            description: 'Unique request identifier for tracking',
            example: 'req_1234567890_abc123',
          }),
          timestamp: z.string().datetime().openapi({
            description: 'Response timestamp (ISO 8601)',
            example: '2024-01-15T10:30:00.000Z',
          }),
          version: z.string().optional().openapi({
            description: 'API version',
            example: '1.0.0',
          }),
        })
        .optional()
        .openapi({
          description: 'Response metadata',
        }),
    })
    .openapi('ApiResponse');

// Esquema para respuesta paginada de usuarios
export const paginatedResponseSchema = <T extends z.ZodTypeAny>(itemSchema: T) =>
  z
    .object({
      success: z.boolean().openapi({
        example: true,
      }),
      data: z.object({
        data: z
          .array(
            z.object({
              id: z.string().openapi({
                example: createId(),
                description: 'Unique user identifier',
              }),
              email: z.string().email().openapi({
                example: 'john.doe@example.com',
                description: 'User email address',
              }),
              status: z.enum(USER_STATUS_VALUES).openapi({
                example: USER_STATUS.ACTIVE,
                description: 'User status',
              }),
              role: z.enum(USER_ROLE_VALUES).openapi({
                example: USER_ROLE.SUBSCRIBED,
                description: 'User role',
              }),
              emailVerified: z.boolean().openapi({
                example: true,
                description: 'Whether the user has verified their email',
              }),
              createdAt: z.string().openapi({
                example: new Date().toISOString(),
                description: 'User creation timestamp',
              }),
              updatedAt: z.string().nullable().openapi({
                example: new Date().toISOString(),
                description: 'Last update timestamp',
              }),
            }),
          )
          .openapi({
            description: 'Array of users',
          }),
        pagination: z
          .object({
            total: z.number().int().openapi({
              example: 100,
              description: 'Total number of users',
            }),
            page: z.number().int().openapi({
              example: 1,
              description: 'Current page number',
            }),
            limit: z.number().int().openapi({
              example: 10,
              description: 'Number of users per page',
            }),
            totalPages: z.number().int().openapi({
              example: 10,
              description: 'Total number of pages',
            }),
          })
          .openapi({
            description: 'Pagination information',
          }),
      }),
    })
    .openapi('PaginatedResponse');

// ===== COMPOSED RESPONSE SCHEMAS =====

export const singleUserResponseSchema =
  apiResponseSchema(userResponseSchema).openapi('SingleUserResponse');
export const paginatedUsersResponseSchema = apiResponseSchema(
  paginatedResponseSchema(userResponseSchema),
).openapi('PaginatedUsersResponse');
export const userListResponseSchema = apiResponseSchema(z.array(userResponseSchema)).openapi(
  'UserListResponse',
);

// ===== TYPE EXPORTS =====

export type UserResponse = z.infer<typeof userResponseSchema>;
export type CreateUserRequest = z.infer<typeof createUserRequestSchema>;
export type UpdateUserRequest = z.infer<typeof updateUserRequestSchema>;
export type UserParams = z.infer<typeof userParamsSchema>;
export type UsersQuery = z.infer<typeof usersQuerySchema>;
export type SingleUserResponse = z.infer<typeof singleUserResponseSchema>;
export type PaginatedUsersResponse = z.infer<typeof paginatedUsersResponseSchema>;
export type UserListResponse = z.infer<typeof userListResponseSchema>;

// ===== OPENAPI TAG DEFINITIONS =====

export const USER_TAGS = {
  USERS: 'Users',
  ADMIN: 'Admin',
  EMAIL_VERIFICATION: 'Email Verification',
  ACCOUNT_MANAGEMENT: 'Account Management',
  SYSTEM: 'System',
} as const;

// Exportar todos los esquemas
export const userSchemas = {
  createUserRequestSchema,
  userCreatedResponseSchema,
  updateUserRequestSchema,
  userUpdatedResponseSchema,
  changePasswordRequestSchema,
  passwordChangedResponseSchema,
  userResponseSchema,
  userDeletedResponseSchema,
  paginatedUsersResponseSchema,
  errorResponseSchema,
};
