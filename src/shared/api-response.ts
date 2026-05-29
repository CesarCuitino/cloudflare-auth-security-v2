import { z } from '@hono/zod-openapi';
import type { AppContext } from '@/middlewares/config.middleware';
import type { ContentfulStatusCode } from 'hono/utils/http-status';

export interface ApiResponseSuccess<T> {
  success: true;
  data: T;
  message?: string;
  meta?: Record<string, any>;
}

export interface ApiResponseError {
  success: false;
  error: {
    message: string;
    status?: number;
    code: string;
    details?: any;
    stack?: string;
    meta?: Record<string, any>;
  };
}

export type ApiResponse<T> = ApiResponseSuccess<T> | ApiResponseError;

/**
 * Devuelve una respuesta de error consistente usando un objeto de ERROR_CODES como base.
 * Puedes sobrescribir cualquier campo usando el spread operator.
 *
 * Ejemplo:
 *   return jsonErrorResponse(c, {
 *     ...ERROR_CODES.RATE_LIMIT_EXCEEDED,
 *     meta: { retryAfter },
 *     message: 'Custom message if needed',
 *     details: { ... }
 *   });
 */
export function jsonErrorResponse(
  c: AppContext,
  errorObj: {
    code: string;
    message: string;
    status: ContentfulStatusCode;
    stack?: string;
    meta?: Record<string, any>;
    details?: any;
  }
) {
  return c.json(
    {
      success: false,
      error: {
        code: errorObj.code,
        message: errorObj.message,
        status: errorObj.status,
        details: errorObj.details,
        stack: errorObj.stack,
        meta: errorObj.meta,
      },
    },
    errorObj.status,
  );
}

export function objErrorResponse(
  errorObj: { code: string; message: string; status: ContentfulStatusCode; stack?: string; meta?: Record<string, any> }, //ERROR_CODES
  error: unknown = null,
  customMessage?: string,
) {
  return {
    success: false,
    error: {
      code: errorObj.code,
      message: customMessage || errorObj.message,
      details: error,
      stack: errorObj.stack,
      status: errorObj.status,
      meta: errorObj.meta,
    },
  };
}

export function jsonSuccessResponse(
  c: AppContext,
  data: any,
  message: string = 'Operation successful',
  status: ContentfulStatusCode = 200,
  meta?: Record<string, any>,
) {
  return c.json(
    {
      success: true,
      message,
      data,
      meta,
    },
    status,
  );
}

export const apiResponseErrorSchema = z.object({
  success: z.literal(false),
  error: z.object({
    code: z.string(),
    message: z.string(),
    status: z.number().optional(),
    details: z.any().optional(),
    stack: z.string().optional(),
    meta: z.record(z.any()).optional(),
  }),
});

export const apiResponseSuccessSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z.object({
    success: z.literal(true),
    data: dataSchema,
    message: z.string().optional(),
    meta: z.record(z.any()).optional(),
  });

export const apiResponseSchema = <T extends z.ZodTypeAny>(dataSchema: T) =>
  z.union([apiResponseSuccessSchema(dataSchema), apiResponseErrorSchema]);
