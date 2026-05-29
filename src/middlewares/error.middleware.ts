import { type ErrorHandler } from 'hono';
import { HTTPException } from 'hono/http-exception';
import { ZodError } from 'zod';
import { type StatusCode } from 'hono/utils/http-status';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { DomainError } from '@/shared/domain/shared.domain-error';
import type { ApiResponseError } from '@/shared/api-response';

/**
 * 🛡️ ERROR MIDDLEWARE CENTRALIZADO
 *
 * Maneja todos los errores de la aplicación de forma consistente:
 * - ZodError: Errores de validación
 * - DomainError: Errores de lógica de negocio
 * - HTTPException: Errores HTTP
 * - Error genérico: Errores no clasificados
 */
export const errorHandler: ErrorHandler = async (err, c) => {
  const log = c.get('log') || console;
  let statusCode: StatusCode = 500;
  let response: ApiResponseError;

  // ============================================================================
  // MANEJO DE ERRORES DOMAIN (LÓGICA DE NEGOCIO)
  // ============================================================================
  if (err instanceof DomainError) {
    response = {
      success: false,
      error: {
        code: err.code || ERROR_CODES.BAD_REQUEST.code,
        message: err.message, // Ya viene localizado desde DomainError
        status: ERROR_CODES.BAD_REQUEST.status,
      },
    };
    log.warn({ err }, 'Error de dominio');

    // ============================================================================
    // MANEJO DE ERRORES ZOD (VALIDACIÓN)
    // ============================================================================
  } else if (err instanceof ZodError) {
    // Crear mensaje de validación legible
    const issues = err.issues
      .map((issue) => {
        const path = issue.path.join('.');
        return `${path}: ${issue.message}`;
      })
      .join('; ');

    response = {
      success: false,
      error: {
        code: ERROR_CODES.VALIDATION_ERROR.code,
        message: ERROR_CODES.VALIDATION_ERROR.message,
        details: issues,
        status: ERROR_CODES.VALIDATION_ERROR.status,
      },
    };
    log.warn({ err: err.flatten() }, 'Error de validación de Zod');
  } else if (err && err.name === 'ZodError' && typeof err.message === 'string') {
    // Caso especial: error serializado por OpenAPIHono

    response = {
      success: false,
      error: {
        code: ERROR_CODES.VALIDATION_ERROR.code,
        message: ERROR_CODES.VALIDATION_ERROR.message,
        details: err.message,
        status: ERROR_CODES.VALIDATION_ERROR.status,
      },
    };
    log.warn({ err }, 'Error de validación serializado');

    // ============================================================================
    // MANEJO DE ERRORES HTTP
    // ============================================================================
  } else if (err instanceof HTTPException) {

    response = {
      success: false,
      error: {
        code: ERROR_CODES.HTTP_EXCEPTION.code,
        message: err.message || ERROR_CODES.HTTP_EXCEPTION.message,
        status: err.status || ERROR_CODES.HTTP_EXCEPTION.status,
      },
    };
    log.warn({ err }, 'Excepción HTTP');

    // ============================================================================
    // MANEJO DE ERRORES INTERNOS DEL SERVIDOR
    // ============================================================================
  } else if (err instanceof Error && err.message.includes('Internal Server Error')) {
    response = {
      success: false,
      error: {
        code: ERROR_CODES.INTERNAL_ERROR.code,
        message: ERROR_CODES.INTERNAL_ERROR.message,
        status: ERROR_CODES.INTERNAL_ERROR.status,
      },
    };
    log.error({ err }, 'Error interno del servidor');

    // ============================================================================
    // MANEJO DE ERRORES DESCONOCIDOS
    // ============================================================================
  } else {
    response = {
      success: false,
      error: {
        code: ERROR_CODES.UNKNOWN_ERROR.code,
        message: ERROR_CODES.UNKNOWN_ERROR.message,
        status: ERROR_CODES.UNKNOWN_ERROR.status,
      },
    };
    log.error({ err }, 'Error desconocido');
  }

  // Incluir stack trace solo en desarrollo
  const isDevelopment = c.env?.NODE_ENV === 'development';
  if (isDevelopment && err instanceof Error) {
    response.error.stack = err.stack;
  }

  return c.json(response, statusCode);
};
