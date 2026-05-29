import { Context, Next } from 'hono';
import { jsonErrorResponse } from '@/shared/api-response';
import { ERROR_CODES } from '@/shared/domain/error-codes';

/**
 * CsrfService
 * Servicio global para protección anti-CSRF
 */
export class CsrfService {
  /**
   * Middleware anti-CSRF simple
   */
  static createCSRFProtection() {
    return async (c: Context, next: Next) => {
      const method = c.req.method;
      if (['POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) {
        const contentType = c.req.header('content-type');
        const origin = c.req.header('origin');
        const referer = c.req.header('referer');
        if (contentType?.includes('application/json')) {
          if (!origin && !referer) {
            return jsonErrorResponse(
              c,
              ERROR_CODES.BLOCKED_BY_CSRF_PROTECTION
            );
          }
        }
      }
      await next();
    };
  }
}
