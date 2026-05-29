import { Context, Next } from 'hono';
import type { IJwtService } from '@/modules/auth/domain/interfaces/services.interfaces';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { jsonErrorResponse } from '@/shared/api-response';

/**
 * 🔐 AUTH MIDDLEWARE (GLOBAL)
 * Middleware de autenticación movido a la capa global
 * Maneja autenticación JWT y autorización por roles
 * Preserva toda la funcionalidad de seguridad existente
 */

export interface AuthMiddlewareConfig {
  jwtService: IJwtService;
  optional?: boolean; // Si es true, no falla si no hay token
}

export function createAuthMiddleware(config: AuthMiddlewareConfig) {
  return async (c: Context, next: Next) => {
    try {
      const authHeader = c.req.header('authorization');
      const token = config.jwtService.extractBearerToken(authHeader);

      if (!token) {
        if (config.optional) {
          return next();
        }
        return jsonErrorResponse(
          c,
          ERROR_CODES.TOKEN_MISSING
        );
      }

      const payload = await config.jwtService.verifyToken(token);
      if (!payload) {
        if (config.optional) {
          return next();
        }
        return jsonErrorResponse(
          c,
          ERROR_CODES.TOKEN_INVALID
        );
      }

      // Añadir información del usuario al contexto
      c.set('user', {
        id: payload.sub,
        email: payload.email,
        name: payload.name,
        status: payload.status,
        role: payload.role, // ⚠️ CRÍTICO: Incluir rol del JWT
      });

      return next();
    } catch (error) {
      
      if (config.optional) {
        return next();
      }

      return jsonErrorResponse(
        c,
        {
          ...ERROR_CODES.TOKEN_INVALID,
          stack: error instanceof Error ? error.stack : undefined,
          details: error,
        }
      );
    }
  };
}

/**
 * 🔒 MIDDLEWARE DE ROLES
 * Middleware para verificar roles específicos
 * Requiere que el usuario tenga uno de los roles especificados
 */
export function requireRole(roles: string[]) {
  return async (c: Context, next: Next) => {
    const user = c.get('user');

    if (!user) {
      return jsonErrorResponse(
        c,
        ERROR_CODES.TOKEN_MISSING
      );
    }

    if (!roles.includes(user.role)) {
      return jsonErrorResponse(
        c,
        ERROR_CODES.INSUFFICIENT_PERMISSIONS
      );
    }

    return next();
  };
}

/**
 * 🟢 MIDDLEWARE DE USUARIO ACTIVO
 * Middleware para verificar que el usuario esté activo
 * Bloquea usuarios con status diferente a 'active'
 */
export function requireActiveUser() {
  return async (c: Context, next: Next) => {
    const user = c.get('user');

    if (!user) {
      return jsonErrorResponse(
        c,
        ERROR_CODES.TOKEN_MISSING
      );
    }

    if (user.status !== 'active') {
      return jsonErrorResponse(
        c,
        ERROR_CODES.ACCOUNT_INACTIVE
      );
    }

    return next();
  };
}
