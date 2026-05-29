import type { OpenAPIHono } from '@hono/zod-openapi';
import {
  registerRequestSchema,
  verifyEmailRequestSchema,
  loginRequestSchema,
  passwordResetRequestSchema,
  resetPasswordRequestSchema,
  logoutRequestSchema,
  registerResponseSchema,
  verifyEmailResponseSchema,
  loginResponseSchema,
  passwordResetResponseSchema,
  resetPasswordResponseSchema,
  logoutResponseSchema,
  validateTokenResponseSchema,
  authErrorResponseSchema,
  AUTH_TAGS,
} from './schemas';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { jsonSuccessResponse } from '@/shared/api-response';
import { ServiceContainer } from '@/config/services';
import type { ILogger } from '@/services/logger/logger.service';
import { Bindings } from '@/config/env';
import { DomainError } from '@/shared/domain/shared.domain-error';

// Logger desacoplado
const logger: ILogger = ServiceContainer.getLogger();

// ===== MIDDLEWARE DE INYECCIÓN DE DEPENDENCIAS =====
const injectAuthController = async (c: any, next: () => Promise<void>) => {
  try {
    const authController = ServiceContainer.getAuthController();
    c.set('authController', authController);
    await next();
  } catch (error) {
    logger.error(
      'Failed to initialize auth dependencies:',
      error instanceof Error ? error : new Error(String(error)),
    );
    return c.json(
      {
        success: false,
        message: 'Internal server error during auth service initialization',
        error: { code: 'AUTH_SERVICE_INITIALIZATION_ERROR' },
      },
      500,
    );
  }
};

// ===== HELPER PARA MANEJO DE CONTROLADOR =====
const withAuthController = (handler: (controller: any, c: any) => Promise<Response>) => {
  return async (c: any) => {
    try {
      const controller = c.get('authController');
      if (!controller) {
        throw DomainError.create(ERROR_CODES.AUTH_CONTROLLER_NOT_FOUND, { context: c });
      }
      return await handler(controller, c);
    } catch (error) {
      const requestId = c.get('requestId') || 'unknown';
      logger.error(
        `[${requestId}] Unhandled error in auth route:`,
        error instanceof Error ? error : new Error(String(error)),
      );
      if (error instanceof DomainError) {
        const domainErr = error as DomainError;
        return c.json(
          {
            success: false,
            error: {
              code: domainErr.code,
              message: domainErr.message,
              details: domainErr.details,
              status: domainErr.status,
            },
            meta: {
              requestId,
              timestamp: new Date().toISOString(),
            },
          },
          domainErr.status || 500,
        );
      }
      return c.json(
        {
          success: false,
          error: {
            code: ERROR_CODES.INTERNAL_ERROR.code,
            message: ERROR_CODES.INTERNAL_ERROR.message,
            status: ERROR_CODES.INTERNAL_ERROR.status,
          },
          meta: {
            requestId,
            timestamp: new Date().toISOString(),
          },
        },
        500,
      );
    }
  };
};

/**
 * Registra todas las rutas de autenticación siguiendo Clean Architecture
 */
export function registerAuthRoutes<Env extends { Bindings: Bindings } = { Bindings: Bindings }>(
  app: OpenAPIHono<Env>,
) {
  logger.info('Registrando rutas de autenticación', { module: 'auth' });

  // Inyectar dependencias en todas las rutas de auth
  app.use('/api/auth/*', injectAuthController);

  // POST /api/auth/register
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/register',
      operationId: 'registerUser',
      summary: 'Registrar nuevo usuario',
      description: 'Crea una nueva cuenta de usuario y envía un email de verificación',
      tags: [AUTH_TAGS.AUTHENTICATION],
      request: {
        body: {
          content: {
            'application/json': { schema: registerRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: 'Usuario registrado exitosamente',
          content: { 'application/json': { schema: registerResponseSchema } },
        },
        400: {
          description: 'Error de validación o email ya existe',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const clientIP =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress: clientIP,
        userAgent,
      };
      const result = await controller.register(dto);
      return jsonSuccessResponse(c, result, 'User registered successfully', 201);
    }),
  );

  // POST /api/auth/verify-email
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/verify-email',
      operationId: 'verifyEmail',
      summary: 'Verificar email de usuario',
      description: 'Verifica el token de email recibido por email',
      tags: [AUTH_TAGS.AUTHENTICATION],
      request: {
        body: {
          content: {
            'application/json': { schema: verifyEmailRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: 'Email verificado exitosamente',
          content: { 'application/json': { schema: verifyEmailResponseSchema } },
        },
        400: {
          description: 'Token inválido o expirado',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const clientIP =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress: clientIP,
        userAgent,
      };
      const result = await controller.verifyEmail(dto);
      return jsonSuccessResponse(c, result, 'Email verified successfully', 200);
    }),
  );

  // POST /api/auth/login
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/login',
      operationId: 'loginUser',
      summary: 'Iniciar sesión',
      description: 'Autentica un usuario con email y contraseña',
      tags: [AUTH_TAGS.AUTHENTICATION],
      request: {
        body: {
          content: {
            'application/json': { schema: loginRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: 'Inicio de sesión exitoso',
          content: { 'application/json': { schema: loginResponseSchema } },
        },
        400: {
          description: 'Credenciales inválidas o cuenta no verificada',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const ipAddress =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress,
        userAgent,
      };
      const result = await controller.login(dto);
      return jsonSuccessResponse(c, result, 'Login successful', 200);
    }),
  );

  // POST /api/auth/logout
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/logout',
      operationId: 'logoutUser',
      summary: 'Cerrar sesión',
      description: 'Cierra la sesión del usuario actual',
      tags: [AUTH_TAGS.AUTHENTICATION],
      request: {
        body: {
          content: {
            'application/json': { schema: logoutRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: 'Sesión cerrada exitosamente',
          content: { 'application/json': { schema: logoutResponseSchema } },
        },
        400: {
          description: 'Token inválido',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const ipAddress =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress,
        userAgent,
      };
      await controller.logout(dto);
      return jsonSuccessResponse(c, null, 'Logout successful', 200);
    }),
  );

  // POST /api/auth/reset-password-initiate
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/reset-password-initiate',
      operationId: 'requestPasswordReset',
      summary: 'Solicitar reset de contraseña',
      description: 'Envía un email con instrucciones para resetear la contraseña',
      tags: [AUTH_TAGS.PASSWORD_RESET],
      request: {
        body: {
          content: {
            'application/json': { schema: passwordResetRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: 'Email de reset enviado',
          content: { 'application/json': { schema: passwordResetResponseSchema } },
        },
        400: {
          description: 'Email no encontrado',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const ipAddress =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress,
        userAgent,
      };
      const result = await controller.requestPasswordReset(dto);
      return jsonSuccessResponse(c, result, 'Password reset email sent', 200);
    }),
  );

  // POST /api/auth/reset-password-confirm
  app.openapi(
    {
      method: 'post',
      path: '/api/auth/reset-password-confirm',
      operationId: 'resetPassword',
      summary: 'Reset de contraseña',
      description: 'Resetea la contraseña usando el token recibido por email',
      tags: [AUTH_TAGS.PASSWORD_RESET],
      request: {
        body: {
          content: {
            'application/json': { schema: resetPasswordRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: 'Contraseña reseteada exitosamente',
          content: { 'application/json': { schema: resetPasswordResponseSchema } },
        },
        400: {
          description: 'Token inválido o expirado',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const body = await c.req.json();
      const ipAddress =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        ...body,
        ipAddress,
        userAgent,
      };
      const result = await controller.resetPassword(dto);
      return jsonSuccessResponse(c, result, 'Password reset successfully', 200);
    }),
  );

  // GET /api/auth/validate-token
  app.openapi(
    {
      method: 'get',
      path: '/api/auth/validate-token',
      operationId: 'validateToken',
      summary: 'Validar token de acceso',
      description: 'Valida un token JWT y retorna información del usuario',
      tags: [AUTH_TAGS.TOKEN_MANAGEMENT],
      security: [{ bearerAuth: [] }],
      responses: {
        200: {
          description: 'Token válido',
          content: { 'application/json': { schema: validateTokenResponseSchema } },
        },
        401: {
          description: 'Token inválido o expirado',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
        500: {
          description: 'Error interno del servidor',
          content: { 'application/json': { schema: authErrorResponseSchema } },
        },
      },
    },
    withAuthController(async (controller, c) => {
      const authHeader = c.req.header('authorization');
      const token = authHeader?.replace('Bearer ', '') || '';
      const ipAddress =
        c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'unknown';
      const userAgent = c.req.header('user-agent') || 'unknown';
      const dto = {
        token,
        ipAddress,
        userAgent,
      };
      const result = await controller.validateToken(dto);
      return jsonSuccessResponse(c, result, 'Token validated successfully', 200);
    }),
  );

  logger.info('Rutas de autenticación registradas exitosamente', {
    module: 'auth',
    routesCount: 7,
  });
}
