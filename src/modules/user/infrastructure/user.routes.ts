/**
 * User Routes Registration
 *
 * Este archivo registra las rutas del módulo User siguiendo los principios de Clean Architecture.
 * Utiliza el método tradicional de Hono sin OpenAPI por simplicidad y compatibilidad.
 */

import type { OpenAPIHono } from '@hono/zod-openapi';
import type { UserController } from './controllers/user.controller';
// Logger desacoplado vía ServiceContainer
import { LoggerService } from '@/services/logger/logger.service';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { jsonSuccessResponse } from '@/shared/api-response';
import { DomainError } from '@/shared/domain/shared.domain-error';
import {
  createUserRequestSchema,
  userParamsSchema,
  usersQuerySchema,
  singleUserResponseSchema,
  paginatedUsersResponseSchema,
  USER_TAGS,
} from './schemas/user.schemas';
import { ServiceContainer } from '@/config/services';
import { createAuthMiddleware, requireRole } from '@/middlewares/auth.middleware';
import type { Bindings } from '@/config/env';

// ===== FUNCIÓN DE REGISTRO DE RUTAS =====

/**
 * Registra todas las rutas del módulo User en el servidor proporcionado
 */
export function registerUserRoutes<Env extends { Bindings: Bindings } = { Bindings: Bindings }>(
  server: OpenAPIHono<Env>,
) {
  // ===== MIDDLEWARE DE INYECCIÓN DE DEPENDENCIAS =====

  /**
   * Middleware que inyecta el UserController en el contexto.
   */
  const injectUserController = async (c: any, next: () => Promise<void>) => {
    try {
      // Instanciar el factory y crear el controlador
      const userController = ServiceContainer.getUserController();

      c.set('userController', userController);
      await next();
    } catch (error) {
      console.error('Failed to initialize user dependencies:', error);
      return c.json(
        {
          success: false,
          message: 'Internal server error during user service initialization',
          error: { code: 'USER_SERVICE_INITIALIZATION_ERROR' },
        },
        500,
      );
    }
  };

  // ===== HELPER PARA MANEJO DE CONTROLADOR =====

  const withUserController = (
    handler: (controller: UserController, c: any) => Promise<Response>,
  ) => {
    return async (c: any) => {
      try {
        const controller = c.get('userController') as UserController;
        if (!controller) {
          throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
            context: c,
            reason: 'UserController not found in context',
          });
        }
        return await handler(controller, c);
      } catch (error) {
        const requestId = c.get('requestId') || 'unknown';
        // Logging uniforme
        console.error(`[${requestId}] Unhandled error in user route:`, error);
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

  // ===== REGISTRO DE RUTAS CON OPENAPI =====
  // Inyectar dependencias y proteger con autenticación y rol admin
  server.use(
    '/api/users/*',
    // Inyectar dependencias
    injectUserController,
    // Autenticación obligatoria (usando ServiceContainer)
    async (c, next) => {
      const jwtService = ServiceContainer.getJwtService();
      return createAuthMiddleware({ jwtService })(c, next);
    },
    // Solo admin
    requireRole(['admin']),
  );

  // POST /api/users - Crear usuario
  server.openapi(
    {
      method: 'post',
      path: '/api/users',
      operationId: 'createUser',
      summary: 'Crear usuario',
      tags: [USER_TAGS.USERS],
      request: {
        body: {
          content: {
            'application/json': { schema: createUserRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: 'Usuario creado exitosamente',
          content: { 'application/json': { schema: singleUserResponseSchema } },
        },
      },
    },
    withUserController(async (controller, c) => {
      const dto = await c.req.json();
      const result = await controller.createUser(dto);
      return jsonSuccessResponse(c, result, 'User created successfully', 201);
    }),
  );

  // GET /api/users/{id} - Obtener usuario por ID
  server.openapi(
    {
      method: 'get',
      path: '/api/users/:id',
      operationId: 'findUserById',
      summary: 'Obtener usuario por ID',
      tags: [USER_TAGS.USERS],
      request: {
        params: userParamsSchema,
      },
      responses: {
        200: {
          description: 'Usuario encontrado',
          content: { 'application/json': { schema: singleUserResponseSchema } },
        },
        404: {
          description: 'Usuario no encontrado',
          content: { 'application/json': { schema: singleUserResponseSchema } },
        },
      },
    },
    withUserController(async (controller, c) => {
      const userId = c.req.param('id');
      const result = await controller.findUserById({ userId });
      return jsonSuccessResponse(c, result, 'User found', 200);
    }),
  );

  // GET /api/users - Obtener lista de usuarios
  server.openapi(
    {
      method: 'get',
      path: '/api/users',
      operationId: 'getUsers',
      summary: 'Obtener lista de usuarios',
      tags: [USER_TAGS.USERS],
      request: {
        query: usersQuerySchema,
      },
      responses: {
        200: {
          description: 'Lista paginada de usuarios',
          content: { 'application/json': { schema: paginatedUsersResponseSchema } },
        },
      },
    },
    withUserController(async (controller, c) => {
      const search = c.req.query('search');
      const filters = c.req.query('filters') ? JSON.parse(c.req.query('filters') || '{}') : {};
      const page = c.req.query('page') ? parseInt(c.req.query('page') || '1', 10) : undefined;
      const limit = c.req.query('limit') ? parseInt(c.req.query('limit') || '10', 10) : undefined;
      const sortBy = c.req.query('sortBy');
      const sortOrder = c.req.query('sortOrder') as 'asc' | 'desc' | undefined;
      const query = { search, filters, page, limit, sortBy, sortOrder };
      const result = await controller.readUsers(query);
      return jsonSuccessResponse(c, result, 'Paginated user list', 200);
    }),
  );

  // POST /api/users/{id}/activate - Activar usuario
  server.openapi(
    {
      method: 'post',
      path: '/api/users/:id/activate',
      operationId: 'activateUser',
      summary: 'Activar usuario',
      tags: [USER_TAGS.USERS],
      request: {
        params: userParamsSchema,
      },
      responses: {
        200: {
          description: 'Usuario activado exitosamente',
          content: { 'application/json': { schema: singleUserResponseSchema } },
        },
      },
    },
    withUserController(async (controller, c) => {
      const userId = c.req.param('id');
      const result = await controller.activate({ userId });
      return jsonSuccessResponse(c, result, 'User activated successfully', 200);
    }),
  );

  // POST /api/users/{id}/suspend - Suspender usuario
  server.openapi(
    {
      method: 'post',
      path: '/api/users/:id/suspend',
      operationId: 'suspendUser',
      summary: 'Suspender usuario',
      tags: [USER_TAGS.USERS],
      request: {
        params: userParamsSchema,
      },
      responses: {
        200: {
          description: 'Usuario suspendido exitosamente',
          content: { 'application/json': { schema: singleUserResponseSchema } },
        },
      },
    },
    withUserController(async (controller, c) => {
      const userId = c.req.param('id');
      const result = await controller.suspend({ userId });
      return jsonSuccessResponse(c, result, 'User suspended successfully', 200);
    }),
  );

  const logger = ServiceContainer.getLogger();
  logger.info('User module routes registered successfully', {
    module: 'user',
    service: 'UserRoutes',
  });
} // Cierre de la función registerUserRoutes
