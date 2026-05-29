import { OpenAPIHono } from '@hono/zod-openapi';
import { drizzle } from 'drizzle-orm/d1';
import { type Bindings } from '@/config/env';
import { configMiddleware, type AppContext } from '@/middlewares/config.middleware';
import { pinoLogger } from '@/middlewares/pino-logger.middleware';
import { utf8Middleware } from '@/middlewares/utf8.middleware';
import { errorHandler } from '@/middlewares/error.middleware';
import * as schema from '@/db/Drizzle.sqlite.schema';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { jsonErrorResponse } from '@/shared/api-response';
import { createUnifiedSecurityMiddleware } from '@/middlewares/unified-security.middleware';

// 1. Inicializa la app con defaultHook centralizado para errores de validación
const app = new OpenAPIHono<{ Bindings: Bindings }>({
  strict: false,
  defaultHook: async (result, c) => {
    if (!result.success) {
      const issues = await Promise.all(
        result.error.issues.map(async (issue) => {
          // Si quieres personalizar el mensaje, hazlo aquí. Si no, deja el original:
          return {
            ...issue,
            message: issue.message,
          };
        }),
      );
      return jsonErrorResponse(
        c,
        {
          ...ERROR_CODES.VALIDATION_ERROR,
          meta: undefined,
          details: issues,
        }
      );
    }
  },
});

// Middleware global para interceptar errores de Zod en toda la API

// 2. Manejador de Errores Global.
app.onError(errorHandler);

// 3. Middlewares de Configuración y Seguridad.
// 🔥 SEGURIDAD AVANZADA: Bloqueo automático de IPs maliciosas (PRIMER FILTRO)
app.use('*', createUnifiedSecurityMiddleware());

// Logger: Para registrar todas las peticiones entrantes.
app.use(pinoLogger());

// UTF-8 Middleware: Asegura codificación UTF-8 para caracteres especiales
app.use('*', utf8Middleware);

// Validador de Entorno: Asegura que el servidor esté bien configurado.
app.use('*', configMiddleware);

/**
 * 5. Aplica el middleware de la base de datos y configura servicios.
 * Se ejecuta en CADA petición, creando una instancia de Drizzle a partir del
 * binding `DB` y adjuntándola al contexto. También configura el container de servicios.
 */
app.use(async (c, next) => {
  const db = drizzle(c.env.DB, { schema });
  c.set('db', db);

  // Configurar servicios con el D1Database original (no el wrapper de Drizzle)
  const { ServiceContainer } = await import('@/config/services');
  ServiceContainer.configure(c.env, c.env.DB);

  await next();
});

// ===== REGISTRO DE RUTAS DE MÓDULOS =====

// Importar y registrar rutas de módulos
import { registerUserRoutes } from '@/modules/user/infrastructure/user.routes';
import { registerAuthRoutes } from '@/modules/auth/infrastructure/auth.routes';

// Registrar las rutas del módulo User
registerUserRoutes(app);

// Registrar las rutas del módulo Auth
registerAuthRoutes(app);

// --- Export the final configured application ---
export default app;
