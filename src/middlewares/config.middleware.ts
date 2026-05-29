import { type Context } from 'hono';
import { createMiddleware } from 'hono/factory';
import { envSchema, type Bindings, type EnvSchema } from '@/config/env';
import { ERROR_CODES } from '@/shared/domain/error-codes';

/**
 * 🚀 CONFIGURATION MIDDLEWARE - CENTRO DE CONFIGURACIÓN DE LA APLICACIÓN
 *
 * Este middleware valida y combina todas las variables de entorno y bindings
 * de Cloudflare Workers en un objeto de configuración tipado y seguro.
 *
 * 📝 NOTA PARA IA: Cuando generes código para módulos, SIEMPRE usa AppContext
 *    para obtener acceso a la configuración validada mediante c.get('config').
 */

// 🔧 Este será nuestro objeto de configuración final, validado y con tipos seguros.
// Combina los bindings de la plataforma con nuestras variables parseadas.
export type AppConfig = EnvSchema & Bindings;

/**
 * 🎯 CONTEXT VARIABLE MAP - VARIABLES DISPONIBLES EN EL CONTEXTO DE HONO
 *
 * Declaramos el tipo para las variables que inyectaremos en el contexto de Hono.
 * Estas variables están disponibles mediante c.get('variableName') en cualquier
 * controlador, middleware o ruta.
 *
 * VARIABLES DISPONIBLES:
 * - config: AppConfig - Configuración completa validada
 * - startTime: any - Timestamp del inicio de la request
 * - requestId: any - ID único de la request
 * - userController: any - Controlador de usuario inyectado
 */

declare module 'hono' {
  interface ContextVariableMap {
    config: AppConfig; // 🔧 Configuración completa validada
    startTime: any; // ⏱️ Timestamp del inicio de request
    requestId: any; // 🆔 ID único de request
    userController: any; // 👤 Controlador de usuario
    // 💡 Puedes añadir más variables aquí según necesites
    // user?: UserPayload;   // 👤 Payload del usuario autenticado
  }
}

/**
 * 🎯 APP CONTEXT - CONTEXTO TIPADO DE HONO
 *
 * Usa este tipo en todos tus controladores y middlewares para obtener
 * acceso tipado a los bindings de Cloudflare Workers.
 *
 * EJEMPLO DE USO EN CONTROLADORES:
 * ```typescript
 * export const myController = async (c: AppContext) => {
 *   const config = c.get('config');     // Configuración completa
 *   const db = config.DB;               // Base de datos D1
 *   const jwtSecret = config.JWT_SECRET; // Variables de entorno
 *   // ... resto del código
 * };
 * ```
 */

export type AppEnv = {
  Bindings: Bindings;
};
export type AppContext = Context<{
  Bindings: Bindings;
}>;
//export type AppContext = Context<AppEnv>;
/*
export type AppContext = Context<{
  Bindings: Bindings;
}> & {
  get: (key: 'config' | 'startTime' | 'requestId' | 'userController') => any;
};
*/
/**
 * 🛠️ CONFIG MIDDLEWARE - MIDDLEWARE DE CONFIGURACIÓN
 *
 * Este middleware:
 * 1. Valida todas las variables de entorno usando Zod
 * 2. Combina variables de entorno con bindings de Cloudflare
 * 3. Inyecta la configuración validada en el contexto de Hono
 * 4. Devuelve error 500 si la configuración es inválida
 *
 * Se ejecuta en TODAS las requests antes que cualquier otro middleware.
 */
export const configMiddleware = createMiddleware<{ Bindings: Bindings }>(async (c, next) => {
  // Validar las variables de entorno usando el esquema de Zod.
  const parsedEnv = envSchema.safeParse(c.env);

  if (!parsedEnv.success) {
    // Si la validación falla, detenemos la ejecución y mostramos un error claro.
    console.error('❌ Variables de entorno inválidas:', parsedEnv.error.flatten().fieldErrors);
    return c.json(
      {
        success: false,
        error: {
          code: ERROR_CODES.INVALID_CONFIGURATION.code,
          message: ERROR_CODES.INVALID_CONFIGURATION.message,
          status: ERROR_CODES.INVALID_CONFIGURATION.status,
          details: parsedEnv.error.flatten().fieldErrors,
          stack: undefined,
        },
      },
      500,
    );
  }

  // Combinar las variables validadas con el objeto completo de bindings (que incluye DB, etc.).
  const config: AppConfig = { ...c.env, ...parsedEnv.data };

  // Inyectar la configuración validada en el contexto de Hono.
  c.set('config', config);

  console.info('✅ Configuración cargada correctamente:', config);

  await next();
});
