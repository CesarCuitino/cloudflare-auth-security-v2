/**
 * 🚀 CONFIGURATION INDEX - PUNTO CENTRAL DE CONFIGURACIÓN
 *
 * Este archivo actúa como el punto central de acceso a toda la configuración
 * de la aplicación.
 *
 */

// 🔧 TIPOS Y ESQUEMAS DE CONFIGURACIÓN
export type {
  Bindings, // Bindings de Cloudflare Workers
  EnvSchema, // Esquema de variables de entorno validadas
} from './env';

export {
  envSchema, // Esquema de validación Zod
} from './env';

// 🛠️ MIDDLEWARE Y CONTEXTO DE APLICACIÓN
export type {
  AppConfig, // Configuración final (Bindings + EnvSchema)
  AppContext, // Contexto tipado de Hono
} from '../middlewares/config.middleware';

export {
  configMiddleware, // Middleware de validación de configuración
} from '../middlewares/config.middleware';

// 🔐 CONFIGURACIÓN DE SERVICIOS
export { ServiceContainer } from './services';
