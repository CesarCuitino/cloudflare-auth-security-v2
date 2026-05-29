/**
 * 🛡️ SECURITY MODULE - CORS SERVICE
 * Servicio de infraestructura para configuración segura de CORS
 * Migrado desde: src/services/security/services/cors.service.ts
 */

import { cors } from 'hono/cors';
import type { Bindings } from '@/config/env';

/**
 * CorsService
 * Servicio global para configuración segura de CORS
 */
export class CorsService {
  /**
   * Crea el middleware de CORS seguro basado en configuración
   */
  static createSecureCors(env: Bindings) {
    const allowedOrigins = env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:5175'];
    return cors({
      origin: (origin, c) => {
        if (!origin) return origin;
        return allowedOrigins.includes(origin) ? origin : null;
      },
      allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowHeaders: ['Content-Type', 'Authorization'],
      maxAge: 600,
      credentials: true,
    });
  }
}
