/**
 * 🛡️ SECURITY MODULE - SECURITY MIDDLEWARE
 * Middleware para interceptar y analizar requests en tiempo real
 */

import type { Context, Next } from 'hono';
import type { SecurityUseCases } from '../../application/security.use-cases';

export interface SecurityMiddlewareConfig {
  enabled: boolean;
  skipPaths?: string[];
  autoBlock?: boolean;
  logLevel?: 'debug' | 'info' | 'warn' | 'error';
}

export class SecurityMiddleware {
  
  constructor(
    private securityUseCases: SecurityUseCases,
    private config: SecurityMiddlewareConfig = { enabled: true }
  ) {}

  /**
   * Middleware principal de seguridad
   */
  async securityAnalysis() {
    return async (c: Context, next: Next) => {
      // Verificar si el middleware está habilitado
      if (!this.config.enabled) {
        return await next();
      }

      // Verificar si la ruta debe ser saltada
      const path = new URL(c.req.url).pathname;
      if (this.config.skipPaths?.includes(path)) {
        return await next();
      }

      try {
        // Extraer datos del request
        const requestData = await this.extractRequestData(c);

        // Ejecutar detección de amenazas
        const threatResult = await this.securityUseCases.detectThreat(requestData);

        // Agregar información de seguridad al contexto
        c.set('securityAnalysis', threatResult);

        // Si se detecta una amenaza que debe ser bloqueada
        if (threatResult.threatDetected && threatResult.threatAnalysis.shouldBlock) {
          
          // Ejecutar pipeline completo de seguridad si autoBlock está habilitado
          if (this.config.autoBlock) {
            const pipelineResult = await this.securityUseCases.executeSecurityPipeline({
              context: c,
              requestData,
            });

            if (!pipelineResult.allowed) {
              return c.json({
                error: 'Request blocked due to security threat',
                reasons: pipelineResult.reasons,
                threatLevel: threatResult.threatAnalysis.threatLevel,
              }, 403);
            }
          } else {
            // Solo logear sin bloquear
            console.warn('Security threat detected but autoBlock is disabled', {
              ip: requestData.ipAddress,
              endpoint: requestData.endpoint,
              threatLevel: threatResult.threatAnalysis.threatLevel,
            });
          }
        }

        // Continuar con el siguiente middleware
        return await next();

      } catch (error) {
        console.error('Error in security middleware', {
          error: error instanceof Error ? error.message : 'Unknown error',
          path,
        });
        
        // En caso de error, permitir que la request continúe
        return await next();
      }
    };
  }

  /**
   * Middleware para verificar IPs bloqueadas
   */
  /*
  async ipBlockingCheck() {
    return async (c: Context, next: Next) => {
      if (!this.config.enabled) {
        return await next();
      }

      try {
        const ipAddress = this.getClientIP(c);
        
        // Verificar si la IP está bloqueada
        const isBlocked = await this.securityUseCases.orchestrationService.checkIPBlocked(ipAddress);
        
        if (isBlocked) {
          return c.json({
            error: 'IP address is blocked',
            message: 'Your IP address has been blocked due to suspicious activity',
          }, 403);
        }

        return await next();

      } catch (error) {
        console.error('Error in IP blocking check', {
          error: error instanceof Error ? error.message : 'Unknown error',
        });
        
        // En caso de error, permitir que la request continúe
        return await next();
      }
    };
  }
*/
  /**
   * Middleware para rate limiting avanzado
   */
  async rateLimitingCheck() {
    return async (c: Context, next: Next) => {
      if (!this.config.enabled) {
        return await next();
      }

      try {
        const ipAddress = this.getClientIP(c);
        const path = new URL(c.req.url).pathname;

        // Implementar lógica de rate limiting aquí
        // Por ejemplo, verificar frecuencia de requests por IP
        
        return await next();

      } catch (error) {
        console.error('Error in rate limiting check', {
          error: error instanceof Error ? error.message : 'Unknown error',
        });
        
        return await next();
      }
    };
  }

  /**
   * Extrae datos relevantes del request para análisis
   */
  private async extractRequestData(c: Context) {
    const url = new URL(c.req.url);
    const headersRecord = c.req.header();
    const headers = { ...headersRecord }; // Crear copia plana
    
    let payload: string | undefined;
    try {
      if (['POST', 'PUT', 'PATCH'].includes(c.req.method)) {
        const body = await c.req.text();
        payload = body;
      }
    } catch (error) {
      // Si no se puede leer el body, continuar sin él
    }

    return {
      method: c.req.method,
      endpoint: url.pathname,
      payload,
      headers,
      userAgent: headers['user-agent'] || '',
      ipAddress: this.getClientIP(c),
      sessionData: {
        sessionId: headers['x-session-id'],
        userId: headers['x-user-id'],
      },
    };
  }

  /**
   * Obtiene la IP real del cliente considerando proxies
   */
  private getClientIP(c: Context): string {
    const headers = c.req.header();
    
    // Verificar headers de proxy comunes
    const forwardedFor = headers['x-forwarded-for'];
    if (forwardedFor) {
      return forwardedFor.split(',')[0].trim();
    }

    const realIP = headers['x-real-ip'];
    if (realIP) {
      return realIP;
    }

    const cfConnectingIP = headers['cf-connecting-ip'];
    if (cfConnectingIP) {
      return cfConnectingIP;
    }

    // Fallback a IP remota
    return headers['x-forwarded-for'] || '127.0.0.1';
  }
}
