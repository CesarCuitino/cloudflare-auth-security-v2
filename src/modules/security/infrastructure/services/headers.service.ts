import { secureHeaders } from 'hono/secure-headers';

/**
 * SecurityHeadersService
 * Servicio global para configuración de headers seguros
 */
export class HeadersService {
  /**
   * Crea el middleware de headers seguros
   */
  static createSecurityHeaders() {
    return secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        mediaSrc: ["'self'"],
        frameSrc: ["'none'"],
      },
      crossOriginEmbedderPolicy: false, // Cloudflare Workers no soporta esto completamente
    });
  }
}
