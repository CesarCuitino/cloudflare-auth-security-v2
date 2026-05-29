import { Context, Next } from 'hono';

/**
 * Middleware para asegurar que todas las respuestas tengan codificación UTF-8
 * Este middleware soluciona problemas de caracteres especiales como acentos
 */
export const utf8Middleware = async (c: Context, next: Next) => {
  await next();

  // Si la respuesta es JSON, asegurar que tenga charset=utf-8
  const contentType = c.res.headers.get('Content-Type');

  if (contentType && contentType.includes('application/json')) {
    // Si no tiene charset, añadirlo
    if (!contentType.includes('charset')) {
      c.res.headers.set('Content-Type', 'application/json; charset=utf-8');
    }
  }
};
