import type { OpenAPIHono } from '@hono/zod-openapi';
import { Scalar } from '@scalar/hono-api-reference';
import { type Bindings } from '@/config/env';
import type { AppContext } from '@/middlewares/config.middleware';
//import packageJSON from '@/../package.json';

/**
 * Configures the OpenAPI documentation endpoints for the Hono application.
 *
 * @param app The main OpenAPIHono application instance.
 */
export function configureOpenAPI(app: OpenAPIHono<{ Bindings: Bindings }>) {
  // 1. Endpoint que sirve la especificación OpenAPI generada dinámicamente
  app.doc('/openapi.json', {
    openapi: '3.1.0',
    info: {
      version: '1.0.0',
      title: 'Cloudflare Auth API',
      description: 'A robust JWT-based authentication system running on Cloudflare Workers.',
    },
  });

  // 2. Endpoint que sirve la interfaz de usuario de Scalar para la documentación
  app.get(
    '/docs',
    Scalar({
      theme: 'kepler',
      layout: 'classic',
      defaultHttpClient: {
        targetKey: 'js',
        clientKey: 'fetch',
      },
      url: '/openapi.json',
    }),
  );
}
