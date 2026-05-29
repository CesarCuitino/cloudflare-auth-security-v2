/**
 * Application Entry Point for Cloudflare Workers.
 *
 * This file acts as the composition root. It imports the fully configured
 * Hono application from `server.ts` and exports it as the default handler,
 * which is what the Cloudflare Workers runtime expects.
 */
import server from '@/server';
import type { OpenAPIHono } from '@hono/zod-openapi';
import type { Bindings } from '@/config/env';
import { jsonSuccessResponse } from '@/shared/api-response';
import { configureOpenAPI } from '@/config/openapi';

// A simple health check route
server.get('/api/health', (c) => {
  return jsonSuccessResponse(c, { status: 'ok' }, 'API is healthy', 200);
});

configureOpenAPI(server as OpenAPIHono<{ Bindings: Bindings }>);

export default server;
