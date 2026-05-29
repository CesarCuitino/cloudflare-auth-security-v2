import { createMiddleware } from 'hono/factory';
import { drizzle, type DrizzleD1Database } from 'drizzle-orm/d1';

// Asegúrate de que la ruta a tu esquema sea la correcta.
// Una ubicación común es en la capa de infraestructura.
import * as schema from '@/db/Drizzle.sqlite.schema';

/**
 * Define un alias de tipo para nuestra instancia de base de datos con el esquema,
 * para poder reutilizarlo fácilmente.
 */
export type Database = DrizzleD1Database<typeof schema>;

/**
 * Aumentamos el módulo de Hono para que conozca la variable 'db'
 * que vamos a inyectar en el contexto.
 */
declare module 'hono' {
  interface ContextVariableMap {
    db: Database;
  }
}

export const dbMiddleware = createMiddleware(async (c, next) => {
  // Obtenemos la instancia D1 del objeto de configuración ya validado.
  const db = drizzle(c.get('config').DB, { schema });
  c.set('db', db);
  await next();
});
