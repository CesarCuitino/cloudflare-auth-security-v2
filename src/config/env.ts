import { z } from '@hono/zod-openapi';
import { DrizzleD1Database } from 'drizzle-orm/d1';

/**
 * 🏗️ CLOUDFLARE WORKERS BINDINGS & ENVIRONMENT CONFIGURATION
 *
 * Define los tipos para los bindings de Cloudflare (recursos como D1, KV, R2)
 * y las variables de entorno y secretos.
 * Esto es lo que wrangler.toml provee al Worker.
 *
 * 📝 NOTA PARA IA: Este archivo contiene TODA la configuración de la aplicación.
 *    Úsalo como referencia principal para entender qué variables están disponibles
 *    en el contexto de la aplicación (c.get('config')).
 *
 * @see https://developers.cloudflare.com/workers/wrangler/configuration/#bindings
 */
export type Bindings = {
  // 🗄️ Base de datos D1
  DB: DrizzleD1Database;

  // 🌍 Variables de entorno y secretos
  NODE_ENV: 'development' | 'production' | 'test';
  LOG_LEVEL: 'debug' | 'info' | 'warn' | 'error';

  // 🔐 JWT Configuration
  JWT_SECRET: string;
  JWT_EXPIRATION: string; // e.g., '15m', '1d'
  JWT_REFRESH_EXPIRATION: string; // e.g., '7d', '30d'

  // 🌐 CORS Configuration
  ALLOWED_ORIGINS?: string; // Coma separada, e.g., 'http://localhost:5175,http://localhost:8787'

  // 📧 Email Service Configuration (Using SendGrid, Mailgun, or similar API)
  EMAIL_PROVIDER?: 'sendgrid' | 'mailchannels' | 'mock'; // Proveedor de email a usar
  EMAIL_API_KEY: string;
  EMAIL_API_URL: string;
  EMAIL_FROM: string;
  EMAIL_FROM_NAME: string;

  // 🔑 MailChannels Configuration (optional for better deliverability)
  DKIM_DOMAIN?: string;
  DKIM_SELECTOR?: string;
  DKIM_PRIVATE_KEY?: string;

  // 🛡️ Security Configuration
  MAX_LOGIN_ATTEMPTS: string;
  ACCOUNT_LOCKOUT_DURATION: string; // in minutes
  EMAIL_VERIFICATION_EXPIRY: string; // in hours
  PASSWORD_RESET_EXPIRY: string; // in hours

  // 🖥️ Frontend URLs for email templates
  FRONTEND_URL: string;
};

/**
 * Esquema de Zod para las variables de entorno.
 * Esto asegura que las variables de entorno sean del tipo correcto y estén presentes.
 * Es una buena práctica validarlas al iniciar la aplicación.
 */
export const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
    LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
    JWT_SECRET: z.string().min(32, 'JWT_SECRET debe tener al menos 32 caracteres'),
    JWT_EXPIRATION: z.string().default('15m'),
    JWT_REFRESH_EXPIRATION: z.string().default('7d'),

    // Email service validation
    EMAIL_PROVIDER: z.enum(['sendgrid', 'mailchannels', 'mock']).default('mailchannels'),
    EMAIL_API_KEY: z.string().optional(), // Opcional para MailChannels
    EMAIL_API_URL: z.string().optional(), // Opcional para MailChannels
    EMAIL_FROM: z.string().email('EMAIL_FROM debe ser un email válido'),
    EMAIL_FROM_NAME: z.string().min(1, 'EMAIL_FROM_NAME es requerido'),

    // MailChannels DKIM configuration (optional)
    DKIM_DOMAIN: z.string().optional(),
    DKIM_SELECTOR: z.string().optional(),
    DKIM_PRIVATE_KEY: z.string().optional(),

    // Security configuration
    MAX_LOGIN_ATTEMPTS: z
      .string()
      .regex(/^\d+$/, 'MAX_LOGIN_ATTEMPTS debe ser un número')
      .default('5'),
    ACCOUNT_LOCKOUT_DURATION: z
      .string()
      .regex(/^\d+$/, 'ACCOUNT_LOCKOUT_DURATION debe ser un número')
      .default('30'),
    EMAIL_VERIFICATION_EXPIRY: z
      .string()
      .regex(/^\d+$/, 'EMAIL_VERIFICATION_EXPIRY debe ser un número')
      .default('24'),
    PASSWORD_RESET_EXPIRY: z
      .string()
      .regex(/^\d+$/, 'PASSWORD_RESET_EXPIRY debe ser un número')
      .default('1'),

    // Frontend URL
    FRONTEND_URL: z.string().url('FRONTEND_URL debe ser una URL válida'),

    // CORS origins
    ALLOWED_ORIGINS: z.string().optional(),
  })
  .refine(
    (data) => {
      // Validación condicional: SendGrid requiere API_KEY y API_URL
      if (data.EMAIL_PROVIDER === 'sendgrid') {
        return data.EMAIL_API_KEY && data.EMAIL_API_URL;
      }
      return true;
    },
    {
      message: 'SendGrid requiere EMAIL_API_KEY y EMAIL_API_URL',
      path: ['EMAIL_API_KEY'],
    },
  );

// Exportamos el tipo inferido del esquema para usarlo en la aplicación.
export type EnvSchema = z.infer<typeof envSchema>;
