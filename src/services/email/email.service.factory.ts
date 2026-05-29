import type { IEmailService } from './email.service';
import type { Bindings } from '@/config/env';
import { EmailService } from '@/services/email/email.service'; // SendGrid
import { MailChannelsEmailService } from '@/services/email/email.service.mail-channels'; // MailChannels
import { EmailMockService } from '@/services/email/email.mock.service'; // Mock
import { ServiceContainer } from '@/config/services';
import type { LoggerService } from '@/services/logger/logger.service';

/**
 * 🏭 EMAIL SERVICE FACTORY (GLOBAL)
 * Factory para crear servicios de email movido a la capa global
 * Mantiene toda la funcionalidad y proveedores existentes
 */

/**
 * Tipos de proveedores de email soportados
 */
export type EmailProvider = 'sendgrid' | 'mailchannels' | 'mock';

/**
 * Factory para crear servicios de email
 * Permite cambiar fácilmente entre diferentes proveedores
 */
export class EmailServiceFactory {
  /**
   * Crea una instancia del servicio de email según el proveedor configurado
   */
  static create(env: Bindings): IEmailService {
    const provider = (env.EMAIL_PROVIDER as EmailProvider) || 'mailchannels';

    const logger = ServiceContainer.getLogger() as LoggerService;
    logger.info('Configurando Email Service', {
      provider: provider.toUpperCase(),
      service: 'EmailServiceFactory',
    });

    switch (provider) {
      case 'sendgrid':
        logger.info('Usando SendGrid para envío de emails', { provider: 'sendgrid' });
        return new EmailService(env);

      case 'mailchannels':
        logger.info('Usando MailChannels para envío de emails', { provider: 'mailchannels' });
        return new MailChannelsEmailService(env);

      case 'mock':
        logger.info('Usando Mock Email Service - NO se enviarán emails reales', {
          provider: 'mock',
          warning: 'development_mode',
        });
        return new EmailMockService(env);

      default:
        logger.warn('Proveedor de email desconocido, usando MailChannels por defecto', {
          unknownProvider: provider,
          fallback: 'mailchannels',
        });
        return new MailChannelsEmailService(env);
    }
  }

  /**
   * Obtiene información sobre el proveedor configurado
   */
  static getProviderInfo(env: Bindings): {
    provider: EmailProvider;
    name: string;
    description: string;
    requiresApiKey: boolean;
  } {
    const provider = (env.EMAIL_PROVIDER as EmailProvider) || 'mailchannels';

    const providerInfo = {
      sendgrid: {
        provider: 'sendgrid' as const,
        name: 'SendGrid',
        description: 'Servicio de email empresarial con funcionalidades avanzadas',
        requiresApiKey: true,
      },
      mailchannels: {
        provider: 'mailchannels' as const,
        name: 'MailChannels',
        description: 'Servicio de email nativo para Cloudflare Workers (gratuito hasta 1000/día)',
        requiresApiKey: false,
      },
      mock: {
        provider: 'mock' as const,
        name: 'Mock Email Service',
        description: 'Servicio de email simulado para desarrollo y testing',
        requiresApiKey: false,
      },
    };

    return providerInfo[provider] || providerInfo.mailchannels;
  }

  /**
   * ⚠️ SEGURIDAD: Valida que la configuración del proveedor sea correcta
   */
  static validateConfiguration(env: Bindings): {
    isValid: boolean;
    errors: string[];
    warnings: string[];
  } {
    const provider = (env.EMAIL_PROVIDER as EmailProvider) || 'mailchannels';
    const errors: string[] = [];
    const warnings: string[] = [];

    // Validaciones comunes
    if (!env.EMAIL_FROM) {
      errors.push('EMAIL_FROM es requerido');
    }
    if (!env.EMAIL_FROM_NAME) {
      warnings.push('EMAIL_FROM_NAME no está configurado, se usará un valor por defecto');
    }

    // Validaciones específicas por proveedor
    switch (provider) {
      case 'sendgrid':
        if (!env.EMAIL_API_KEY) {
          errors.push('EMAIL_API_KEY es requerido para SendGrid');
        }
        if (!env.EMAIL_API_URL) {
          errors.push('EMAIL_API_URL es requerido para SendGrid');
        }
        break;

      case 'mailchannels':
        // MailChannels no requiere API key para uso básico
        if (env.DKIM_DOMAIN && !env.DKIM_PRIVATE_KEY) {
          warnings.push('DKIM_DOMAIN está configurado pero falta DKIM_PRIVATE_KEY');
        }
        break;

      case 'mock':
        // Mock no requiere configuración adicional
        warnings.push('Usando servicio de email Mock - no se enviarán emails reales');
        break;
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    };
  }
}
