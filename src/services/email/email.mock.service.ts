import type { IEmailService } from './email.service';
import type { Bindings } from '@/config/env';
import { ServiceContainer } from '@/config/services';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
/**
 * 🎭 MOCK EMAIL SERVICE (GLOBAL)
 * Mock Email Service para desarrollo y testing movido a la capa global
 * No envía emails reales, solo simula el envío y loggea la información
 * Usa Pino para logging estructurado
 */

/**
 * Tipo de logger simple para compatibilidad
 */
type Logger = {
  info: (message: string, data?: any) => void;
  warn: (message: string, data?: any) => void;
  error: (message: string, data?: any) => void;
};

/**
 * Logger que usa Pino en lugar de console
 */
const defaultLogger: Logger = {
  info: (message: string, data?: any) => {
    const logger = ServiceContainer.getLogger();
    logger.info(message, {
      service: 'EmailMockService',
      provider: 'mock',
      ...(data && { data }),
    });
  },
  warn: (message: string, data?: any) => {
    const logger = ServiceContainer.getLogger();
    logger.warn(message, {
      service: 'EmailMockService',
      provider: 'mock',
      ...(data && { data }),
    });
  },
  error: (message: string, data?: any) => {
    const logger = ServiceContainer.getLogger();
    logger.error(message, undefined, {
      service: 'EmailMockService',
      provider: 'mock',
      ...(data && { data }),
    });
  },
};

export class EmailMockService implements IEmailService {
  private logger: Logger;

  constructor(
    private env: Bindings,
    logger?: Logger,
  ) {
    this.logger = logger || defaultLogger;

    this.logger.info('Inicializando servicio de email simulado');
    this.logger.warn('NO se enviarán emails reales - modo desarrollo/testing');
    this.logger.info('Todos los emails aparecerán en los logs');
  }

  async sendVerificationEmail(email: string, token: string): Promise<void> {
    this.logger.info('📧 ENVIANDO Email de verificación', {
      destinatario: email,
      token: token,
      url: `${this.env.FRONTEND_URL}/verify-email?token=${token}`,
    });

    // Simular tiempo de envío
    await new Promise((resolve) => setTimeout(resolve, 100));

    this.logger.info('✅ Email de verificación enviado exitosamente', { email });
  }

  async sendWelcomeEmail(email: string): Promise<void> {
    this.logger.info('📧 ENVIANDO Email de bienvenida', {
      destinatario: email,
    });

    // Simular tiempo de envío
    await new Promise((resolve) => setTimeout(resolve, 80));

    this.logger.info('✅ Email de bienvenida enviado exitosamente', { email });
  }

  async sendPasswordResetEmail(email: string, token: string): Promise<void> {
    this.logger.info('📧 ENVIANDO Email de recuperación de contraseña', {
      destinatario: email,
      token: token,
      url: `${this.env.FRONTEND_URL}/reset-password?token=${token}`,
    });

    // Simular tiempo de envío
    await new Promise((resolve) => setTimeout(resolve, 90));

    this.logger.info('✅ Email de recuperación enviado exitosamente', { email });
  }

  async sendPasswordChangedNotification(email: string): Promise<void> {
    this.logger.info('📧 ENVIANDO Notificación de cambio de contraseña', {
      destinatario: email,
      fecha: new Date().toISOString(),
    });

    // Simular tiempo de envío
    await new Promise((resolve) => setTimeout(resolve, 70));

    this.logger.info('✅ Notificación de cambio de contraseña enviada exitosamente', { email });
  }

  async sendAccountLockedNotification(email: string): Promise<void> {
    this.logger.info('📧 ENVIANDO Notificación de cuenta bloqueada', {
      destinatario: email,
      fecha: new Date().toISOString(),
      razon: 'Múltiples intentos de login fallidos',
    });

    // Simular tiempo de envío
    await new Promise((resolve) => setTimeout(resolve, 85));

    this.logger.info('✅ Notificación de cuenta bloqueada enviada exitosamente', { email });
  }

  /**
   * ⚠️ DESARROLLO: Simula fallos de email para testing
   */
  async simulateEmailFailure(
    email: string,
    errorType: 'network' | 'invalid-email' | 'rate-limit' = 'network',
  ): Promise<void> {
    this.logger.error('Simulando fallo de email', {
      email,
      errorType,
      timestamp: new Date().toISOString(),
    });

    const errors = {
      network: 'Network timeout - failed to connect to email service',
      'invalid-email': 'Invalid email address format',
      'rate-limit': 'Rate limit exceeded - too many emails sent',
    };

    throw DomainError.create(ERROR_CODES.EMAIL_PROVIDER_ERROR, {
      details: { errorType, message: errors[errorType] },
    });
  }
}
