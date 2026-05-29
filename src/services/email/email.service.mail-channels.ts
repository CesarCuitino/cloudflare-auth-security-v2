import type { IEmailService } from './email.service';
import type { Bindings } from '@/config/env';
import { EmailTemplates } from './templates/EmailTemplates';
import { ServiceContainer } from '@/config/services';
import type { LoggerService } from '@/services/logger/logger.service';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

/**
 * 📧 MAILCHANNELS EMAIL SERVICE (GLOBAL)
 * EmailService usando MailChannels API movido a la capa global
 * MailChannels es específicamente diseñado para Cloudflare Workers
 * Es gratuito hasta 1000 emails/día y no requiere autenticación básica
 * Mantiene toda la funcionalidad de seguridad existente
 */
export class MailChannelsEmailService implements IEmailService {
  private logger: LoggerService;
  constructor(private env: Bindings) {
    this.logger = ServiceContainer.getLogger() as LoggerService;
  }

  async sendVerificationEmail(email: string, token: string): Promise<void> {
    const verificationUrl = `${this.env.FRONTEND_URL}/verify-email?token=${token}`;
    const htmlContent = EmailTemplates.getVerificationTemplate(email, verificationUrl);

    await this.sendEmail(email, 'Verifica tu cuenta - Cloudflare Auth', htmlContent);
  }

  async sendPasswordResetEmail(email: string, token: string): Promise<void> {
    const resetUrl = `${this.env.FRONTEND_URL}/reset-password?token=${token}`;
    const htmlContent = EmailTemplates.getPasswordResetTemplate(email, resetUrl);

    await this.sendEmail(email, 'Restablece tu contraseña - Cloudflare Auth', htmlContent);
  }

  async sendWelcomeEmail(email: string): Promise<void> {
    const htmlContent = EmailTemplates.getWelcomeTemplate(email);

    await this.sendEmail(email, '¡Bienvenido a Cloudflare Auth!', htmlContent);
  }

  async sendPasswordChangedNotification(email: string): Promise<void> {
    const htmlContent = EmailTemplates.getPasswordChangedTemplate(email);

    await this.sendEmail(email, 'Contraseña actualizada - Cloudflare Auth', htmlContent);
  }

  async sendAccountLockedNotification(email: string): Promise<void> {
    const htmlContent = EmailTemplates.getAccountLockedTemplate(email);

    await this.sendEmail(email, 'Cuenta bloqueada - Cloudflare Auth', htmlContent);
  }

  /**
   * ⚠️ SEGURIDAD: Envía email usando MailChannels API
   * MailChannels es gratuito para Cloudflare Workers y tiene excelente deliverability
   * Mantiene toda la configuración DKIM original
   */
  private async sendEmail(to: string, subject: string, html: string): Promise<void> {
    const emailData = {
      personalizations: [
        {
          to: [{ email: to }],
          // Configuración DKIM opcional para mejor deliverability
          ...(this.env.DKIM_DOMAIN && {
            dkim_domain: this.env.DKIM_DOMAIN,
            dkim_selector: this.env.DKIM_SELECTOR || 'mailchannels',
            dkim_private_key: this.env.DKIM_PRIVATE_KEY,
          }),
        },
      ],
      from: {
        email: this.env.EMAIL_FROM || 'noreply@tu-dominio.com',
        name: this.env.EMAIL_FROM_NAME || 'Cloudflare Auth',
      },
      subject,
      content: [
        {
          type: 'text/html',
          value: html,
        },
      ],
    };

    try {
      const response = await fetch('https://api.mailchannels.net/tx/v1/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(emailData),
      });

      if (!response.ok) {
        const errorText = await response.text();
        console.error('MailChannels API Error:', {
          status: response.status,
          statusText: response.statusText,
          body: errorText,
        });
        throw DomainError.create(ERROR_CODES.EMAIL_PROVIDER_ERROR, {
          status: response.status,
          details: { statusText: response.statusText },
        });
      }

      this.logger.info('Email enviado exitosamente via MailChannels', {
        to,
        subject,
        provider: 'mailchannels',
        service: 'MailChannelsEmailService',
      });
    } catch (error) {
      this.logger.error(
        'Error enviando email via MailChannels',
        error instanceof Error ? error : undefined,
        {
          error: error instanceof Error ? error.message : String(error),
          to,
          subject,
          provider: 'mailchannels',
          service: 'MailChannelsEmailService',
        },
      );
      throw DomainError.create(ERROR_CODES.EMAIL_PROVIDER_ERROR, {
        details: { error: error instanceof Error ? error.message : 'Unknown error' },
        stack: error instanceof Error ? error.stack : undefined,
      });
    }
  }
}
