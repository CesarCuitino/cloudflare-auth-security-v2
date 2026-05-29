import type { Bindings } from '@/config/env';
import { EmailTemplates } from './templates/EmailTemplates';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { DomainError } from '@/shared/domain/shared.domain-error';
/**
 * 📧 EMAIL SERVICE (GLOBAL REFACTORED)
 * Servicio principal de email movido a la capa global
 * Mantiene toda la funcionalidad de seguridad existente
 */
export interface IEmailService {
  sendVerificationEmail(email: string, token: string): Promise<void>;
  sendPasswordResetEmail(email: string, token: string): Promise<void>;
  sendWelcomeEmail(email: string): Promise<void>;
  sendPasswordChangedNotification(email: string): Promise<void>;
  sendAccountLockedNotification(email: string): Promise<void>;
}
export class EmailService implements IEmailService {
  constructor(private env: Bindings) {}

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

    await this.sendEmail(email, 'Contraseña cambiada - Cloudflare Auth', htmlContent);
  }

  async sendAccountLockedNotification(email: string): Promise<void> {
    const htmlContent = EmailTemplates.getAccountLockedTemplate(email);

    await this.sendEmail(email, 'Cuenta bloqueada temporalmente - Cloudflare Auth', htmlContent);
  }

  /**
   * ⚠️ SEGURIDAD: Método privado para envío de emails
   * Mantiene toda la lógica de seguridad original
   */
  private async sendEmail(to: string, subject: string, html: string): Promise<void> {
    // Using SendGrid API (you can change this to Mailgun, Resend, or any other service)
    const response = await fetch(this.env.EMAIL_API_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.env.EMAIL_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        personalizations: [
          {
            to: [{ email: to }],
            subject: subject,
          },
        ],
        from: {
          email: this.env.EMAIL_FROM,
          name: this.env.EMAIL_FROM_NAME,
        },
        content: [
          {
            type: 'text/html',
            value: html,
          },
        ],
      }),
    });

    if (!response.ok) {
      const error = await response.text();
      throw DomainError.create(ERROR_CODES.EMAIL_PROVIDER_ERROR, {
        status: response.status,
        details: { error },
      });
    }
  }
}
