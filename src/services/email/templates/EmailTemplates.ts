/**
 * 📧 EMAIL TEMPLATES
 * Templates HTML para emails del sistema
 * Extraídos para mejor mantenimiento y reutilización
 * Mantiene todos los estilos y funcionalidades de seguridad existentes
 */

export class EmailTemplates {
  /**
   * Template para verificación de email
   */
  static getVerificationTemplate(name: string, verificationUrl: string): string {
    return `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>Verifica tu cuenta</title>
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background-color: #f4f4f4; padding: 20px; text-align: center; }
            .content { padding: 20px; }
            .button { display: inline-block; background-color: #007cba; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; margin: 20px 0; }
            .footer { background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 12px; color: #666; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1>Cloudflare Auth</h1>
            </div>
            <div class="content">
              <h2>¡Hola ${name}!</h2>
              <p>Gracias por registrarte en nuestra plataforma. Para completar tu registro, necesitas verificar tu dirección de correo electrónico.</p>
              <p>Haz clic en el siguiente botón para verificar tu cuenta:</p>
              <a href="${verificationUrl}" class="button">Verificar mi cuenta</a>
              <p>Si no puedes hacer clic en el botón, copia y pega el siguiente enlace en tu navegador:</p>
              <p><a href="${verificationUrl}">${verificationUrl}</a></p>
              <p>Este enlace expirará en 24 horas por motivos de seguridad.</p>
              <p>Si no creaste esta cuenta, puedes ignorar este correo.</p>
            </div>
            <div class="footer">
              <p>© 2025 Cloudflare Auth. Todos los derechos reservados.</p>
            </div>
          </div>
        </body>
      </html>
    `;
  }

  /**
   * Template para restablecimiento de contraseña
   */
  static getPasswordResetTemplate(name: string, resetUrl: string): string {
    return `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>Restablece tu contraseña</title>
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background-color: #f4f4f4; padding: 20px; text-align: center; }
            .content { padding: 20px; }
            .button { display: inline-block; background-color: #dc3545; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px; margin: 20px 0; }
            .footer { background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 12px; color: #666; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1>Cloudflare Auth</h1>
            </div>
            <div class="content">
              <h2>¡Hola ${name}!</h2>
              <p>Recibimos una solicitud para restablecer la contraseña de tu cuenta.</p>
              <p>Haz clic en el siguiente botón para crear una nueva contraseña:</p>
              <a href="${resetUrl}" class="button">Restablecer contraseña</a>
              <p>Si no puedes hacer clic en el botón, copia y pega el siguiente enlace en tu navegador:</p>
              <p><a href="${resetUrl}">${resetUrl}</a></p>
              <p>Este enlace expirará en 1 hora por motivos de seguridad.</p>
              <p>Si no solicitaste este cambio, puedes ignorar este correo. Tu contraseña no será cambiada.</p>
            </div>
            <div class="footer">
              <p>© 2025 Cloudflare Auth. Todos los derechos reservados.</p>
            </div>
          </div>
        </body>
      </html>
    `;
  }

  /**
   * Template de bienvenida
   */
  static getWelcomeTemplate(name: string): string {
    return `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>¡Bienvenido!</title>
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background-color: #f4f4f4; padding: 20px; text-align: center; }
            .content { padding: 20px; }
            .footer { background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 12px; color: #666; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1>Cloudflare Auth</h1>
            </div>
            <div class="content">
              <h2>¡Bienvenido ${name}!</h2>
              <p>Tu cuenta ha sido verificada exitosamente. Ya puedes empezar a usar nuestra plataforma.</p>
              <p>Gracias por unirte a nosotros. Estamos emocionados de tenerte como parte de nuestra comunidad.</p>
              <p>Si tienes alguna pregunta, no dudes en contactarnos.</p>
            </div>
            <div class="footer">
              <p>© 2025 Cloudflare Auth. Todos los derechos reservados.</p>
            </div>
          </div>
        </body>
      </html>
    `;
  }

  /**
   * Template para notificación de cambio de contraseña
   */
  static getPasswordChangedTemplate(name: string): string {
    return `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>Contraseña cambiada</title>
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background-color: #f4f4f4; padding: 20px; text-align: center; }
            .content { padding: 20px; }
            .footer { background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 12px; color: #666; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1>Cloudflare Auth</h1>
            </div>
            <div class="content">
              <h2>¡Hola ${name}!</h2>
              <p>Te confirmamos que tu contraseña ha sido cambiada exitosamente.</p>
              <p>Si no fuiste tú quien cambió la contraseña, contacta inmediatamente a nuestro equipo de soporte.</p>
              <p>Fecha del cambio: ${new Date().toLocaleString()}</p>
            </div>
            <div class="footer">
              <p>© 2025 Cloudflare Auth. Todos los derechos reservados.</p>
            </div>
          </div>
        </body>
      </html>
    `;
  }

  /**
   * Template para notificación de cuenta bloqueada
   */
  static getAccountLockedTemplate(name: string): string {
    return `
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>Cuenta bloqueada temporalmente</title>
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background-color: #f4f4f4; padding: 20px; text-align: center; }
            .content { padding: 20px; }
            .footer { background-color: #f4f4f4; padding: 20px; text-align: center; font-size: 12px; color: #666; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1>Cloudflare Auth</h1>
            </div>
            <div class="content">
              <h2>¡Hola ${name}!</h2>
              <p>Tu cuenta ha sido bloqueada temporalmente debido a múltiples intentos de login fallidos.</p>
              <p>Esto es una medida de seguridad para proteger tu cuenta.</p>
              <p>Podrás intentar nuevamente en 30 minutos.</p>
              <p>Si no fuiste tú quien intentó acceder, contacta inmediatamente a nuestro equipo de soporte.</p>
            </div>
            <div class="footer">
              <p>© 2025 Cloudflare Auth. Todos los derechos reservados.</p>
            </div>
          </div>
        </body>
      </html>
    `;
  }
}
