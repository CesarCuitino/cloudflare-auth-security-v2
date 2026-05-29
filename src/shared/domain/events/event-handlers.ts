import { ServiceContainer } from '@/config/services';
import {
  UserEmailVerificationRequested,
  UserPasswordChangedNotificationRequested,
  UserPasswordResetRequested,
  UserWelcomeEmailRequested,
} from '@/modules/user/domain/events/user.events';

// ✅ IMPORTAR HANDLERS DE SEGURIDAD
import '@/modules/security/domain/events/security-event-handlers';

const dispatcher = ServiceContainer.getDomainEventDispatcher();
const emailService = ServiceContainer.getEmailService();

// Suscribimos el handler para enviar correo de verificación cuando se solicita
dispatcher.subscribe(
  'UserEmailVerificationRequested',
  async (event: UserEmailVerificationRequested) => {
    try {
      await emailService.sendVerificationEmail(event.email, event.token);
      // Puedes agregar logging, auditoría, etc. aquí
    } catch (error) {
      // Manejo de errores (log, alertas, etc.)
      console.error('Error enviando email de verificación:', error);
    }
  },
);

// Suscribimos el handler para notificación de cambio de contraseña
dispatcher.subscribe(
  'UserPasswordChangedNotificationRequested',
  async (event: UserPasswordChangedNotificationRequested) => {
    try {
      await emailService.sendPasswordChangedNotification(event.email);
      // Puedes agregar logging, auditoría, etc. aquí
    } catch (error) {
      // Manejo de errores (log, alertas, etc.)
      console.error('Error enviando notificación de cambio de contraseña:', error);
    }
  },
);

// Suscribimos el handler para envío de email de reset de contraseña
dispatcher.subscribe('UserPasswordResetRequested', async (event: UserPasswordResetRequested) => {
  try {
    await emailService.sendPasswordResetEmail(event.email, event.token);
    // Puedes agregar logging, auditoría, etc. aquí
  } catch (error) {
    // Manejo de errores (log, alertas, etc.)
    console.error('Error enviando email de reset de contraseña:', error);
  }
});

// Suscribimos el handler para envío de email de bienvenida al usuario
dispatcher.subscribe('UserWelcomeEmailRequested', async (event: UserWelcomeEmailRequested) => {
  try {
    await emailService.sendWelcomeEmail(event.email);
    // Puedes agregar logging, auditoría, etc. aquí
  } catch (error) {
    // Manejo de errores (log, alertas, etc.)
    console.error('Error enviando email de bienvenida:', error);
  }
});
