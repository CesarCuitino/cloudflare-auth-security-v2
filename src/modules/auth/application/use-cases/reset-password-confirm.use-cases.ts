/**
 * 🔑 RESET PASSWORD USE CASE
 * Caso de uso específico para restablecer la contraseña del usuario
 */

import { AUTH_ACTION, SessionEntity, PasswordValue } from '@/modules/auth/domain';
import { DomainError, ERROR_CODES } from '@/shared/domain';
import type {
  ResetPasswordConfirmRequestDto,
  ResetPasswordConfirmResponseDto,
} from '@/modules/auth/application/dtos';
import type { IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import { UserEntity } from '@/modules/user/domain/entities';
import { UserPasswordChangedNotificationRequested } from '@/modules/user/domain/events/user.events';

export class ResetPasswordConfirmUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(request: ResetPasswordConfirmRequestDto): Promise<ResetPasswordConfirmResponseDto> {
    const { token, newPassword, ipAddress, userAgent, deviceInfo } = request;
    const {
      domainEventDispatcher,
      userRepository,
      tokenRepository,
      sessionRepository,
      passwordService,
    } = this.dependencies;

    try {
      // Validar nueva contraseña
      const passwordVO = new PasswordValue(newPassword);

      // Buscar el token
      const resetToken = await tokenRepository.findTokenByValue(token);
      if (!resetToken || !resetToken.isValid()) {
        // Registrar sesión fallida
        const session = SessionEntity.create({
          userId: undefined,
          ipAddress,
          success: false,
          userAgent,
          deviceInfo,
          action: AUTH_ACTION.PASSWORD_RESET,
          failureReason: 'Token inválido o expirado',
        });
        await sessionRepository.saveAuthSession(session.toSnapshot());
        throw DomainError.create(ERROR_CODES.TOKEN_INVALID, { token });
      }

      // Obtener el usuario
      const userSnapshot = await userRepository.findUserById(resetToken.userId);
      if (!userSnapshot) {
        const session = SessionEntity.create({
          userId: undefined,
          ipAddress,
          success: false,
          userAgent,
          deviceInfo,
          action: AUTH_ACTION.PASSWORD_RESET,
          failureReason: 'Usuario no encontrado',
        });
        await sessionRepository.saveAuthSession(session.toSnapshot());
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: resetToken.userId });
      }

      // Hash de la nueva contraseña
      const hashedPassword = await passwordService.hash(passwordVO.value);

      // Reconstruir la entidad desde el snapshot
      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);

      // Actualizar contraseña
      user.updatePassword(hashedPassword);

      // Marcar token como usado
      await tokenRepository.markTokenAsUsed(token);

      // Revocar todos los refresh tokens del usuario por seguridad
      await tokenRepository.revokeTokensByUserAndType(resetToken.userId.value, 'refresh');

      // Actualizar el usuario
      await userRepository.update(user.toSnapshot());

      // Reset failed login attempts
      user.resetFailedLoginAttempts();
      await userRepository.update(user.toSnapshot());

      // Publicar evento para notificación de cambio de contraseña
      domainEventDispatcher.addEvent(
        new UserPasswordChangedNotificationRequested(user.id.value, user.email.value),
      );

      // Publicar todos los eventos de dominio generados
      user.publishDomainEvents();
      domainEventDispatcher.publishAll(domainEventDispatcher.getEvents());
      domainEventDispatcher.clearEvents();

      // Registrar sesión exitosa
      const session = SessionEntity.create({
        userId: user.id.value,
        ipAddress,
        success: true,
        action: AUTH_ACTION.PASSWORD_RESET,
        userAgent: userAgent || 'Unknown User Agent',
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());

      return { userId: user.id.value, passwordChanged: true };
    } catch (error) {
      // Registrar sesión fallida
      const session = SessionEntity.create({
        userId: undefined,
        ipAddress,
        success: false,
        userAgent: userAgent || 'Unknown User Agent',
        deviceInfo: deviceInfo || 'Unknown Device',
        action: AUTH_ACTION.PASSWORD_RESET,
        failureReason: error instanceof DomainError ? error.message : 'Error desconocido',
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        useCase: 'ResetPasswordConfirmUseCase',
        request,
        error,
      });
    }
  }
}
