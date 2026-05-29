/**
 * 📧 REQUEST PASSWORD RESET USE CASE
 * Caso de uso específico para solicitar el restablecimiento de contraseña
 */

import { AUTH_ACTION, SessionEntity, TokenEntity } from '@/modules/auth/domain';
import { UserPasswordResetRequested } from '@/modules/user/domain/events/user.events';

import { EmailValue } from '@/shared/domain/shared.value-objects';
import { DomainError } from '@/shared/domain/shared.domain-error';
import type {
  ResetPasswordInitiateRequestDto,
  ResetPasswordInitiateResponseDto,
} from '@/modules/auth/application/dtos/auth.dtos';
import { type IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import { UserEntity } from '@/modules/user/domain/entities/user.entities';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class ResetPasswordInitiateUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(
    request: ResetPasswordInitiateRequestDto,
  ): Promise<ResetPasswordInitiateResponseDto> {
    const { email, ipAddress, userAgent } = request;
    const { userRepository, tokenRepository, sessionRepository, domainEventDispatcher } =
      this.dependencies;
    try {
      // Validar email
      const emailVO = new EmailValue(email);
      // Buscar el usuario
      const userSnapshot = await userRepository.findUserByEmail(emailVO);
      if (!userSnapshot) {
        // Por seguridad, no revelar si el email existe
        // Pero aún así registramos la sesión para auditoría
        const session = SessionEntity.create({
          userId: undefined,
          ipAddress,
          userAgent,
          success: false,
          action: AUTH_ACTION.PASSWORD_RESET,
          failureReason: 'Email no encontrado',
        });
        await sessionRepository.saveAuthSession(session.toSnapshot());
        // Retornar sin error para UX segura
        return {};
      }

      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);
      const passwordResetToken = TokenEntity.create({
        userId: user.id,
        type: 'password_reset',
        deviceInfo: '',
        userAgent: '',
        ipAddress: '',
      });

      await tokenRepository.saveToken(passwordResetToken);

      // Publicar evento para envío de email de reset de contraseña
      domainEventDispatcher.addEvent(
        new UserPasswordResetRequested(
          user.id.value,
          userSnapshot.email,
          passwordResetToken.token.value,
        ),
      );

      // Publicar todos los eventos de dominio generados
      user.publishDomainEvents();
      domainEventDispatcher.publishAll(domainEventDispatcher.getEvents());
      domainEventDispatcher.clearEvents();

      // Registrar sesión exitosa
      const session = SessionEntity.create({
        userId: userSnapshot.id,
        ipAddress,
        success: true,
        action: AUTH_ACTION.REQUEST_PASSWORD_RESET,
        userAgent,
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      return {};
    } catch (error) {
      // Registrar sesión fallida si ocurre un error inesperado
      const session = SessionEntity.create({
        userId: undefined,
        ipAddress,
        userAgent,
        success: false,
        action: AUTH_ACTION.REQUEST_PASSWORD_RESET,
        failureReason: error instanceof DomainError ? error.message : 'Error desconocido',
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        useCase: 'ResetPasswordInitiateUseCase',
        request,
        error,
      });
    }
  }
}
