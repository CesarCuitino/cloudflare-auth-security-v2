/**
 * ✅ VERIFY EMAIL USE CASE
 * Caso de uso específico para la verificación de email
 */

import { USER_STATUS } from '@/modules/user/domain/constants/user.constants';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { type IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import {
  type VerifyEmailRequestDto,
  type VerifyEmailResponseDto,
} from '@/modules/auth/application/dtos/auth.dtos';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { UserEntity } from '@/modules/user/domain/entities';
import { UserWelcomeEmailRequested } from '@/modules/user/domain/events/user.events';

export interface VerifyEmailRequest {
  readonly token: string;
}

export class VerifyEmailUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(request: VerifyEmailRequestDto): Promise<VerifyEmailResponseDto> {
    const { token } = request;
    const { userRepository, tokenRepository, domainEventDispatcher } = this.dependencies;
    try {
      // Buscar el token
      const verificationToken = await tokenRepository.findTokenByValue(token);
      if (!verificationToken) {
        throw DomainError.create(ERROR_CODES.TOKEN_INVALID, { token });
      }
      if (!verificationToken.isValid()) {
        await tokenRepository.deleteToken(verificationToken.token.value);
        throw DomainError.create(ERROR_CODES.TOKEN_EXPIRED, { token });
      }
      // Obtener el usuario
      const userSnapshot = await userRepository.findUserById(verificationToken.userId);
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: verificationToken.userId });
      }
      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);
      // Verificar si el usuario ya está activo
      if (user.isActive()) {
        throw DomainError.create(ERROR_CODES.EMAIL_ALREADY_VERIFIED, { email: user.email });
      }
      // Activar el usuario
      await userRepository.updateStatus(verificationToken.userId, USER_STATUS.ACTIVE);
      // Eliminar el token usado
      await tokenRepository.deleteToken(verificationToken.token.value);

      // Publicar evento para envío de email de bienvenida
      domainEventDispatcher.addEvent(
        new UserWelcomeEmailRequested(userSnapshot.id, userSnapshot.email),
      );
      user.publishDomainEvents();
      domainEventDispatcher.publishAll(domainEventDispatcher.getEvents());
      domainEventDispatcher.clearEvents();

      return {
        emailVerified: true,
        verifiedAt: new Date(),
        userId: userSnapshot.id,
      };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        useCase: 'VerifyEmailUseCase',
        request,
        error,
      });
    }
  }
}
