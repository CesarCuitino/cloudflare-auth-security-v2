/**
 * 🔐 CHANGE PASSWORD USE CASE
 * Caso de uso para cambiar la contraseña de un usuario
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { ChangePasswordRequestDto, ChangedPasswordResponseDto } from '../dtos';
import { USER_LIMITS } from '@/modules/user/domain/constants/user.constants';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IUserUseCaseDependencies } from './user-use-case.factory';

export class ChangePasswordUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: ChangePasswordRequestDto): Promise<ChangedPasswordResponseDto> {
    const { userRepository, passwordService, logger } = this.dependencies;
    logger.debug('Changing user password', { request });

    try {
      // Crear Value Object para el ID
      const userId = new IdValue(request.userId);

      // Buscar usuario en el repositorio
      const userSnapshot = await userRepository.findUserById(userId);

      // Verificar si el usuario existe
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId });
      }

      // Validar contraseña actual
      const isCurrentPasswordValid = await passwordService.compare(
        request.currentPassword,
        userSnapshot.passwordHash,
      );

      if (!isCurrentPasswordValid) {
        throw DomainError.create(ERROR_CODES.INVALID_CREDENTIALS, {});
      }

      // Validar longitud de la nueva contraseña
      if (request.newPassword.length < USER_LIMITS.MIN_PASSWORD_LENGTH) {
        throw DomainError.create(ERROR_CODES.VALIDATION_PASSWORD_MIN_LENGTH, {
          minLength: USER_LIMITS.MIN_PASSWORD_LENGTH,
        });
      }

      // Generar hash de la nueva contraseña
      const newPasswordHash = await passwordService.hash(request.newPassword);

      // Actualizar usuario
      await userRepository.changePassword(userId, newPasswordHash);

      logger.info('User password changed successfully', { userSnapshot });

      // Retornar respuesta
      return {
        message: 'Password changed successfully',
      };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      logger.error('Error changing user password', error as Error, { request });
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'ChangePasswordUseCase',
        request,
        error,
      });
    }
  }
}
