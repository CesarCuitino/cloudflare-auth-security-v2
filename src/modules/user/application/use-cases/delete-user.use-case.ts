/**
 * 🔐 DELETE USER USE CASE
 * Caso de uso para eliminar un usuario
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { DeleteUserResponseDto } from '@/modules/user/application/dtos';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class DeleteUserUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(id: string): Promise<DeleteUserResponseDto> {
    const { userRepository, logger } = this.dependencies;
    logger.debug('Deleting user', { id });

    try {
      // Crear Value Object para el ID
      const userId = new IdValue(id);

      // Verificar si el usuario existe
      const user = await userRepository.findUserById(userId);
      if (!user) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { id });
      }

      // Eliminar usuario
      await userRepository.delete(userId);

      logger.info('User deleted successfully', { id });

      // Retornar respuesta
      return {
        id,
      };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      logger.error('Error deleting user', error as Error, { id });
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'DeleteUserUseCase',
        id,
        error,
      });
    }
  }
}
