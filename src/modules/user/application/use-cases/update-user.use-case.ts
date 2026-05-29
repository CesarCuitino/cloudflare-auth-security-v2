/**
 * 🔐 UPDATE USER USE CASE
 * Caso de uso para actualizar un usuario
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { UpdateUserRequestDto, UpdateUserResponseDto } from '../dtos';
import { UserEntity } from '../../domain/entities/user.entities';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class UpdateUserUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: UpdateUserRequestDto): Promise<UpdateUserResponseDto> {
    const { userRepository, logger, domainEventDispatcher, passwordService } = this.dependencies;
    logger.debug('Updating user', { request });

    try {
      // Crear Value Object para el ID
      const userId = new IdValue(request.userId);

      // Buscar usuario en el repositorio
      const userSnapshot = await userRepository.findUserById(userId);

      // Verificar si el usuario existe
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: request.userId });
      }

      // Reconstruir la entidad desde el snapshot
      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);

      // Si no hay cambios, retornar
      if (!user.hasChanges()) {
        return {
          id: user.id.value,
        };
      }

      // Persistir cambios en el repositorio
      await userRepository.update(user.toSnapshot());

      // Publicar eventos de dominio
      user.publishDomainEvents();

      logger.info('User updated successfully', { userId: user.id.value });

      // Retornar respuesta
      return {
        id: user.id.value,
      };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      logger.error('Error updating user', error as Error, { userId: request.userId });
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'UpdateUserUseCase',
        userId: request.userId,
        request,
        error,
      });
    }
  }
}
