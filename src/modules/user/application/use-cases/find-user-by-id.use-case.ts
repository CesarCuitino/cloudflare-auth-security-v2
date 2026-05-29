/**
 * 🔐 GET USER BY ID USE CASE
 * Caso de uso para obtener un usuario por su ID
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { IdValue } from '@/shared/domain/shared.value-objects';
import {
  FindUserByIdRequestDto,
  FindUserByIdResponseDto,
  mapUserSnapshotToResponseDto,
} from '@/modules/user/application/dtos';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class FindUserByIdUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: FindUserByIdRequestDto): Promise<FindUserByIdResponseDto> {
    const { userRepository, logger } = this.dependencies;
    logger.debug('Getting user by ID', { request });

    try {
      // Crear Value Object para el ID
      const userId = new IdValue(request.userId);

      // Buscar usuario en el repositorio
      const userSnapshot = await userRepository.findUserById(userId);

      // Verificar si el usuario existe
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId });
      }

      logger.debug('User found', { userId });
      return { user: mapUserSnapshotToResponseDto(userSnapshot) };
    } catch (error) {
      if (error instanceof DomainError) throw error;
      logger.error('Error getting user by ID', error as Error, { request });
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'FindUserByIdUseCase',
        request,
        error,
      });
    }
  }
}
