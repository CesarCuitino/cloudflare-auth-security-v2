import { DomainError } from '@/shared/domain/shared.domain-error';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { UserEntity } from '@/modules/user/domain/entities/user.entities';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { ActivateRequestDto, ActivateResponseDto } from '../dtos';

export class ActivateUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: ActivateRequestDto): Promise<ActivateResponseDto> {
    const { userRepository, logger, domainEventDispatcher } = this.dependencies;
    logger.info('Activating user', { request });

    try {
      const userSnapshot = await userRepository.findUserById(new IdValue(request.userId));
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { request });
      }

      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);
      user.activate();
      await userRepository.create(user.toSnapshot());
      user.publishDomainEvents();
      logger.info('User activated successfully', { request });
      return {};
    } catch (error) {
      logger.error('Failed to activate user', error as Error, { request });
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'ActivateUserUseCase',
        request,
        error,
      });
    }
  }
}
