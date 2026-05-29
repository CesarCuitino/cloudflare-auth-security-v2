import { IUserRepository } from '@/modules/user/domain/interfaces/user.repository.interfaces';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ILogger } from '@/modules/user/application/interfaces/user.services.interfaces';
import { IDomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { UserEntity } from '@/modules/user/domain/entities/user.entities';
import { SuspendRequestDto, SuspendResponseDto } from '../dtos';

export class SuspendUseCase {
  constructor(
    private readonly dependencies: {
      userRepository: IUserRepository;
      logger: ILogger;
      domainEventDispatcher: IDomainEventDispatcher;
    },
  ) {}

  async execute(request: SuspendRequestDto): Promise<SuspendResponseDto> {
    const { userRepository, logger, domainEventDispatcher } = this.dependencies;
    logger.info('Suspending user', { userId: request.userId });

    try {
      const userSnapshot = await userRepository.findUserById(new IdValue(request.userId));
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: request.userId });
      }

      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);
      user.suspend();
      await userRepository.create(user.toSnapshot());
      user.publishDomainEvents();
      logger.info('User suspended successfully', { request });
      return {};
    } catch (error) {
      logger.error('Failed to suspend user', error as Error, { request });
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'SuspendUserUseCase',
        request,
        error,
      });
    }
  }
}
