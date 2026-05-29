import {
  FindUserByEmailRequestDto,
  FindUserByEmailResponseDto,
  mapUserSnapshotToResponseDto,
} from '@/modules/user/application/dtos';
import { EmailValue } from '@/shared/domain/shared.value-objects';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class FindUserByEmailUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: FindUserByEmailRequestDto): Promise<FindUserByEmailResponseDto> {
    const { userRepository, logger } = this.dependencies;
    logger.info('Getting user by email', { request: request.email });

    try {
      const userSnapshot = await userRepository.findUserByEmail(new EmailValue(request.email));

      if (!userSnapshot) {
        logger.info('User not found', { request: request.email });
        return { user: null };
      }

      return { user: mapUserSnapshotToResponseDto(userSnapshot) };
    } catch (error) {
      logger.error('Failed to get user by email', error as Error, { email: request.email });
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'FindUserByEmailUseCase',
        request,
        error,
      });
    }
  }
}
