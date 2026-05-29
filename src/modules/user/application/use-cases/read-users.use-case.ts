import {
  ReadUsersRequestDto,
  ReadUsersResponseDto,
  mapUserSnapshotToResponseDto,
} from '@/modules/user/application/dtos';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class ReadUsersUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: ReadUsersRequestDto): Promise<ReadUsersResponseDto> {
    const { userRepository, logger } = this.dependencies;

    logger.info('Getting paginated users', { ...request });

    try {
      const { search, filters, page, limit, sortBy, sortOrder } = request;
      const result = await userRepository.read({
        search,
        filters,
        page,
        limit,
        sortBy,
        sortOrder,
      });
      const users = result.data.map((user) => mapUserSnapshotToResponseDto(user));
      return {
        data: users,
        pagination: result.pagination,
      };
    } catch (error) {
      this.dependencies.logger.error('Failed to get paginated users', error as Error, {
        ...request,
      });
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.USER_UNEXPECTED_ERROR, {
        useCase: 'ReadUsersUseCase',
        request,
        error,
      });
    }
  }
}
