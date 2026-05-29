import { IUserRepository } from '@/modules/user/domain/interfaces/user.repository.interfaces';
import { ILogger } from '@/modules/user/application/interfaces/user.services.interfaces';
import { IDomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';
import { IPasswordService } from '@/services/password/password.service';
import * as UserUseCases from './index';

export interface IUserUseCaseDependencies {
  userRepository: IUserRepository;
  logger: ILogger;
  domainEventDispatcher: IDomainEventDispatcher;
  passwordService: IPasswordService;
}

export class UserUseCaseFactory {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}
  // CRUD
  createCreateUserUseCase(): UserUseCases.CreateUserUseCase {
    return new UserUseCases.CreateUserUseCase(this.dependencies);
  }

  createReadUsersUseCase(): UserUseCases.ReadUsersUseCase {
    return new UserUseCases.ReadUsersUseCase(this.dependencies);
  }

  createUpdateUserUseCase(): UserUseCases.UpdateUserUseCase {
    return new UserUseCases.UpdateUserUseCase(this.dependencies);
  }

  createDeleteUserUseCase(): UserUseCases.DeleteUserUseCase {
    return new UserUseCases.DeleteUserUseCase(this.dependencies);
  }

  createFindUserByIdUseCase(): UserUseCases.FindUserByIdUseCase {
    return new UserUseCases.FindUserByIdUseCase(this.dependencies);
  }

  createFindUserByEmailUseCase(): UserUseCases.FindUserByEmailUseCase {
    return new UserUseCases.FindUserByEmailUseCase(this.dependencies);
  }

  createChangePasswordUseCase(): UserUseCases.ChangePasswordUseCase {
    return new UserUseCases.ChangePasswordUseCase(this.dependencies);
  }

  createActivateUseCase(): UserUseCases.ActivateUseCase {
    return new UserUseCases.ActivateUseCase(this.dependencies);
  }

  createSuspendUseCase(): UserUseCases.SuspendUseCase {
    return new UserUseCases.SuspendUseCase(this.dependencies);
  }
}
