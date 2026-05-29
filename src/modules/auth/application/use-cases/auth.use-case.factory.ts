import { type IUserRepository } from '@/modules/user/domain/interfaces';
import { type IDomainEventDispatcher } from '@/shared/domain';
import type { Bindings } from '@/config/env';
import * as AuthUseCases from './index';
import type { ISecurityService, IPasswordService } from '@/services';
import type {
  ISessionRepository,
  ITokenRepository,
  IJwtService,
} from '@/modules/auth/domain/interfaces';

export interface IAuthUseCaseDependencies {
  userRepository: IUserRepository;
  tokenRepository: ITokenRepository;
  sessionRepository: ISessionRepository;
  passwordService: IPasswordService;
  domainEventDispatcher: IDomainEventDispatcher;
  jwtService: IJwtService;
  securityService: ISecurityService;
  env: Bindings;
}

export class AuthUseCaseFactory {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  createRegisterUseCase(): AuthUseCases.RegisterUserUseCase {
    return new AuthUseCases.RegisterUserUseCase(this.dependencies);
  }

  createResetPasswordConfirmUseCase(): AuthUseCases.ResetPasswordConfirmUseCase {
    return new AuthUseCases.ResetPasswordConfirmUseCase(this.dependencies);
  }

  createResetPasswordInitiateUseCase(): AuthUseCases.ResetPasswordInitiateUseCase {
    return new AuthUseCases.ResetPasswordInitiateUseCase(this.dependencies);
  }

  createLoginUseCase(): AuthUseCases.LoginUserUseCase {
    return new AuthUseCases.LoginUserUseCase(this.dependencies);
  }

  createLogoutUseCase(): AuthUseCases.LogoutUserUseCase {
    return new AuthUseCases.LogoutUserUseCase(this.dependencies);
  }

  createVerifyEmailUseCase(): AuthUseCases.VerifyEmailUseCase {
    return new AuthUseCases.VerifyEmailUseCase(this.dependencies);
  }
}
