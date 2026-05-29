/**
 * 📦 USER USE CASES - SERVICE AGGREGATOR PATTERN
 *
 * 🎯 PROPÓSITO:
 * Este archivo implementa un punto único de entrada para todos los casos de uso
 * relacionados con usuarios, siguiendo el patrón Service Aggregator.
 *
 * 🏗️ ARQUITECTURA:
 * - Clean Architecture con casos de uso individuales
 * - Inyección de dependencias manual
 * - Simplifica la integración con controladores
 *
 * 📋 FUNCIONALIDAD:
 * - Centraliza la inicialización de casos de uso
 * - Proporciona métodos públicos para interactuar con los casos de uso
 * - Re-exporta casos de uso individuales para pruebas o uso directo
 */

import { UserUseCaseFactory, IUserUseCaseDependencies } from './use-cases/user-use-case.factory';
import type {
  FindUserByEmailRequestDto,
  FindUserByEmailResponseDto,
  CreateUserRequestDto,
  CreateUserResponseDto,
  UpdateUserRequestDto,
  UpdateUserResponseDto,
  FindUserByIdRequestDto,
  FindUserByIdResponseDto,
  ReadUsersRequestDto,
  ReadUsersResponseDto,
  DeleteUserResponseDto,
  DeleteUserRequestDto,
  ChangePasswordRequestDto,
  ChangePasswordResponseDto,
  ActivateRequestDto,
  ActivateResponseDto,
  SuspendRequestDto,
  SuspendResponseDto,
} from './dtos';

export class UserUseCases {
  private factory: UserUseCaseFactory;

  constructor(dependencies: IUserUseCaseDependencies) {
    this.factory = new UserUseCaseFactory(dependencies);
  }

  async createUser(request: CreateUserRequestDto): Promise<CreateUserResponseDto> {
    return this.factory.createCreateUserUseCase().execute(request);
  }

  async updateUser(request: UpdateUserRequestDto): Promise<UpdateUserResponseDto> {
    return this.factory.createUpdateUserUseCase().execute(request);
  }
  async deleteUser(request: DeleteUserRequestDto): Promise<DeleteUserResponseDto> {
    return this.factory.createDeleteUserUseCase().execute(request.id);
  }
  async readUsers(request: ReadUsersRequestDto): Promise<ReadUsersResponseDto> {
    return this.factory.createReadUsersUseCase().execute(request);
  }
  async findUserById(request: FindUserByIdRequestDto): Promise<FindUserByIdResponseDto> {
    return this.factory.createFindUserByIdUseCase().execute(request);
  }
  async findUserByEmail(request: FindUserByEmailRequestDto): Promise<FindUserByEmailResponseDto> {
    return this.factory.createFindUserByEmailUseCase().execute(request);
  }
  async changePassword(request: ChangePasswordRequestDto): Promise<ChangePasswordResponseDto> {
    return this.factory.createChangePasswordUseCase().execute(request);
  }
  async activate(request: ActivateRequestDto): Promise<ActivateResponseDto> {
    return this.factory.createActivateUseCase().execute(request);
  }
  async suspend(request: SuspendRequestDto): Promise<SuspendResponseDto> {
    return this.factory.createSuspendUseCase().execute(request);
  }
}

export type { IUserUseCaseDependencies };

export * from './use-cases';
