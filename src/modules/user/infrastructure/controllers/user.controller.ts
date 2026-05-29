/**
 * 🔐 USER CONTROLLER
 * Controlador para las operaciones de usuario
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ILogger } from '../../application/interfaces/user.services.interfaces';
import { UserUseCases } from '@/modules/user/application/user.use-cases';
import {
  CreateUserRequestDto,
  CreateUserResponseDto,
  UpdateUserRequestDto,
  UpdateUserResponseDto,
  DeleteUserRequestDto,
  DeleteUserResponseDto,
  ReadUsersRequestDto,
  ReadUsersResponseDto,
  FindUserByIdRequestDto,
  FindUserByIdResponseDto,
  FindUserByEmailRequestDto,
  FindUserByEmailResponseDto,
  ChangePasswordRequestDto,
  ChangePasswordResponseDto,
  ActivateRequestDto,
  ActivateResponseDto,
  SuspendRequestDto,
  SuspendResponseDto,
} from '../../application/dtos';
import { BaseController } from '@/shared/base-controller';
import { ApiResponse } from '@/shared/api-response';
import { ERROR_CODES } from '@/shared/domain/error-codes';

// Controlador: No debe depender de detalles del framework (como Context de Hono). Debe recibir DTOs o parámetros simples, y retornar objetos de respuesta (no respuestas HTTP).

export class UserController extends BaseController {
  constructor(private readonly userUseCases: UserUseCases) {
    super();
  }

  async readUsers(request: ReadUsersRequestDto): Promise<ReadUsersResponseDto> {
    try {
      const result = await this.userUseCases.readUsers(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'readUsers', error });
    }
  }

  /**
   * Crea un nuevo usuario
   */
  async createUser(request: CreateUserRequestDto): Promise<CreateUserResponseDto> {
    try {
      const result = await this.userUseCases.createUser(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'createUser', error });
    }
  }

  /**
   * Actualiza un usuario
   */
  async updateUser(request: UpdateUserRequestDto): Promise<UpdateUserResponseDto> {
    try {
      const result = await this.userUseCases.updateUser(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'updateUser', error });
    }
  }

  /**
   * Elimina un usuario
   */
  async deleteUser(request: DeleteUserRequestDto): Promise<DeleteUserResponseDto> {
    try {
      const result = await this.userUseCases.deleteUser(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'deleteUser', error });
    }
  }

  /**
   * Obtiene un usuario por su ID
   */
  async findUserById(request: FindUserByIdRequestDto): Promise<FindUserByIdResponseDto> {
    try {
      const result = await this.userUseCases.findUserById(request);
      if (!result) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { id: request.userId });
      }
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'findUserById', error });
    }
  }

  async findUserByEmail(request: FindUserByEmailRequestDto): Promise<FindUserByEmailResponseDto> {
    try {
      const result = await this.userUseCases.findUserByEmail(request);
      if (!result) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { email: request.email });
      }
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'findUserByEmail', error });
    }
  }

  async changePassword(request: ChangePasswordRequestDto): Promise<ChangePasswordResponseDto> {
    try {
      const result = await this.userUseCases.changePassword(request);
      if (!result) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: request.userId });
      }
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'changePassword', error });
    }
  }

  async activate(request: ActivateRequestDto): Promise<ActivateResponseDto> {
    try {
      const result = await this.userUseCases.activate(request);
      if (!result) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: request.userId });
      }
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'activate', error });
    }
  }

  async suspend(request: SuspendRequestDto): Promise<SuspendResponseDto> {
    try {
      const result = await this.userUseCases.suspend(request);
      if (!result) {
        throw DomainError.create(ERROR_CODES.USER_NOT_FOUND, { userId: request.userId });
      }
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'suspend', error });
    }
  }
}

export interface IUserControllerDependencies {
  userUseCases: UserUseCases;
  logger: ILogger;
}

export class UserControllerFactory {
  constructor(private readonly dependencies: IUserControllerDependencies) {}

  create(): UserController {
    // Si el controlador necesita más dependencias, pásalas aquí
    return new UserController(this.dependencies.userUseCases);
    // Si agregas messageService/logger al constructor, pásalos también
  }
}
