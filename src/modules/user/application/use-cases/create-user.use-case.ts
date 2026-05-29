/**
 * 🔐 CREATE USER USE CASE
 * Caso de uso para la creación de usuarios
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { UserFactory } from '@/modules/user/domain/entities/user.entities';
import { EmailValue, PasswordValue } from '@/shared/domain/shared.value-objects';
import { CreateUserRequestDto, CreateUserResponseDto } from '@/modules/user/application/dtos';
import { USER_STATUS } from '@/modules/user/domain/constants/user.constants';
import { IUserUseCaseDependencies } from './user-use-case.factory';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class CreateUserUseCase {
  constructor(private readonly dependencies: IUserUseCaseDependencies) {}

  async execute(request: CreateUserRequestDto): Promise<CreateUserResponseDto> {
    const { userRepository, passwordService, domainEventDispatcher } = this.dependencies;

    // Validar y encapsular la contraseña
    const password = new PasswordValue(request.password);

    // Verificar si el email ya existe
    const emailExists = await userRepository.existsByEmail(new EmailValue(request.email));
    if (emailExists) {
      throw DomainError.create(ERROR_CODES.EMAIL_ALREADY_EXISTS, { email: request.email });
    }

    // Generar hash de contraseña
    const passwordHash = await passwordService.hash(password.value);

    // Crear entidad de usuario usando UserFactory
    const user = UserFactory.create(
      {
        email: request.email,
        passwordHash,
        status: USER_STATUS.PENDING_VERIFICATION,
      },
      domainEventDispatcher,
    );

    // Guardar usuario
    await userRepository.create(user.toSnapshot());

    // Publicar eventos de dominio
    user.publishDomainEvents();

    // Retornar respuesta
    return {
      id: user.id.value,
    };
  }
}
