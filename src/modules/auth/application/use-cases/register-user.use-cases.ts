/**
 * 📝 REGISTER USER USE CASE
 * Caso de uso específico para el registro de usuarios
 * Siguiendo principios de Clean Architecture y Single Responsibility
 */

import { AUTH_ACTION, SessionEntity, PasswordValue, TokenEntity, TOKEN_TYPE } from '@/modules/auth/domain';
import { DomainError, EmailValue, ERROR_CODES } from '@/shared/domain';
import type { RegisterRequestDto, RegisterResponseDto } from '@/modules/auth/application/dtos';
import type { IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import { UserFactory } from '@/modules/user/domain/entities';
import { UserEmailVerificationRequested } from '@/modules/user/domain/events/user.events';

export class RegisterUserUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(request: RegisterRequestDto): Promise<RegisterResponseDto> {
    const { email, password, ipAddress, userAgent, deviceInfo } = request;
    const { userRepository, passwordService, domainEventDispatcher, sessionRepository } =
      this.dependencies;

    try {
      // Validar datos de entrada
      const emailVO = new EmailValue(email);
      const passwordVO = new PasswordValue(password);

      // Verificar si el usuario ya existe
      const existingUser = await userRepository.findUserByEmail(emailVO);
      if (existingUser) {
        throw DomainError.create(ERROR_CODES.EMAIL_ALREADY_EXISTS, { email: emailVO.value });
      }

      // Hash de la contraseña
      const hashedPassword = await passwordService.hash(passwordVO.value);

      // Crear el usuario con un rol predeterminado
      const user = UserFactory.create(
        {
          email: emailVO.value,
          passwordHash: hashedPassword,
        },
        domainEventDispatcher,
      );

      // Guardar el usuario
      await userRepository.create(user.toSnapshot());

      // Generar token de verificación
      const emailVerificationToken = TokenEntity.create({
        userId: user.id,
        type: TOKEN_TYPE.EMAIL_VERIFICATION,
        deviceInfo: deviceInfo || '',
        userAgent: userAgent || '',
        ipAddress: ipAddress || '',
      });

      // Publicar evento para envío de email de verificación
      domainEventDispatcher.addEvent(
        new UserEmailVerificationRequested(
          user.id.value,
          user.email.value,
          emailVerificationToken.token.value,
        ),
      );

      // Publicar todos los eventos de dominio generados por el usuario y el caso de uso
      user.publishDomainEvents();
      domainEventDispatcher.publishAll(domainEventDispatcher.getEvents());
      domainEventDispatcher.clearEvents();

      // Registrar sesión exitosa
      const session = SessionEntity.create({
        userId: user.id.value,
        ipAddress,
        action: AUTH_ACTION.REGISTER,
        userAgent: userAgent || 'unknown',
        deviceInfo: deviceInfo || 'unknown',
        success: true,
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      return {
        userId: user.id.value,
        verificationRequired: true,
      };
    } catch (error) {
      // Registrar sesión fallida
      const session = SessionEntity.create({
        success: false,
        userId: undefined,
        ipAddress,
        userAgent: userAgent || 'unknown',
        deviceInfo: deviceInfo || 'unknown',
        action: AUTH_ACTION.REGISTER,
        failureReason: error instanceof DomainError ? error.message : 'Error desconocido',
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        useCase: 'RegisterUserUseCase',
        request,
        error,
      });
    }
  }
}
