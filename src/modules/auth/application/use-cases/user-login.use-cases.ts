/**
 * 🔐 LOGIN USER USE CASE
 * Caso de uso específico para el login de usuarios
 * Incluye protección contra ataques de fuerza bruta
 */

import { LoginRequestDto, LoginResponseDto } from '../dtos/auth.dtos';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { type IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import { EmailValue } from '@/shared/domain/shared.value-objects';
import { UserEntity } from '@/modules/user/domain/entities';
import { TokenEntity, SessionEntity, AUTH_ACTION } from '@/modules/auth/domain';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class LoginUserUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(request: LoginRequestDto): Promise<LoginResponseDto> {
    const { email, password, userAgent, rememberMe, deviceInfo } = request;
    const {
      userRepository,
      tokenRepository,
      passwordService,
      domainEventDispatcher,
      securityService,
      jwtService,
      sessionRepository,
    } = this.dependencies;

    let sessionLogged = false;
    const ipAddress = await securityService.getIpAddress();
    try {
      // Validar email
      const emailVO = new EmailValue(email);
      // Buscar el usuario
      const userSnapshot = await userRepository.findUserByEmail(emailVO);
      if (!userSnapshot) {
        throw DomainError.create(ERROR_CODES.INVALID_CREDENTIALS, { email });
      }
      const user = UserEntity.fromSnapshot(userSnapshot, domainEventDispatcher);

      // Verificar si la cuenta está bloqueada
      const isLocked = await userRepository.isUserLocked(user.id);
      if (isLocked) {
        throw DomainError.create(ERROR_CODES.ACCOUNT_LOCKED);
      }

      // Verificar contraseña
      const isValidPassword = await passwordService.compare(password, user.passwordHash.value);
      if (!isValidPassword) {
        throw DomainError.create(ERROR_CODES.INVALID_CREDENTIALS);
      }

      // Verificar estado del usuario
      if (!user.isActive()) {
        throw DomainError.create(ERROR_CODES.USER_INACTIVE);
      }

      // Reset intentos fallidos
      user.resetFailedLoginAttempts();
      await userRepository.update(user.toSnapshot());

      // Definir props base para los tokens
      const baseTokenProps = {
        userId: user.id,
        deviceInfo: deviceInfo || '',
        userAgent: userAgent || '',
        ipAddress,
      };

      // Generar accessToken JWT
      const accessTokenJwt = await jwtService.generateToken({
        ...baseTokenProps,
        type: 'access',
      });

      // Generar refreshToken JWT
      const refreshTokenJwt = await jwtService.generateToken({
        ...baseTokenProps,
        type: 'refresh',
      });

      // Persistir los JWT como valor del token para trazabilidad y revocación
      const accessToken = TokenEntity.create({
        ...baseTokenProps,
        type: 'access',
        tokenValue: accessTokenJwt,
      });
      const refreshToken = TokenEntity.create({
        ...baseTokenProps,
        type: 'refresh',
        tokenValue: refreshTokenJwt,
      });
      await tokenRepository.saveToken(accessToken);
      await tokenRepository.saveToken(refreshToken);

      // Registrar sesión exitosa
      const session = SessionEntity.create({
        userId: user.id.value,
        success: true,
        ipAddress,
        action: AUTH_ACTION.LOGIN,
        userAgent: userAgent || 'Unknown User Agent',
      });
      await sessionRepository.saveAuthSession(session.toSnapshot());
      sessionLogged = true;
      return {
        tokens: {
          accessToken: accessTokenJwt,
          refreshToken: refreshTokenJwt,
        },
      };
    } catch (error) {
      if (!sessionLogged) {
        const session = SessionEntity.create({
          userId: undefined,
          ipAddress,
          success: false,
          userAgent: userAgent || 'Unknown User Agent',
          action: AUTH_ACTION.LOGIN,
          failureReason: error instanceof DomainError ? error.message : 'Error desconocido',
        });
        await sessionRepository.saveAuthSession(session.toSnapshot());
      }
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        useCase: 'UserLoginUseCase',
        request,
        error,
      });
    }
  }
}
