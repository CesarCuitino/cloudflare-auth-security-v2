/**
 * 🚪 LOGOUT USER USE CASE
 * Caso de uso específico para el logout de usuarios
 */

import { AUTH_ACTION, SessionEntity } from '@/modules/auth/domain';
import { type IAuthUseCaseDependencies } from '@/modules/auth/application/use-cases/auth.use-case.factory';
import { LogoutRequestDto } from '../dtos/auth.dtos';

export class LogoutUserUseCase {
  constructor(private readonly dependencies: IAuthUseCaseDependencies) {}

  async execute(request: LogoutRequestDto): Promise<void> {
    const { refreshToken, ipAddress, userAgent, deviceInfo } = request;
    const { tokenRepository, sessionRepository } = this.dependencies;
    try {
      // Buscar y revocar el refresh token
      const token = await tokenRepository.findTokenByValue(refreshToken);
      if (token) {
        await tokenRepository.revokeToken(refreshToken);
        // Registrar logout exitoso
        const session = SessionEntity.create({
          ipAddress,
          userAgent,
          deviceInfo,
          success: true,
          action: AUTH_ACTION.LOGOUT,
        });
        await sessionRepository.saveAuthSession(session.toSnapshot());
      }
    } catch (error) {
      // No lanzar error en logout para mejor UX
      // Se puede loggear el error si se desea
      // console.error('Error during logout:', error);
    }
  }
}
