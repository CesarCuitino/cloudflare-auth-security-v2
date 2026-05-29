/**
 * Servicio para generación y validación de desafíos MFA
 */
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
export class MfaService {
  async generateChallenge(
    userId: string,
    type: string,
  ): Promise<{ code: string; expiresAt: Date }> {
    // Genera código y fecha de expiración
    // Mejor lanzar un error de negocio tipado
    throw DomainError.create(ERROR_CODES.NOT_IMPLEMENTED, {
      method: 'generateChallenge',
      userId,
      type,
    });
  }

  async verifyChallenge(userId: string, code: string): Promise<boolean> {
    // Verifica si el código es válido
    throw DomainError.create(ERROR_CODES.NOT_IMPLEMENTED, {
      method: 'verifyChallenge',
      userId,
      code,
    });
  }
}
