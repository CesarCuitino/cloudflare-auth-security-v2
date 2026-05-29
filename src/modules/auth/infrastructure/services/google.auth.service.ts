/**
 * Servicio para validación de tokens de Google OAuth
 */
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
export class GoogleAuthService {
  async verifyGoogleToken(token: string): Promise<{ email: string; googleId: string }> {
    // Aquí deberías llamar a la API de Google para validar el token
    // y extraer el email y googleId
    throw DomainError.create(ERROR_CODES.NOT_IMPLEMENTED, { method: 'verifyGoogleToken', token });
  }
}
