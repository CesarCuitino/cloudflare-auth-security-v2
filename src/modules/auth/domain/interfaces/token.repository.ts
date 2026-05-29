import type { TokenEntity } from '@/modules/auth/domain/entities/token.entities';
import type { TokenType } from '@/modules/auth/domain/types/auth.types';

export interface ITokenRepository {
  /**
   * Guarda un token de cualquier tipo (email, reset, refresh, etc.)
   */
  saveToken(token: TokenEntity<TokenType>): Promise<void>;

  /**
   * Busca un token por su valor (string)
   */
  findTokenByValue(token: string): Promise<TokenEntity<TokenType> | null>;

  /**
   * Elimina un token por su valor
   */
  deleteToken(token: string): Promise<void>;

  /**
   * Marca un token como usado (por ejemplo, para password reset)
   */
  markTokenAsUsed(token: string): Promise<void>;

  /**
   * Revoca un token (por ejemplo, refresh token)
   */
  revokeToken(token: string): Promise<void>;

  /**
   * Revoca todos los tokens de un usuario y tipo específico (opcional para control granular)
   */
  revokeTokensByUserAndType(userId: string, type?: string): Promise<void>;

  /**
   * Elimina tokens expirados (por tipo opcional)
   */
  deleteExpiredTokens(type?: string): Promise<void>;
}
