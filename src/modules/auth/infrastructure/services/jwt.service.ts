import type { IJwtService } from '@/modules/auth/domain/interfaces/services.interfaces';
import type { Bindings } from '@/config/env';
import { sign, verify } from 'hono/jwt';
import { TokenEntity, TokenProps } from '@/modules/auth/domain/entities/token.entities';

export class JwtService implements IJwtService {
  constructor(private env: Bindings) {}

  /**
   * Genera un JWT de cualquier tipo usando la lógica de negocio de TokenEntity
   */
  async generateToken(props: TokenProps): Promise<string> {
    const tokenEntity = TokenEntity.create(props);

    const jwtPayload = {
      sub: tokenEntity.userId,
      jti: tokenEntity.id,
      type: tokenEntity.type,
      exp: Math.floor(tokenEntity.expiresAt.getTime() / 1000),
      iat: Math.floor(tokenEntity.createdAt.getTime() / 1000),
      iss: 'cloudflare-auth',
      aud: 'cloudflare-auth-user',
      deviceInfo: tokenEntity.deviceInfo,
      userAgent: tokenEntity.userAgent,
      ipAddress: tokenEntity.ipAddress,
    };

    return await sign(jwtPayload, this.env.JWT_SECRET);
  }

  async verifyToken(token: string): Promise<Record<string, any> | null> {
    try {
      const payload = await verify(token, this.env.JWT_SECRET);
      const now = Math.floor(Date.now() / 1000);
      if (payload.exp && payload.exp < now) {
        return null;
      }
      // Si quieres lógica avanzada, puedes reconstruir un TokenEntity y usar isValid
      return payload as Record<string, any>;
    } catch {
      return null;
    }
  }

  extractBearerToken(authHeader?: string): string | null {
    if (!authHeader) return null;
    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0] !== 'Bearer') return null;
    return parts[1];
  }
}
