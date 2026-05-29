// Responsabilidad: Define las interfaces de los servicios de dominio, es decir, la lógica de negocio relacionada con la autenticación (registro, login, reseteo de contraseña, etc.).

import { TokenProps } from '@/modules/auth/domain/entities/token.entities';

export interface IJwtService {
  generateToken(props: TokenProps): Promise<string>;
  verifyToken(token: string): Promise<Record<string, any> | null>;
  extractBearerToken(authHeader?: string): string | null;
}
