/**
 * Value Object para secreto TOTP (MFA)
 */
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class TotpSecret extends ValueObject<string> {
  private constructor(value: string) {
    super(value);
  }

  static create(secret: string): TotpSecret {
    if (!secret || typeof secret !== 'string') {
      throw DomainError.create(ERROR_CODES.INVALID_REQUEST, {
        secret,
        reason: 'TOTP secret inválido',
      });
    }
    // Aquí podrías agregar validaciones de formato/base32
    return new TotpSecret(secret);
  }

  get value(): string {
    return this._value;
  }
}
