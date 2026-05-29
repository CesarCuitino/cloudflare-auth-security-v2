/**
 * Value Objects relacionados con la entidad User.
 */

import { DomainError } from '@/shared/domain/shared.domain-error';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { USER_LIMITS } from '@/modules/user/domain/constants/user.constants';

/**
 * UserId - Identificador único de usuario (UUID)
 */
/*
export class UserIdValue extends ValueObject<string> {
  constructor(value: string) {
    super(value);
    if (!this.isValidUUID(value)) {
      throw DomainError.create('user.id.invalid', { id: value }, 'USER_INVALID_ID');
    }
  }

  get value(): string {
    return this._value;
  }

  private isValidUUID(value: string): boolean {
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    return uuidRegex.test(value);
  }
}*/
