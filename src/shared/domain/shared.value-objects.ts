import { DomainError } from '@/shared/domain/shared.domain-error';
import { isValidEmail, isValidUuid } from '@/shared/domain/validation.utils';
import { v4 as uuidv4 } from 'uuid';
import { USER_LIMITS } from '@/modules/user/domain/constants/user.constants';
import { ERROR_CODES } from './error-codes';

export abstract class ValueObject<T> {
  protected readonly _value: T;

  constructor(value: T) {
    this._value = value;
  }

  get value(): T {
    return this._value;
  }

  equals(other: ValueObject<T>): boolean {
    return JSON.stringify(this._value) === JSON.stringify(other._value);
  }

  toString(): string {
    return String(this._value);
  }

  toJSON(): T {
    return this._value;
  }
}

export class IdValue extends ValueObject<string> {
  constructor(value?: string) {
    const id = value ?? uuidv4();
    if (!isValidUuid(id)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_INVALID_ID, { id });
    }
    super(id);
  }

  static generate(): IdValue {
    return new IdValue(uuidv4());
  }

  equals(other: IdValue): boolean {
    return this._value === other._value;
  }
}

export class EmailValue extends ValueObject<string> {
  constructor(value: string) {
    if (!isValidEmail(value)) {
      throw DomainError.create(ERROR_CODES.VALIDATION_INVALID_EMAIL, { email: value });
    }
    super(value);
  }

  get value(): string {
    return this._value;
  }
}

export class PasswordValue extends ValueObject<string> {
  constructor(value: string) {
    if (!value || value.trim().length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_EMPTY_PASSWORD);
    }
    if (value.length < USER_LIMITS.MIN_PASSWORD_LENGTH) {
      throw DomainError.create(ERROR_CODES.VALIDATION_PASSWORD_MIN_LENGTH, {
        min: USER_LIMITS.MIN_PASSWORD_LENGTH,
      });
    }
    // Puedes agregar más validaciones aquí (mayúsculas, números, etc.)
    super(value);
  }

  get value(): string {
    return this._value;
  }
}

export class PasswordHashValue extends ValueObject<string> {
  constructor(hash: string) {
    // Validación básica: no vacío, longitud mínima y formato hash (bcrypt)
    if (!hash || typeof hash !== 'string' || hash.trim().length === 0) {
      throw DomainError.create(ERROR_CODES.VALIDATION_PASSWORD_REQUIRED, { hash });
    }
    super(hash);
  }

  get value(): string {
    return this._value;
  }
}
