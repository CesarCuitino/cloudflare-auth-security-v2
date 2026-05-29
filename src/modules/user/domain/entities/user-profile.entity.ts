import { DomainError } from '@/shared/domain/shared.domain-error';
import { ValueObject } from '@/shared/domain/shared.value-objects';
import { USER_LIMITS } from '@/modules/user/domain/constants/user.constants';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export interface UserProfileProps {
  id?: string;
  language?: string;
  timezone?: string;
  avatarUrl?: string;
  name?: UserNameValue;
  phone?: string;
  country?: string;
  createdAt?: Date;
  updatedAt?: Date;
}

/**
 * UserName - Nombre de usuario
 */
export class UserNameValue extends ValueObject<string> {
  constructor(value: string) {
    super(value);
    if (!this.isValidName(value)) {
      throw DomainError.create(ERROR_CODES.USER_INVALID_NAME, { name: value });
    }
  }

  get value(): string {
    return this._value;
  }

  private isValidName(value: string): boolean {
    const trimmed = value.trim();
    return trimmed.length >= 1 && trimmed.length <= USER_LIMITS.MAX_NAME_LENGTH;
  }
}

export class UserProfileEntity {
  private _id: string;
  private _language?: string;
  private _timezone?: string;
  private _avatarUrl?: string;
  private _name?: UserNameValue;
  private _phone?: string;
  private _country?: string;
  private _createdAt: Date;
  private _updatedAt: Date;

  //TODO: Implementar validaciones y lógica adicional según sea necesario
  // Por ahora, solo inicializa los valores
  constructor(props: UserProfileProps) {
    this._id = props.id || '';
    this._language = props.language;
    this._timezone = props.timezone;
    this._avatarUrl = props.avatarUrl;
    this._name = props.name;
    this._phone = props.phone;
    this._country = props.country;
    this._createdAt = props.createdAt || new Date();
    this._updatedAt = props.updatedAt || new Date();
  }
  get id(): string {
    return this._id;
  }

  get language(): string | undefined {
    return this._language;
  }

  get timezone(): string | undefined {
    return this._timezone;
  }

  get avatarUrl(): string | undefined {
    return this._avatarUrl;
  }

  get name(): UserNameValue | undefined {
    return this._name;
  }

  get phone(): string | undefined {
    return this._phone;
  }

  get country(): string | undefined {
    return this._country;
  }

  get createdAt(): Date {
    return this._createdAt;
  }

  get updatedAt(): Date {
    return this._updatedAt;
  }

  updateLanguage(newLanguage: string): void {
    this._language = newLanguage;
    this.updateTimestamp();
  }

  updateTimezone(newTimezone: string): void {
    this._timezone = newTimezone;
    this.updateTimestamp();
  }

  updateAvatarUrl(newAvatarUrl: string): void {
    this._avatarUrl = newAvatarUrl;
    this.updateTimestamp();
  }

  updateName(newName: UserNameValue): void {
    this._name = newName;
    this.updateTimestamp();
  }

  updatePhone(newPhone: string): void {
    this._phone = newPhone;
    this.updateTimestamp();
  }

  updateCountry(newCountry: string): void {
    this._country = newCountry;
    this.updateTimestamp();
  }

  private updateTimestamp(): void {
    this._updatedAt = new Date();
  }

  toSnapshot(): UserProfileProps {
    return {
      id: this._id,
      language: this._language,
      timezone: this._timezone,
      avatarUrl: this._avatarUrl,
      name: this._name,
      phone: this._phone,
      country: this._country,
      createdAt: this._createdAt,
      updatedAt: this._updatedAt,
    };
  }

  static fromSnapshot(snapshot: UserProfileProps): UserProfileEntity {
    return new UserProfileEntity(snapshot);
  }
}
