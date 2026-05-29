/**
 * Este archivo define la entidad principal de usuario (User) y sus eventos de dominio.
 * Contiene la lógica de negocio relacionada con los usuarios y sus propiedades.
 */

/**
 * 🔐 USER ENTITIES
 * Entidades del dominio de usuarios
 */

import { PasswordHashValue, EmailValue, IdValue } from '@/shared/domain/shared.value-objects';
import { DomainError } from '@/shared/domain/shared.domain-error';
import {
  USER_STATUS,
  USER_STATUS_VALUES,
  USER_ROLE,
  USER_ROLE_VALUES,
} from '../constants/user.constants';
import { DomainEvent, type IDomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';
import _ from 'lodash';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { UserPasswordUpdated, UserStatusUpdated, UserEmailUpdated } from '../events/user.events';

// Interfaz para la creación de usuarios
export interface UserProps {
  id?: string;
  email: string;
  passwordHash: string;
  role?: USER_ROLE;
  status?: USER_STATUS;
  emailVerifiedAt?: Date | null;
  lockedUntil?: Date | null;
  failedLoginAttempts?: number;
  passwordChangedAt?: Date | null;
  createdAt?: Date;
  updatedAt?: Date | null;
}

// Interfaz para snapshot de usuario
export interface UserSnapshot {
  id: string;
  email: string;
  passwordHash: string;
  role: USER_ROLE;
  status: USER_STATUS;
  emailVerifiedAt: Date | null;
  lockedUntil: Date | null;
  failedLoginAttempts: number;
  passwordChangedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date | null;
}

/**
 * User - Entidad principal de usuario
 */
export class UserEntity {
  // Value Objects
  readonly id: IdValue;
  readonly passwordHash: PasswordHashValue;
  private readonly _initialSnapshot: UserSnapshot;

  // Propiedades primitivas
  private _role: USER_ROLE;
  private _status: USER_STATUS;
  private _email: EmailValue;
  private _emailVerifiedAt: Date | null;
  private _lockedUntil: Date | null;
  private _failedLoginAttempts: number;
  private _passwordChangedAt?: Date | null;
  private _createdAt: Date;
  private _updatedAt: Date | null;

  private readonly eventDispatcher: IDomainEventDispatcher;

  private constructor(props: UserProps, eventDispatcher: IDomainEventDispatcher) {
    this.id = props.id ? new IdValue(props.id) : new IdValue();
    this.passwordHash = new PasswordHashValue(props.passwordHash);
    this._role = props.role || USER_ROLE.GUEST;
    this._status = props.status || USER_STATUS.PENDING_VERIFICATION;
    this._email = new EmailValue(props.email);
    this._emailVerifiedAt = props.emailVerifiedAt || null;
    this._lockedUntil = props.lockedUntil || null;
    this._failedLoginAttempts = props.failedLoginAttempts || 0;
    this._passwordChangedAt = props.passwordChangedAt || null;
    this._createdAt = props.createdAt || new Date();
    this._updatedAt = props.updatedAt || null;

    this._initialSnapshot = this.toSnapshot();
    this.eventDispatcher = eventDispatcher;
  }

  // Getters
  get passwordChangedAt(): Date | null | undefined {
    return this._passwordChangedAt;
  }

  get status(): USER_STATUS {
    return this._status;
  }

  get role(): USER_ROLE {
    return this._role;
  }

  get email(): EmailValue {
    return this._email;
  }

  get emailVerifiedAt(): Date | null {
    return this._emailVerifiedAt;
  }

  get createdAt(): Date {
    return this._createdAt;
  }

  get updatedAt(): Date | null {
    return this._updatedAt;
  }

  get lockedUntil(): Date | null {
    return this._lockedUntil;
  }

  get failedLoginAttempts(): number {
    return this._failedLoginAttempts;
  }

  // Business logic methods
  isActive(): boolean {
    return this._status === USER_STATUS.ACTIVE;
  }

  isValidUserRole(): boolean {
    return USER_ROLE_VALUES.includes(this._role);
  }

  isEmailVerified(): boolean {
    return this._emailVerifiedAt !== null;
  }

  isLocked(): boolean {
    if (!this._lockedUntil) return false;
    return this._lockedUntil > new Date();
  }

  canLogin(): boolean {
    return this.isActive() && this.isEmailVerified() && !this.isLocked();
  }

  hasRole(role: USER_ROLE): boolean {
    return this._role === role;
  }

  private updateTimestamp(): void {
    this._updatedAt = new Date();
  }

  public updateStatus(newStatus: USER_STATUS): void {
    UserValidator.validateStatus(newStatus);
    this._status = newStatus;
    this.updateTimestamp();
    this.addDomainEvent(new UserStatusUpdated(this.id.value, newStatus));
  }

  // Cambiar addDomainEvent a público
  public addDomainEvent(event: DomainEvent): void {
    this.eventDispatcher.addEvent(event);
  }

  // Publicar y limpiar eventos
  public publishDomainEvents(): void {
    const events = this.eventDispatcher.getEvents();
    this.eventDispatcher.publishAll(events);
    this.eventDispatcher.clearEvents();
  }

  // Mutators
  verifyEmail(): void {
    if (this.isEmailVerified()) {
      return; // Ya está verificado
    }

    this._emailVerifiedAt = new Date();
    this.updateTimestamp();

    if (this._status === USER_STATUS.PENDING_VERIFICATION) {
      this.updateStatus(USER_STATUS.ACTIVE);
    }

    this.addDomainEvent(
      new UserEmailVerified(this.id.value, this.email.value, this._emailVerifiedAt),
    );
  }

  incrementFailedLoginAttempts(): number {
    this._failedLoginAttempts += 1;
    this.updateTimestamp();
    return this._failedLoginAttempts;
  }

  resetFailedLoginAttempts(): void {
    this._failedLoginAttempts = 0;
    this.updateTimestamp();
  }

  lockAccount(durationInSeconds: number): void {
    const lockUntil = new Date();
    lockUntil.setSeconds(lockUntil.getSeconds() + durationInSeconds);

    this._lockedUntil = lockUntil;
    this.updateStatus(USER_STATUS.LOCKED);
  }

  unlockAccount(): void {
    this._lockedUntil = null;
    this._failedLoginAttempts = 0;

    if (this._status === USER_STATUS.LOCKED) {
      this.updateStatus(
        this.isEmailVerified() ? USER_STATUS.ACTIVE : USER_STATUS.PENDING_VERIFICATION,
      );
    }
  }

  updateRole(newRole: USER_ROLE): void {
    UserValidator.validateRole(newRole);
    this._role = newRole;
    this.updateTimestamp();
  }

  public async updateEmail(
    newEmail: EmailValue,
    isEmailUnique: (email: EmailValue) => Promise<boolean>,
  ): Promise<void> {
    // Validar si el nuevo email es diferente al actual
    if (this.email.equals(newEmail)) {
      throw DomainError.create(ERROR_CODES.USER_EMAIL_NO_CHANGE, { email: newEmail.value });
    }

    // Verificar si el nuevo email ya está en uso
    const emailExists = await isEmailUnique(newEmail);
    if (emailExists) {
      throw DomainError.create(ERROR_CODES.EMAIL_ALREADY_EXISTS, { email: newEmail.value });
    }

    // Actualizar el email y generar eventos de dominio
    const oldEmail = this._email.value;
    this._email = newEmail;
    this._emailVerifiedAt = null; // Requiere verificación del nuevo email
    this.updateTimestamp();

    // Agregar eventos de dominio
    this.addDomainEvent(new UserEmailUpdated(this.id.value, newEmail.value));
    this.addDomainEvent(new UserEmailChangeNotification(this.id.value, oldEmail, newEmail.value));
  }

  /**
   * Activa al usuario cambiando su estado a ACTIVE
   */
  activate(): void {
    if (this._status === USER_STATUS.ACTIVE) {
      return; // Ya está activo
    }

    this.updateStatus(USER_STATUS.ACTIVE);
    this.addDomainEvent(new UserStatusChanged(this.id.value, this._status, USER_STATUS.ACTIVE));
  }

  // suspende
  suspend(): void {
    if (this._status === USER_STATUS.SUSPENDED) {
      return; // Ya está suspendido
    }

    this.updateStatus(USER_STATUS.SUSPENDED);
    this.addDomainEvent(new UserStatusChanged(this.id.value, this._status, USER_STATUS.SUSPENDED));
  }

  // Método para actualizar la contraseña
  updatePassword(newPasswordHash: string): void {
    if (this.passwordHash.value === newPasswordHash) {
      return; // No hay cambios
    }

    // Crear una nueva instancia de PasswordHashValue
    const newPasswordHashValue = new PasswordHashValue(newPasswordHash);
    Object.defineProperty(this, 'passwordHash', {
      value: newPasswordHashValue,
      writable: false,
    });

    this._passwordChangedAt = new Date();
    this.updateTimestamp();
    this.addDomainEvent(new UserPasswordUpdated(this.id.value, this._passwordChangedAt));
  }

  /**
   * Verifica si hay cambios en las propiedades relevantes del usuario.
   */
  public hasChanges(): boolean {
    const currentSnapshot = this.toSnapshot();
    return !_.isEqual(currentSnapshot, this._initialSnapshot);
  }

  // Snapshot para persistencia
  toSnapshot(): UserSnapshot {
    return {
      id: this.id.value,
      email: this.email.value,
      passwordHash: this.passwordHash.value,
      role: this._role,
      status: this._status,
      emailVerifiedAt: this._emailVerifiedAt,
      lockedUntil: this._lockedUntil,
      failedLoginAttempts: this._failedLoginAttempts,
      passwordChangedAt: this._passwordChangedAt,
      createdAt: this._createdAt,
      updatedAt: this._updatedAt,
    };
  }

  static fromSnapshot(snapshot: UserSnapshot, eventDispatcher: IDomainEventDispatcher): UserEntity {
    return new UserEntity(
      {
        id: snapshot.id,
        email: snapshot.email,
        passwordHash: snapshot.passwordHash,
        role: snapshot.role,
        status: snapshot.status,
        emailVerifiedAt: snapshot.emailVerifiedAt,
        lockedUntil: snapshot.lockedUntil,
        failedLoginAttempts: snapshot.failedLoginAttempts,
        passwordChangedAt: snapshot.passwordChangedAt,
        createdAt: snapshot.createdAt,
        updatedAt: snapshot.updatedAt,
      },
      eventDispatcher,
    );
  }

  // Limpiar eventos de dominio
  clearEvents(): void {
    this.eventDispatcher.clearEvents();
  }

  // Clase dedicada para métodos de fábrica
  static _create(props: UserProps, eventDispatcher: IDomainEventDispatcher): UserEntity {
    return new UserEntity(props, eventDispatcher);
  }
}

// Clase de utilidad para validaciones
class UserValidator {
  static validateStatus(status: USER_STATUS): void {
    if (!USER_STATUS_VALUES.includes(status)) {
      throw DomainError.create(ERROR_CODES.USER_INVALID_STATUS, { status });
    }
  }

  static validateRole(role: USER_ROLE): void {
    if (!USER_ROLE_VALUES.includes(role)) {
      throw DomainError.create(ERROR_CODES.USER_INVALID_ROLE, { role });
    }
  }
}

// Domain Events
export class UserEmailVerified extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
    public readonly verifiedAt: Date,
  ) {
    super(aggregateId);
  }
}

export class UserCreated extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
  ) {
    super(aggregateId);
  }
}

export class UserEmailChangeNotification extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly oldEmail: string,
    public readonly newEmail: string,
  ) {
    super(aggregateId);
  }
}

export class UserStatusChanged extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly oldStatus: USER_STATUS,
    public readonly newStatus: USER_STATUS,
  ) {
    super(aggregateId);
  }
}

export class UserRoleChanged extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly oldRole: USER_ROLE,
    public readonly newRole: USER_ROLE,
  ) {
    super(aggregateId);
  }
}

export class UserLoggedIn extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly loginAt: Date,
  ) {
    super(aggregateId);
  }
}

export class UserCreatedWithOAuth extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly provider: string,
  ) {
    super(aggregateId);
  }
}

export class UserCreatedWithMFA extends DomainEvent {
  constructor(aggregateId: string) {
    super(aggregateId);
  }
}

// Clase dedicada para métodos de fábrica
export class UserFactory {
  static create(props: UserProps, eventDispatcher: IDomainEventDispatcher): UserEntity {
    return UserEntity._create(props, eventDispatcher);
  }

  static createWithOAuth(
    props: UserProps,
    provider: string,
    eventDispatcher: IDomainEventDispatcher,
  ): UserEntity {
    const user = UserEntity._create(props, eventDispatcher);
    user.addDomainEvent(new UserCreatedWithOAuth(user.id.value, provider));
    return user;
  }
  /*
  static createWithMFA(props: UserProps, eventDispatcher: IDomainEventDispatcher): UserEntity {
    const user = UserEntity._create({ ...props, mfaEnabled: true }, eventDispatcher);
    user.addDomainEvent(new UserCreatedWithMFA(user.id.value));
    return user;
  }*/
}
