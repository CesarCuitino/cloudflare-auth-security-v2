import { DomainEvent } from '@/shared/domain/domain-event-dispatcher';
import { USER_STATUS } from '../constants/user.constants';

export class UserMfaUpdated extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly mfaEnabled: boolean,
  ) {
    super(aggregateId);
  }
}

export class UserPasswordUpdated extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly changedAt: Date,
  ) {
    super(aggregateId);
  }
}

export class UserStatusUpdated extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly status: USER_STATUS,
    public readonly verifiedAt?: Date,
  ) {
    super(aggregateId);
  }
}

export class UserEmailUpdated extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly newEmail: string,
  ) {
    super(aggregateId);
  }
}

export class UserEmailVerificationRequested extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
    public readonly token: string,
  ) {
    super(aggregateId);
  }
}

export class UserPasswordChangedNotificationRequested extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
  ) {
    super(aggregateId);
  }
}

export class UserPasswordResetRequested extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
    public readonly token: string,
  ) {
    super(aggregateId);
  }
}

export class UserWelcomeEmailRequested extends DomainEvent {
  constructor(
    aggregateId: string,
    public readonly email: string,
  ) {
    super(aggregateId);
  }
}
