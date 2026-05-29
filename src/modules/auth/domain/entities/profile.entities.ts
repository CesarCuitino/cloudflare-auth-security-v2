export class UserProfileEntity {
  constructor(
    public readonly id: string,
    public readonly name: string,
    public readonly email: string,
    public readonly status: string,
    public readonly role: string,
    public readonly emailVerified: boolean,
    public readonly createdAt: Date,
    public readonly emailVerifiedAt?: Date | null,
  ) {}

  static create(
    id: string,
    name: string,
    email: string,
    status: string,
    role: string,
    emailVerified: boolean,
    createdAt: Date,
    emailVerifiedAt?: Date | null,
  ): UserProfileEntity {
    return new UserProfileEntity(
      id,
      name,
      email,
      status,
      role,
      emailVerified,
      createdAt,
      emailVerifiedAt,
    );
  }
}
