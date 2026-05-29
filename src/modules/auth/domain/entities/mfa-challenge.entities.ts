/**
 * Entidad para desafíos MFA (TOTP, SMS, email)
 */
export class MfaChallenge {
  constructor(
    public readonly id: string,
    public readonly userId: string,
    public readonly type: string, // 'totp', 'sms', 'email'
    public readonly code: string,
    public readonly expiresAt: Date,
    public readonly used: boolean = false,
    public readonly createdAt: Date = new Date(),
  ) {}

  isExpired(): boolean {
    return new Date() > this.expiresAt;
  }

  isValid(): boolean {
    return !this.isExpired() && !this.used;
  }

  markAsUsed(): MfaChallenge {
    return new MfaChallenge(
      this.id,
      this.userId,
      this.type,
      this.code,
      this.expiresAt,
      true,
      this.createdAt,
    );
  }
}
